"""Balance command handler (/balance) for multi-chain USDT Guardian Pro.

Enforces:
- Input-first UX: prompts for wallet address before querying or displaying any balance.
- Unambiguous TRON detection: automatically checks TRON TRC-20 USDT for Base58 addresses (T...).
- EVM network disambiguation: offers [ BNB Chain ] [ Ethereum ] [ Both Networks ].
- Atomic PostgreSQL daily quota: 10 successful balance lookups per user per UTC day.
- Explicit quota accounting: Both Networks requests consume 1 daily quota lookup.
- Zero wallet exposure: never exposes owner's wallet or unrelated addresses.
- Decimal-safe formatting and multi-provider consensus.
"""

from __future__ import annotations

import asyncio
import logging

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, Message
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import (
    _truncate_addr,
    format_balance_message,
    format_check_balance_prompt,
    format_daily_limit_reached_message,
    format_invalid_wallet_message,
    format_multi_network_balance_message,
)
from apps.telegram_bot.keyboards import (
    CB_MENU_BALANCE,
    MENU_CHECK_BALANCE,
    get_back_to_menu_keyboard,
    get_balance_network_selection_keyboard,
    get_balance_result_keyboard,
    get_check_balance_prompt_keyboard,
    get_invalid_input_keyboard,
)
from apps.telegram_bot.states import UserState
from guardian.blockchain.adapters import AdapterRegistry
from guardian.blockchain.balance import BalanceResult, BalanceService
from guardian.domain.networks import SupportedNetwork, is_valid_tron_address
from guardian.security.balance_quota import DailyBalanceQuotaService
from guardian.verification.parser import (
    InputType,
    VerificationInputError,
    classify_and_parse_input,
)

logger = logging.getLogger("guardian.telegram_bot.balance_handler")
balance_router = Router(name="balance")


async def execute_balance_lookup(
    wallet_address: str,
    user_id: int,
    db_session: AsyncSession,
    status_msg: Message,
    network: SupportedNetwork = SupportedNetwork.BSC,
    adapter_registry: AdapterRegistry | None = None,
    balance_service: BalanceService | None = None,
) -> None:
    """Execute token balance check on a specific network under atomic daily quota."""
    quota_service = DailyBalanceQuotaService(db_session)
    allowed, res_id, _rem, _err_msg = await quota_service.check_and_reserve(user_id=user_id)

    if not allowed or not res_id:
        await status_msg.edit_text(
            format_daily_limit_reached_message(),
            parse_mode="HTML",
            reply_markup=get_back_to_menu_keyboard(),
        )
        return

    try:
        if adapter_registry:
            balance_res = await adapter_registry.get_balance(network, wallet_address)
        elif balance_service:
            balance_res = await balance_service.get_wallet_usdt_balance(wallet_address)
        else:
            msg = "No balance service or adapter registry available"
            raise RuntimeError(msg)

        if balance_res.status != "CONSISTENT" or balance_res.balance_usdt is None:
            # Failed or inconsistent RPC verification - release quota reservation safely
            await quota_service.release_reservation(res_id)
            await status_msg.edit_text(
                format_balance_message(wallet_address, balance_res, network=network),
                parse_mode="HTML",
                reply_markup=get_balance_result_keyboard(),
            )
            return

        # Verification successful: atomically finalize quota consumption
        remaining = await quota_service.finalize_consumption(res_id)
        reply_text = format_balance_message(
            wallet_address=wallet_address,
            balance=balance_res,
            remaining_checks=remaining,
            network=network,
        )
        await status_msg.edit_text(
            reply_text,
            parse_mode="HTML",
            reply_markup=get_balance_result_keyboard(),
        )
    except Exception as err:
        logger.exception(
            "Error executing balance check for %s on %s: %s",
            wallet_address,
            network,
            err,
        )
        await quota_service.release_reservation(res_id)
        await status_msg.edit_text(
            "❌ <b>Balance Query Error:</b> Failed querying RPC providers for token balance.",
            parse_mode="HTML",
            reply_markup=get_back_to_menu_keyboard(),
        )


async def execute_multi_balance_lookup(
    wallet_address: str,
    user_id: int,
    db_session: AsyncSession,
    adapter_registry: AdapterRegistry,
    status_msg: Message,
) -> None:
    """Execute concurrent BSC & Ethereum balance checks under 1 daily quota reservation."""
    quota_service = DailyBalanceQuotaService(db_session)
    allowed, res_id, _rem, _err_msg = await quota_service.check_and_reserve(user_id=user_id)
    if not allowed or not res_id:
        await status_msg.edit_text(
            format_daily_limit_reached_message(),
            parse_mode="HTML",
            reply_markup=get_back_to_menu_keyboard(),
        )
        return

    try:
        bsc_task = adapter_registry.get_balance(SupportedNetwork.BSC, wallet_address)
        eth_task = adapter_registry.get_balance(SupportedNetwork.ETHEREUM, wallet_address)
        bsc_res, eth_res = await asyncio.gather(bsc_task, eth_task, return_exceptions=True)

        bsc_bal = bsc_res if isinstance(bsc_res, BalanceResult) else None
        eth_bal = eth_res if isinstance(eth_res, BalanceResult) else None

        # At least one successful query finalizes quota consumption
        is_success = (bsc_bal and bsc_bal.status == "CONSISTENT") or (
            eth_bal and eth_bal.status == "CONSISTENT"
        )
        if is_success:
            remaining = await quota_service.finalize_consumption(res_id)
            reply_text = format_multi_network_balance_message(
                wallet_address=wallet_address,
                bsc_balance=bsc_bal,
                eth_balance=eth_bal,
                remaining_checks=remaining,
            )
        else:
            await quota_service.release_reservation(res_id)
            reply_text = format_multi_network_balance_message(
                wallet_address=wallet_address,
                bsc_balance=bsc_bal,
                eth_balance=eth_bal,
            )

        await status_msg.edit_text(
            reply_text,
            parse_mode="HTML",
            reply_markup=get_balance_result_keyboard(),
        )
    except Exception as err:
        logger.exception("Error executing multi-balance check for %s: %s", wallet_address, err)
        await quota_service.release_reservation(res_id)
        await status_msg.edit_text(
            "❌ <b>Balance Query Error:</b> Failed querying RPC providers for token balance.",
            parse_mode="HTML",
            reply_markup=get_back_to_menu_keyboard(),
        )


@balance_router.message(Command("balance"))
@balance_router.message(F.text.in_({MENU_CHECK_BALANCE, "Check Balance"}))
async def cmd_balance(
    message: Message,
    state: FSMContext,
    db_session: AsyncSession,
    balance_service: BalanceService | None = None,
    adapter_registry: AdapterRegistry | None = None,
    user_id: int | None = None,
) -> None:
    """Handle /balance command or Check Balance button with input-first UX."""
    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)

    # Check if address was provided directly in command: /balance <address>
    parts = (message.text or "").split()
    if len(parts) >= 2:
        raw_addr = parts[1].strip()
        try:
            inp_type, clean_addr = classify_and_parse_input(raw_addr)
            if inp_type != InputType.WALLET_ADDRESS:
                raise VerificationInputError("Input is not a recognized wallet address.")
        except VerificationInputError:
            await message.reply(
                format_invalid_wallet_message(raw_addr),
                parse_mode="HTML",
                reply_markup=get_invalid_input_keyboard(retry_callback=CB_MENU_BALANCE),
            )
            return

        # Check if TRON (unambiguous)
        if is_valid_tron_address(clean_addr):
            status_msg = await message.reply(
                "⏳ <i>Querying TRON API for TRC-20 USDT balance...</i>",
                parse_mode="HTML",
            )
            await execute_balance_lookup(
                wallet_address=clean_addr,
                user_id=effective_user_id,
                db_session=db_session,
                status_msg=status_msg,
                network=SupportedNetwork.TRON,
                adapter_registry=adapter_registry,
                balance_service=balance_service,
            )
            return

        # EVM address: prompt for network selection if Ethereum adapter is enabled
        eth_enabled = adapter_registry is not None and adapter_registry.is_network_enabled(
            SupportedNetwork.ETHEREUM
        )
        if eth_enabled:
            await state.set_state(UserState.waiting_for_balance_network)
            await state.update_data(balance_wallet=clean_addr)
            short_addr = _truncate_addr(clean_addr)
            await message.reply(
                f"<b>SELECT NETWORK</b>\n\n"
                f"Wallet: <code>{short_addr}</code>\n\n"
                "Select which network to query for USDT balance:",
                parse_mode="HTML",
                reply_markup=get_balance_network_selection_keyboard(),
            )
            return

        # BSC only (single enabled EVM network / fallback)
        status_msg = await message.reply(
            "⏳ <i>Querying BSC providers for verified USDT balance...</i>",
            parse_mode="HTML",
        )
        await execute_balance_lookup(
            wallet_address=clean_addr,
            user_id=effective_user_id,
            db_session=db_session,
            status_msg=status_msg,
            network=SupportedNetwork.BSC,
            adapter_registry=adapter_registry,
            balance_service=balance_service,
        )
        return

    # No address provided: engage input-first conversational state
    await state.set_state(UserState.waiting_for_address)
    await message.reply(
        format_check_balance_prompt(),
        parse_mode="HTML",
        reply_markup=get_check_balance_prompt_keyboard(),
    )


@balance_router.callback_query(F.data.startswith("balnet:"))
async def cb_select_balance_network(
    callback: CallbackQuery,
    state: FSMContext,
    db_session: AsyncSession,
    balance_service: BalanceService | None = None,
    adapter_registry: AdapterRegistry | None = None,
    user_id: int | None = None,
) -> None:
    """Handle network selection callback for EVM wallet balance checks."""
    await callback.answer()
    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    data_parts = callback.data.split(":")
    chosen_net = data_parts[1].lower()

    state_data = await state.get_data()
    wallet_address = state_data.get("balance_wallet")
    await state.clear()

    if not wallet_address:
        if callback.message and isinstance(callback.message, Message):
            await callback.message.edit_text(
                "⚠️ Session expired. Please send your wallet address again.",
                reply_markup=get_back_to_menu_keyboard(),
            )
        return

    msg = callback.message if isinstance(callback.message, Message) else None
    if not msg:
        return

    edit_res = await msg.edit_text(
        "⏳ <i>Querying blockchain providers for verified USDT balance...</i>",
        parse_mode="HTML",
    )
    status_msg = edit_res if isinstance(edit_res, Message) else msg

    if chosen_net == "both":
        if adapter_registry:
            await execute_multi_balance_lookup(
                wallet_address=wallet_address,
                user_id=caller_id,
                db_session=db_session,
                adapter_registry=adapter_registry,
                status_msg=status_msg,
            )
        else:
            await execute_balance_lookup(
                wallet_address=wallet_address,
                user_id=caller_id,
                db_session=db_session,
                status_msg=status_msg,
                network=SupportedNetwork.BSC,
                balance_service=balance_service,
            )
    elif chosen_net == "ethereum":
        await execute_balance_lookup(
            wallet_address=wallet_address,
            user_id=caller_id,
            db_session=db_session,
            status_msg=status_msg,
            network=SupportedNetwork.ETHEREUM,
            adapter_registry=adapter_registry,
            balance_service=balance_service,
        )
    else:  # bsc
        await execute_balance_lookup(
            wallet_address=wallet_address,
            user_id=caller_id,
            db_session=db_session,
            status_msg=status_msg,
            network=SupportedNetwork.BSC,
            adapter_registry=adapter_registry,
            balance_service=balance_service,
        )
