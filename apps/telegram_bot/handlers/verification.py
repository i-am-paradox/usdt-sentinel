"""Verification command handler (/verify and raw query) for BSC USDT transactions and addresses."""

import html
import logging
import uuid
from decimal import Decimal, InvalidOperation

from aiogram import F, Router
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import (
    _truncate_addr,
    determine_public_verdict,
    format_address_overview_message,
    format_ambiguous_network_message,
    format_invalid_txid_message,
    format_invalid_wallet_message,
    format_multiple_transfers_message,
    format_network_detection_incomplete_message,
    format_public_verification_result,
    format_public_verification_result_from_data,
    format_select_network_prompt,
    format_tx_not_found_message,
    format_verification_more_info,
    format_verification_result,
)
from apps.telegram_bot.handlers.balance import execute_balance_lookup
from apps.telegram_bot.keyboards import (
    CB_MENU_BALANCE,
    CB_MENU_VERIFY_TXID,
    build_public_verification_keyboard,
    get_balance_network_selection_keyboard,
    get_invalid_input_keyboard,
    get_more_info_keyboard,
    get_network_selection_keyboard,
    get_verify_prompt_keyboard,
)
from apps.telegram_bot.states import UserState
from guardian.blockchain.adapters import (
    AdapterRegistry,
    DetectionStatus,
)
from guardian.blockchain.balance import BalanceService
from guardian.core.config import Settings, get_settings
from guardian.domain.networks import (
    NETWORK_CONFIGS,
    SupportedNetwork,
    is_valid_tron_address,
)
from guardian.security.callback_service import (
    CallbackError,
    CallbackExpiredError,
    CallbackNotFoundError,
    CallbackTokenService,
    CallbackUnauthorizedError,
)
from guardian.security.kill_switch import KillSwitchService
from guardian.security.rate_limiter import PersistentRateLimiter
from guardian.storage.models import ChainEvent, TelegramUserRole
from guardian.verification.finality import (
    FinalityEngine,
    FinalityStatus,
    FinalizedVerificationResult,
)
from guardian.verification.models import DecisionStatus, ReasonCode
from guardian.verification.parser import (
    InputType,
    VerificationInputError,
    base_units_to_usdt,
    classify_and_parse_input,
    parse_receiver_address,
)

logger = logging.getLogger("guardian.telegram_bot.verification_handler")
verification_router = Router(name="verification")


async def safe_edit_text(
    message: Message | None,
    text: str,
    parse_mode: str | None = "HTML",
    reply_markup: InlineKeyboardMarkup | None = None,
    disable_web_page_preview: bool = True,
) -> Message | None:
    """Safely edit a message, gracefully handling 'message is not modified' and deleted messages."""
    if not message:
        return None
    try:
        res = await message.edit_text(
            text=text,
            parse_mode=parse_mode,
            reply_markup=reply_markup,
            disable_web_page_preview=disable_web_page_preview,
        )
        return res if isinstance(res, Message) else message
    except TelegramBadRequest as err:
        err_msg = str(err).lower()
        if "message is not modified" in err_msg:
            return message
        if "message to edit not found" in err_msg or "message can't be edited" in err_msg:
            try:
                return await message.reply(
                    text=text,
                    parse_mode=parse_mode,
                    reply_markup=reply_markup,
                    disable_web_page_preview=disable_web_page_preview,
                )
            except Exception as reply_err:
                logger.warning("Fallback reply failed after edit error: %s", reply_err)
                return message
        logger.warning("TelegramBadRequest in safe_edit_text: %s", err)
        return message
    except TelegramAPIError as err:
        logger.warning("TelegramAPIError in safe_edit_text: %s", err)
        return message
    except Exception as err:
        logger.warning("Unexpected error in safe_edit_text: %s", err)
        return message


async def _build_verification_view(
    final_res: FinalizedVerificationResult,
    user_id: int,
    user_role: TelegramUserRole,
    db_session: AsyncSession | None,
) -> tuple[str, InlineKeyboardMarkup]:
    """Construct simplified verification result and Step 2 inline keyboard."""
    v_res = final_res.verification_result
    f_evi = final_res.finality_evidence
    matched = final_res.primary_matched_transfer

    if user_role == TelegramUserRole.PUBLIC:
        reply_text = format_public_verification_result(final_res)
    else:
        reply_text = format_verification_result(final_res, invoice_status_str="NOT ALLOCATED")

    sender = (matched.from_address if matched else v_res.sender) or "N/A"
    receiver = (matched.to_address if matched else v_res.receiver) or "N/A"
    amount = (
        str(matched.amount_usdt)
        if matched
        else (str(v_res.amount_usdt) if v_res.amount_usdt is not None else "N/A")
    )
    contract = (
        matched.contract_address
        if matched and hasattr(matched, "contract_address")
        else getattr(v_res, "approved_token_contract", "0x55d398326f99059fF775485246999027B3197955")
    )

    token_service = CallbackTokenService(db_session) if db_session is not None else None
    if token_service and user_id:
        net_obj = getattr(v_res, "network", None)
        net_val = (
            net_obj.value
            if (net_obj is not None and hasattr(net_obj, "value"))
            else (str(net_obj) if net_obj is not None else "bsc")
        )
        payload = {
            "tx_hash": v_res.transaction_hash,
            "sender": sender,
            "receiver": receiver,
            "contract": contract,
            "amount_usdt": amount,
            "block_number": v_res.block_number,
            "finality_status": str(f_evi.verification_status),
            "confirmations": f_evi.confirmations,
            "required_confirmations": f_evi.required_confirmations,
            "tx_status": v_res.transaction_status,
            "verdict": determine_public_verdict(final_res),
            "final_status": final_res.final_status.value,
            "verdict_headline": final_res.verdict_headline,
            "verdict_detail": final_res.verdict_detail,
            "is_payment_mode": v_res.is_payment_mode,
            "payment_recipient_matched": v_res.payment_recipient_matched,
            "payment_amount_matched": v_res.payment_amount_matched,
            "address_poisoning_warning": v_res.address_poisoning_warning,
            "network": net_val,
            "chain_id": v_res.chain_id,
        }
        minfo_token = await token_service.create_token(
            action="minfo",
            user_id=user_id,
            payload=payload,
            ttl_seconds=900,
        )
        keyboard = build_public_verification_keyboard(token=minfo_token)
    else:
        keyboard = build_public_verification_keyboard(token=None)

    return reply_text, keyboard


async def _handle_tx_verification(
    message: Message,
    clean_tx: str,
    finality_engine: FinalityEngine | None = None,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
    expected_amount: Decimal | None = None,
    expected_receiver: str | None = None,
    expected_log_index: int | None = None,
    db_session: AsyncSession | None = None,
    user_id: int | None = None,
    adapter_registry: AdapterRegistry | None = None,
    target_network: SupportedNetwork | None = None,
    status_msg: Message | None = None,
    settings: Settings | None = None,
) -> None:
    """Execute deep multi-chain verification on raw transaction hash with auto-detection."""
    sender_id = user_id or (message.from_user.id if message.from_user else 0)

    if user_role == TelegramUserRole.PUBLIC and db_session is None:
        logger.error("Fail-closed: Database session unavailable for public user verification.")
        err_msg = (
            "🛡️ <b>Public Verification Temporarily Suspended</b>\n\n"
            "System database connection is unavailable. Fail-closed safety engaged."
        )
        if status_msg:
            await status_msg.edit_text(err_msg, parse_mode="HTML")
        else:
            await message.reply(err_msg, parse_mode="HTML")
        return

    active_settings = settings or get_settings()
    if db_session is not None:
        kill_service = KillSwitchService(db_session)
        is_killed, kill_reason = await kill_service.is_public_verification_killed()
        if is_killed and user_role == TelegramUserRole.PUBLIC:
            logger.warning("Public verification rejected by kill switch: %s", kill_reason)
            err_msg = (
                "🛡️ <b>Public Verification Temporarily Suspended</b>\n\n"
                "Public verification is currently paused for scheduled "
                "maintenance or emergency safety controls.\n\n"
                "<i>Please try again later or contact the administrator.</i>"
            )
            if status_msg:
                await safe_edit_text(status_msg, err_msg, parse_mode="HTML")
            else:
                await message.reply(err_msg, parse_mode="HTML")
            return

    active_network = target_network

    if active_network is None and adapter_registry:
        enabled_adapters = adapter_registry.get_enabled_adapters()
        if len(enabled_adapters) == 1:
            active_network = enabled_adapters[0].network_id
        elif not active_settings.AUTO_DETECT_ENABLED:
            # Prompt user to choose network WITHOUT consuming rate limits, quotas or concurrency locks
            token_service = CallbackTokenService(db_session) if db_session is not None else None
            tok = None
            if token_service:
                tok = await token_service.create_token(
                    action="net",
                    user_id=sender_id,
                    payload={"tx_hash": clean_tx},
                    ttl_seconds=900,
                )
            clean_tx_disp = (
                f"{clean_tx[:10]}...{clean_tx[-8:]}" if len(clean_tx) >= 18 else clean_tx
            )
            prompt_text = (
                "<b>SELECT NETWORK</b>\n\n"
                f"Transaction ID: <code>{html.escape(clean_tx_disp)}</code>\n\n"
                "Select the blockchain network to verify on:"
            )
            if status_msg:
                await safe_edit_text(
                    status_msg,
                    prompt_text,
                    parse_mode="HTML",
                    reply_markup=get_network_selection_keyboard(token=tok),
                )
            else:
                await message.reply(
                    prompt_text,
                    parse_mode="HTML",
                    reply_markup=get_network_selection_keyboard(token=tok),
                )
            return
        else:
            detection = await adapter_registry.detect_network(clean_tx)
            if detection.status == DetectionStatus.INVALID_FORMAT:
                await safe_edit_text(
                    status_msg,
                    format_invalid_txid_message(clean_tx),
                    parse_mode="HTML",
                    reply_markup=get_invalid_input_keyboard(retry_callback=CB_MENU_VERIFY_TXID),
                )
                return
            if detection.status == DetectionStatus.NOT_FOUND:
                await safe_edit_text(
                    status_msg,
                    format_tx_not_found_message(clean_tx),
                    parse_mode="HTML",
                    reply_markup=get_invalid_input_keyboard(retry_callback=CB_MENU_VERIFY_TXID),
                )
                return
            if detection.status == DetectionStatus.AMBIGUOUS:
                token_service = CallbackTokenService(db_session) if db_session is not None else None
                tok = None
                if token_service:
                    tok = await token_service.create_token(
                        action="net",
                        user_id=sender_id,
                        payload={"tx_hash": clean_tx},
                        ttl_seconds=900,
                    )
                await safe_edit_text(
                    status_msg,
                    format_ambiguous_network_message(clean_tx, detection.matching_networks),
                    parse_mode="HTML",
                    reply_markup=get_network_selection_keyboard(token=tok),
                )
                return
            if detection.status == DetectionStatus.INCOMPLETE:
                token_service = CallbackTokenService(db_session) if db_session is not None else None
                tok = None
                if token_service:
                    tok = await token_service.create_token(
                        action="net",
                        user_id=sender_id,
                        payload={"tx_hash": clean_tx},
                        ttl_seconds=900,
                    )
                await safe_edit_text(
                    status_msg,
                    format_network_detection_incomplete_message(
                        clean_tx,
                        detection.detail,
                    ),
                    parse_mode="HTML",
                    reply_markup=get_network_selection_keyboard(token=tok),
                )
                return
            active_network = detection.network

    if active_network is None:
        active_network = SupportedNetwork.BSC

    rate_limiter = (
        PersistentRateLimiter(db_session, active_settings) if db_session is not None else None
    )
    if rate_limiter:
        allowed, rate_err = await rate_limiter.check_and_record_request(
            user_id=sender_id,
            user_role=user_role,
        )
        if not allowed:
            err_msg = f"⏳ <b>{rate_err}</b>"
            if status_msg:
                await safe_edit_text(status_msg, err_msg, parse_mode="HTML")
            else:
                await message.reply(err_msg, parse_mode="HTML")
            return

    # Invariant: Payment-specific expectations must evaluate against on-chain evidence
    is_generic_verification = (
        expected_receiver is None and expected_amount is None and expected_log_index is None
    )
    if rate_limiter and is_generic_verification:
        cached_payload = await rate_limiter.get_cached_verification(
            clean_tx, network=active_network.value
        )
        if cached_payload:
            cached_net = cached_payload.get("network")
            if active_network is None or cached_net == active_network.value:
                logger.info(
                    "Serving finalized verification from persistent cache for %s (%s)",
                    clean_tx,
                    cached_net,
                )
                if user_role == TelegramUserRole.PUBLIC:
                    await rate_limiter.record_successful_verification(sender_id)

                reply_text = format_public_verification_result_from_data(cached_payload)
                token_service = CallbackTokenService(db_session) if db_session is not None else None
                if token_service and sender_id:
                    minfo_token = await token_service.create_token(
                        action="minfo",
                        user_id=sender_id,
                        payload=cached_payload,
                        ttl_seconds=900,
                    )
                    keyboard = build_public_verification_keyboard(token=minfo_token)
                else:
                    keyboard = build_public_verification_keyboard()

                if status_msg:
                    await safe_edit_text(
                        status_msg,
                        reply_text,
                        parse_mode="HTML",
                        reply_markup=keyboard,
                        disable_web_page_preview=True,
                    )
                else:
                    await message.reply(
                        reply_text,
                        parse_mode="HTML",
                        reply_markup=keyboard,
                        disable_web_page_preview=True,
                    )
                return

    lock_id: uuid.UUID | None = None
    if rate_limiter:
        lock_ok, lock_id, lock_err = await rate_limiter.acquire_concurrency_lock(
            user_id=sender_id,
            tx_hash=clean_tx,
            ttl_seconds=45,
        )
        if not lock_ok:
            err_msg = f"⚡ <b>{lock_err}</b>"
            if status_msg:
                await safe_edit_text(status_msg, err_msg, parse_mode="HTML")
            else:
                await message.reply(err_msg, parse_mode="HTML")
            return

    net_cfg = NETWORK_CONFIGS.get(active_network)
    net_name = net_cfg.display_name if net_cfg else active_network.name
    init_status_text = f"⏳ <i>Querying {net_name} providers & validating finality...</i>"
    if not status_msg:
        status_msg = await message.reply(
            init_status_text,
            parse_mode="HTML",
        )
    else:
        status_msg = await safe_edit_text(
            status_msg,
            init_status_text,
            parse_mode="HTML",
        )
    try:
        if adapter_registry:
            adapter = adapter_registry.get_adapter(active_network)
            if not adapter or not adapter.is_enabled:
                await safe_edit_text(
                    status_msg,
                    f"❌ <b>Network Disabled:</b> Verification for {net_name} "
                    "is currently disabled.",
                    parse_mode="HTML",
                )
                return
            final_res = await adapter.verify_transaction(
                tx_hash=clean_tx,
                expected_receiver=expected_receiver,
                expected_amount_usdt=expected_amount,
                expected_log_index=expected_log_index,
            )
        elif finality_engine:
            final_res = await finality_engine.verify_and_finalize(
                tx_hash=clean_tx,
                expected_receiver=expected_receiver,
                expected_amount_usdt=expected_amount,
                expected_log_index=expected_log_index,
            )
        else:
            raise RuntimeError("Neither adapter registry nor finality engine available.")

        v_res = final_res.verification_result

        # Handle transaction not found on the selected network
        is_not_found = (
            (
                v_res.decision_status
                in (DecisionStatus.NO_MATCH, DecisionStatus.TRANSACTION_NOT_FOUND)
                and v_res.reason_code
                in (
                    ReasonCode.TRANSACTION_NOT_FOUND,
                    ReasonCode.RECEIPT_UNAVAILABLE,
                )
            )
            or final_res.final_status == DecisionStatus.TRANSACTION_NOT_FOUND
            or v_res.reason_code == ReasonCode.TRANSACTION_NOT_FOUND
            or (
                v_res.reason_code == ReasonCode.RECEIPT_UNAVAILABLE
                and v_res.evidence.get("receipt_found") is False
                and v_res.rpc_agreement is True
                and not getattr(v_res, "matching_transfers", None)
                and not getattr(v_res, "all_transfers", None)
            )
        )
        if is_not_found:
            token_service = CallbackTokenService(db_session) if db_session is not None else None
            tok = None
            if token_service and sender_id:
                tok = await token_service.create_token(
                    action="net",
                    user_id=sender_id,
                    payload={"tx_hash": clean_tx},
                    ttl_seconds=900,
                )
            await safe_edit_text(
                status_msg,
                format_tx_not_found_message(clean_tx, network_name=net_name),
                parse_mode="HTML",
                reply_markup=get_network_selection_keyboard(token=tok),
            )
            return
        matching_count = len(v_res.matching_transfers)

        # Handle multiple transfer events (ambiguity disambiguation)
        if matching_count > 1 or v_res.decision_status == DecisionStatus.AMBIGUOUS:
            transfers = v_res.matching_transfers or v_res.all_transfers
            reply_text = format_multiple_transfers_message(transfers, clean_tx)

            # Build interactive inline selection buttons backed by server-side opaque tokens
            buttons: list[list[InlineKeyboardButton]] = []
            token_service = CallbackTokenService(db_session) if db_session is not None else None

            for t in transfers[:5]:
                if token_service:
                    tok = await token_service.create_token(
                        action="vlog",
                        user_id=sender_id,
                        payload={
                            "tx_hash": clean_tx,
                            "log_index": t.log_index,
                            "network": active_network.value,
                        },
                    )
                    cb_data = f"vlog:{tok}"
                else:
                    cb_data = f"vlog:{t.log_index}"

                btn = InlineKeyboardButton(
                    text=f"Log #{t.log_index}: {t.amount_usdt} USDT",
                    callback_data=cb_data,
                )
                buttons.append([btn])
            multi_keyboard = InlineKeyboardMarkup(inline_keyboard=buttons) if buttons else None

            # In multi-transfer ambiguity, user has not verified a definitive transfer yet.
            # Do NOT consume daily successful quota on the disambiguation prompt.
            await safe_edit_text(
                status_msg,
                reply_text,
                parse_mode="HTML",
                reply_markup=multi_keyboard,
                disable_web_page_preview=True,
            )
            return

        if rate_limiter and is_generic_verification and final_res.is_finalized:
            f_evi = final_res.finality_evidence
            matched = final_res.primary_matched_transfer
            sender = (matched.from_address if matched else v_res.sender) or "N/A"
            receiver = (matched.to_address if matched else v_res.receiver) or "N/A"
            amount = (
                str(matched.amount_usdt)
                if matched
                else (str(v_res.amount_usdt) if v_res.amount_usdt is not None else "N/A")
            )
            contract = (
                matched.contract_address
                if matched and hasattr(matched, "contract_address")
                else getattr(
                    v_res,
                    "approved_token_contract",
                    "0x55d398326f99059fF775485246999027B3197955",
                )
            )
            cache_payload = {
                "tx_hash": v_res.transaction_hash,
                "sender": sender,
                "receiver": receiver,
                "contract": contract,
                "amount_usdt": amount,
                "block_number": v_res.block_number,
                "finality_status": str(f_evi.verification_status),
                "confirmations": f_evi.confirmations,
                "required_confirmations": f_evi.required_confirmations,
                "tx_status": v_res.transaction_status,
                "verdict": determine_public_verdict(final_res),
                "final_status": final_res.final_status.value,
                "verdict_headline": final_res.verdict_headline,
                "verdict_detail": final_res.verdict_detail,
                "is_payment_mode": v_res.is_payment_mode,
                "payment_recipient_matched": v_res.payment_recipient_matched,
                "payment_amount_matched": v_res.payment_amount_matched,
                "address_poisoning_warning": v_res.address_poisoning_warning,
                "network": active_network.value,
                "chain_id": v_res.chain_id,
            }
            await rate_limiter.cache_finalized_verification(
                tx_hash=clean_tx,
                payload=cache_payload,
                is_finalized=True,
                network=active_network.value,
            )

        # Inconclusive, unverifiable, or RPC conflicting runs do not consume quota
        v_res = final_res.verification_result
        is_conclusive_success = (
            final_res.final_status != DecisionStatus.UNVERIFIABLE
            and v_res.decision_status != DecisionStatus.UNVERIFIABLE
            and v_res.rpc_agreement is True
            and v_res.reason_code
            not in (
                ReasonCode.RPC_UNAVAILABLE,
                ReasonCode.RPC_CONFLICT,
            )
            and (
                not final_res.finality_evidence
                or final_res.finality_evidence.verification_status != FinalityStatus.UNVERIFIABLE
            )
        )
        if rate_limiter and user_role == TelegramUserRole.PUBLIC and is_conclusive_success:
            await rate_limiter.record_successful_verification(sender_id)

        reply_text, keyboard = await _build_verification_view(
            final_res=final_res,
            user_id=sender_id,
            user_role=user_role,
            db_session=db_session,
        )

        await safe_edit_text(
            status_msg,
            reply_text,
            parse_mode="HTML",
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )

    except TelegramAPIError as err:
        logger.error(
            "Telegram API error during TX verification delivery for tx=%s... net=%s: %s",
            clean_tx[:10],
            net_name if "net_name" in locals() else "unknown",
            err,
        )
    except Exception as err:
        corr_id = uuid.uuid4().hex[:8]
        err_type = type(err).__name__
        user_net_name = net_name if "net_name" in locals() else "blockchain"
        logger.exception(
            "Unexpected error during TX verification [corr_id=%s, net=%s, err_type=%s, tx=%s]: %s",
            corr_id,
            user_net_name,
            err_type,
            clean_tx[:10],
            err,
        )
        await safe_edit_text(
            status_msg,
            f"❌ <b>Verification Error:</b> An error occurred while communicating with {user_net_name} providers. "
            f"(Ref: <code>{corr_id}</code>)\n\n"
            "<i>Your daily verification quota was not consumed. Please try again in a moment.</i>",
            parse_mode="HTML",
        )
    finally:
        if rate_limiter and lock_id:
            await rate_limiter.release_concurrency_lock(lock_id)


async def _handle_address_query(
    message: Message,
    clean_address: str,
    balance_service: BalanceService,
    db_session: AsyncSession,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Execute dual-RPC balance query at canonical block and fetch available indexed history."""
    sender_id = message.from_user.id if message.from_user else 0

    if user_role == TelegramUserRole.PUBLIC and db_session is None:
        logger.error("Fail-closed: Database session unavailable for public address query.")
        await message.reply(
            "🛡️ <b>Public Service Temporarily Suspended</b>\n\n"
            "System database connection is unavailable. Fail-closed safety engaged.",
            parse_mode="HTML",
        )
        return

    kill_service = KillSwitchService(db_session)
    is_killed, kill_reason = await kill_service.is_public_verification_killed()
    if is_killed and user_role == TelegramUserRole.PUBLIC:
        logger.warning("Public address query rejected by kill switch: %s", kill_reason)
        await message.reply(
            "🛡️ <b>Public Service Temporarily Suspended</b>\n\n"
            "Public balance inspection is currently paused for safety controls.\n\n"
            "<i>Please try again later.</i>",
            parse_mode="HTML",
        )
        return

    if user_role == TelegramUserRole.PUBLIC:
        status_msg = await message.reply(
            "⏳ <i>Querying dual-RPC providers for wallet USDT balance...</i>",
            parse_mode="HTML",
        )
        await execute_balance_lookup(
            wallet_address=clean_address,
            user_id=sender_id,
            db_session=db_session,
            balance_service=balance_service,
            status_msg=status_msg,
        )
        return

    rate_limiter = PersistentRateLimiter(db_session)
    allowed, rate_err = await rate_limiter.check_and_record_request(
        user_id=sender_id,
        user_role=user_role,
    )
    if not allowed:
        await message.reply(f"⏳ <b>{rate_err}</b>", parse_mode="HTML")
        return
    status_msg = await message.reply(
        "⏳ <i>Querying dual-RPC providers for verified USDT balance at canonical block...</i>",
        parse_mode="HTML",
    )

    try:
        balance_res = await balance_service.get_wallet_usdt_balance(clean_address)

        recent_events: list[ChainEvent] = []
        if user_role != TelegramUserRole.PUBLIC:
            stmt = (
                select(ChainEvent)
                .where(ChainEvent.recipient_address == clean_address)
                .order_by(ChainEvent.block_number.desc())
                .limit(5)
            )
            recent_events = list((await db_session.execute(stmt)).scalars().all())

        reply_text = format_address_overview_message(
            wallet_address=clean_address,
            balance=balance_res,
            recent_events=recent_events if user_role != TelegramUserRole.PUBLIC else None,
        )

        # Build interactive inline buttons to verify specific indexed transactions (non-public only)
        buttons: list[list[InlineKeyboardButton]] = []
        sender_id = message.from_user.id if message.from_user else 0
        token_service = CallbackTokenService(db_session) if db_session is not None else None

        if user_role != TelegramUserRole.PUBLIC:
            for ev in recent_events[:3]:
                short_tx = f"{ev.tx_hash[:8]}...{ev.tx_hash[-6:]}"
                amt = base_units_to_usdt(int(ev.amount_raw))
                if token_service:
                    tok = await token_service.create_token(
                        action="vtx",
                        user_id=sender_id,
                        payload={"tx_hash": ev.tx_hash},
                    )
                    cb_data = f"vtx:{tok}"
                else:
                    cb_data = f"vtx:{ev.tx_hash[:16]}"

                btn = InlineKeyboardButton(
                    text=f"🔍 Verify {amt} USDT ({short_tx})",
                    callback_data=cb_data,
                )
                buttons.append([btn])
        keyboard = InlineKeyboardMarkup(inline_keyboard=buttons) if buttons else None

        await status_msg.edit_text(
            reply_text,
            parse_mode="HTML",
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )

    except Exception as err:
        logger.exception("Unexpected error during address query: %s", err)
        await status_msg.edit_text(
            "❌ <b>Address Query Error:</b> Failed querying token balance or local event index.",
            parse_mode="HTML",
        )


@verification_router.message(Command("verify"))
async def cmd_verify(
    message: Message,
    finality_engine: FinalityEngine,
    balance_service: BalanceService,
    db_session: AsyncSession,
    user_role: TelegramUserRole,
    settings: Settings,
    user_id: int | None = None,
    state: FSMContext | None = None,
    adapter_registry: AdapterRegistry | None = None,
) -> None:
    """Handle /verify <tx_hash_or_address> [amount] [receiver] command."""
    if not message.text:
        return

    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)

    parts = message.text.split()
    if len(parts) < 2:
        if user_role == TelegramUserRole.PUBLIC:
            if state:
                await state.set_state(UserState.waiting_for_network_selection)
            await message.reply(
                format_select_network_prompt(),
                parse_mode="HTML",
                reply_markup=get_network_selection_keyboard(),
            )
            return

        await message.reply(
            "ℹ️ <b>Usage:</b>\n"
            "• <b>TXID Mode:</b> "
            "<code>/verify &lt;tx_hash&gt; [expected_amount] [receiver]</code>\n"
            "• <b>Address Mode:</b> <code>/verify &lt;wallet_address&gt;</code>\n\n"
            "<i>Supports BNB Smart Chain, Ethereum, and TRON.</i>",
            parse_mode="HTML",
        )
        return

    raw_input = parts[1].strip()
    try:
        input_type, clean_val = classify_and_parse_input(raw_input)
    except VerificationInputError as err:
        await message.reply(f"❌ <b>Invalid Transaction Input:</b> {err}", parse_mode="HTML")
        return

    # Optional amount parameter
    expected_amount: Decimal | None = None
    if len(parts) >= 3 and input_type == InputType.TRANSACTION_HASH:
        try:
            expected_amount = Decimal(parts[2].strip())
            if expected_amount <= 0:
                await message.reply(
                    "❌ <b>Invalid Amount:</b> Expected amount must be greater than zero.",
                    parse_mode="HTML",
                )
                return
        except InvalidOperation:
            await message.reply(
                f"❌ <b>Invalid Amount Format:</b> '{parts[2]}' is not a valid number.",
                parse_mode="HTML",
            )
            return

    # Optional expected receiver parameter
    expected_receiver: str | None = None
    if len(parts) >= 4 and input_type == InputType.TRANSACTION_HASH:
        try:
            expected_receiver = parse_receiver_address(parts[3].strip())
        except VerificationInputError as err:
            await message.reply(f"❌ <b>Invalid Receiver Address:</b> {err}", parse_mode="HTML")
            return

    if input_type == InputType.TRANSACTION_HASH:
        await _handle_tx_verification(
            message=message,
            clean_tx=clean_val,
            finality_engine=finality_engine,
            user_role=user_role,
            expected_amount=expected_amount,
            expected_receiver=expected_receiver,
            db_session=db_session,
            user_id=effective_user_id,
            adapter_registry=adapter_registry,
        )
    elif input_type == InputType.WALLET_ADDRESS:
        if is_valid_tron_address(clean_val):
            status_msg = await message.reply(
                "⏳ <i>Querying TRON API for TRC-20 USDT balance...</i>",
                parse_mode="HTML",
            )
            await execute_balance_lookup(
                wallet_address=clean_val,
                user_id=effective_user_id,
                db_session=db_session,
                status_msg=status_msg,
                network=SupportedNetwork.TRON,
                adapter_registry=adapter_registry,
                balance_service=balance_service,
            )
        else:
            await _handle_address_query(
                message=message,
                clean_address=clean_val,
                balance_service=balance_service,
                db_session=db_session,
                user_role=user_role,
            )


@verification_router.callback_query(F.data.startswith("vlog:"))
async def cb_verify_log_index(
    callback: CallbackQuery,
    finality_engine: FinalityEngine,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    settings: Settings | None = None,
    user_id: int | None = None,
    adapter_registry: AdapterRegistry | None = None,
) -> None:
    """Handle interactive selection of a specific log index in multi-transfer transactions."""
    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    active_settings = settings or get_settings()
    parts = callback.data.split(":")

    net_code = "bsc"
    if len(parts) == 2:
        # Secure server-side lookup token
        token = parts[1]
        token_service = CallbackTokenService(db_session)
        try:
            payload = await token_service.resolve_and_validate(
                token=token,
                expected_action="vlog",
                user_id=caller_id,
            )
        except CallbackNotFoundError:
            await callback.answer("⚠️ Selection button not found or expired.", show_alert=True)
            return
        except CallbackExpiredError:
            await callback.answer(
                "⏳ This button has expired. Please run /verify again.", show_alert=True
            )
            return
        except CallbackUnauthorizedError:
            await callback.answer(
                "⛔ Unauthorized: Only the user who initiated this query can click this.",
                show_alert=True,
            )
            return
        except Exception as err:
            logger.warning("Error resolving vlog callback: %s", err)
            await callback.answer("Error processing selection.", show_alert=True)
            return

        tx_hash = payload["tx_hash"]
        log_index = int(payload["log_index"])
        net_code = payload.get("network", "bsc")
    elif len(parts) >= 3:
        # Legacy fallback strictly restricted to isolated test environments
        if active_settings.ENVIRONMENT != "test":
            await callback.answer(
                "⛔ Legacy verification callbacks containing raw transaction hashes are "
                "rejected in production. Please use /verify to generate a secure session.",
                show_alert=True,
            )
            return
        tx_hash = parts[1]
        try:
            log_index = int(parts[2])
        except ValueError:
            await callback.answer("Invalid log index.", show_alert=True)
            return
    else:
        await callback.answer("Invalid selection data.", show_alert=True)
        return

    await callback.answer("Verifying selected transfer log...")

    target_net = (
        SupportedNetwork(net_code)
        if net_code in [n.value for n in SupportedNetwork]
        else SupportedNetwork.BSC
    )

    if isinstance(callback.message, Message):
        await callback.message.edit_text(
            f"⏳ <i>Isolating and verifying log index #{log_index} on {target_net.name}...</i>",
            parse_mode="HTML",
        )
        try:
            if adapter_registry:
                adapter = adapter_registry.get_adapter(target_net)
                if adapter and adapter.is_enabled:
                    final_res = await adapter.verify_transaction(
                        tx_hash=tx_hash,
                        expected_log_index=log_index,
                    )
                else:
                    final_res = await finality_engine.verify_and_finalize(
                        tx_hash=tx_hash,
                        expected_log_index=log_index,
                    )
            else:
                final_res = await finality_engine.verify_and_finalize(
                    tx_hash=tx_hash,
                    expected_log_index=log_index,
                )
            text, keyboard = await _build_verification_view(
                final_res=final_res,
                user_id=caller_id,
                user_role=user_role,
                db_session=db_session,
            )
            if db_session is not None and user_role == TelegramUserRole.PUBLIC:
                rl = PersistentRateLimiter(db_session, active_settings)
                v_res = final_res.verification_result
                is_conclusive_success = (
                    final_res.final_status != DecisionStatus.UNVERIFIABLE
                    and v_res.decision_status != DecisionStatus.UNVERIFIABLE
                    and v_res.rpc_agreement is True
                    and v_res.reason_code
                    not in (
                        ReasonCode.RPC_UNAVAILABLE,
                        ReasonCode.RPC_CONFLICT,
                    )
                    and (
                        not final_res.finality_evidence
                        or final_res.finality_evidence.verification_status
                        != FinalityStatus.UNVERIFIABLE
                    )
                )
                if is_conclusive_success:
                    await rl.record_successful_verification(caller_id)

            await safe_edit_text(
                callback.message if isinstance(callback.message, Message) else None,
                text,
                parse_mode="HTML",
                reply_markup=keyboard,
                disable_web_page_preview=True,
            )
        except Exception as err:
            logger.exception("Error verifying log index callback: %s", err)
            await safe_edit_text(
                callback.message if isinstance(callback.message, Message) else None,
                "❌ <b>Verification Error:</b> Failed querying log index.",
                parse_mode="HTML",
            )


@verification_router.callback_query(F.data.startswith("net:"))
async def cb_select_verification_network(
    callback: CallbackQuery,
    finality_engine: FinalityEngine,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    adapter_registry: AdapterRegistry | None = None,
    user_id: int | None = None,
    state: FSMContext | None = None,
) -> None:
    """Handle network selection callback for transaction verification."""
    await callback.answer()
    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    parts = callback.data.split(":")
    net_code = parts[1].lower()

    target_net: SupportedNetwork | None
    if net_code == "bsc":
        target_net = SupportedNetwork.BSC
    elif net_code == "ethereum":
        target_net = SupportedNetwork.ETHEREUM
    elif net_code == "tron":
        target_net = SupportedNetwork.TRON
    else:  # auto
        target_net = None

    tx_hash: str | None = None
    if len(parts) >= 3:
        token = parts[2]
        token_service = CallbackTokenService(db_session)
        try:
            payload = await token_service.resolve_and_validate(
                token=token,
                expected_action="net",
                user_id=caller_id,
                mark_used=False,
            )
            tx_hash = payload.get("tx_hash")
        except Exception as err:
            logger.warning("Error resolving net callback token %s: %s", token, err)

    if not tx_hash and state:
        state_data = await state.get_data()
        tx_hash = state_data.get("verify_tx_hash")

    msg = callback.message if isinstance(callback.message, Message) else None

    if tx_hash:
        status_msg: Message | None = None
        if msg:
            edit_res = await safe_edit_text(
                msg,
                "⏳ <i>Verifying transaction on selected network...</i>",
                parse_mode="HTML",
            )
            status_msg = edit_res if isinstance(edit_res, Message) else msg

        await _handle_tx_verification(
            message=msg or callback.message,  # type: ignore[arg-type]
            clean_tx=tx_hash,
            finality_engine=finality_engine,
            user_role=user_role,
            db_session=db_session,
            user_id=caller_id,
            adapter_registry=adapter_registry,
            target_network=target_net,
            status_msg=status_msg,
        )
    else:
        # User selected network before sending TXID
        if state:
            if target_net:
                await state.update_data(chosen_network=target_net.value)
                net_cfg = NETWORK_CONFIGS.get(target_net)
                disp_name = net_cfg.display_name if net_cfg else target_net.name
                prompt_text = (
                    f"<b>VERIFY USDT — {disp_name.upper()}</b>\n\n"
                    f"Send your transaction ID (TXID) on <b>{disp_name}</b>.\n"
                    f"<i>Only {disp_name} will be queried.</i>"
                )
            else:
                await state.update_data(chosen_network=None)
                prompt_text = "<b>VERIFY USDT</b>\n\nSend your transaction ID (TXID)."
            await state.set_state(UserState.waiting_for_txid)
            if msg:
                await safe_edit_text(
                    msg,
                    prompt_text,
                    parse_mode="HTML",
                    reply_markup=get_verify_prompt_keyboard(),
                )


@verification_router.callback_query(F.data.startswith("vtx:"))
async def cb_verify_transaction_from_address(
    callback: CallbackQuery,
    finality_engine: FinalityEngine,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    settings: Settings | None = None,
    user_id: int | None = None,
) -> None:
    """Handle interactive selection of a specific transaction from address history."""
    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    active_settings = settings or get_settings()
    parts = callback.data.split(":")
    if len(parts) < 2:
        await callback.answer("Invalid transaction data.", show_alert=True)
        return

    identifier = parts[1]
    if len(identifier) == 24:
        # Secure server-side lookup token
        token_service = CallbackTokenService(db_session)
        try:
            payload = await token_service.resolve_and_validate(
                token=identifier,
                expected_action="vtx",
                user_id=caller_id,
            )
        except CallbackNotFoundError:
            await callback.answer("⚠️ Transaction button not found or expired.", show_alert=True)
            return
        except CallbackExpiredError:
            await callback.answer(
                "⏳ This button has expired. Please run /verify again.", show_alert=True
            )
            return
        except CallbackUnauthorizedError:
            await callback.answer(
                "⛔ Unauthorized: Only the user who initiated this query can click this.",
                show_alert=True,
            )
            return
        except Exception as err:
            logger.warning("Error resolving vtx callback: %s", err)
            await callback.answer("Error processing transaction query.", show_alert=True)
            return

        tx_hash = payload["tx_hash"]
    else:
        # Legacy fallback strictly restricted to isolated test environments
        if active_settings.ENVIRONMENT != "test":
            await callback.answer(
                "⛔ Legacy transaction callbacks containing raw transaction hashes are "
                "rejected in production. Please use /verify to generate a secure session.",
                show_alert=True,
            )
            return
        tx_hash = identifier

    await callback.answer("Loading transaction verification...")

    if isinstance(callback.message, Message):
        await callback.message.edit_text(
            f"⏳ <i>Verifying transaction <code>{tx_hash[:16]}...</code> on-chain...</i>",
            parse_mode="HTML",
        )
        try:
            final_res = await finality_engine.verify_and_finalize(tx_hash=tx_hash)
            text, keyboard = await _build_verification_view(
                final_res=final_res,
                user_id=caller_id,
                user_role=user_role,
                db_session=db_session,
            )
            await callback.message.edit_text(
                text,
                parse_mode="HTML",
                reply_markup=keyboard,
                disable_web_page_preview=True,
            )
        except Exception as err:
            logger.exception("Error verifying transaction callback: %s", err)
            await callback.message.edit_text(
                "❌ <b>Verification Error:</b> Failed querying transaction evidence.",
                parse_mode="HTML",
            )


@verification_router.message(
    UserState.waiting_for_network_selection, F.text & ~F.text.startswith("/")
)
async def handle_state_waiting_network_selection(
    message: Message,
    state: FSMContext,
    finality_engine: FinalityEngine,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    user_id: int | None = None,
    adapter_registry: AdapterRegistry | None = None,
    settings: Settings | None = None,
) -> None:
    """Handle message input when user is prompted to select a network."""
    raw_text = (message.text or "").strip()
    try:
        input_type, clean_val = classify_and_parse_input(raw_text)
        if input_type != InputType.TRANSACTION_HASH:
            raise VerificationInputError("Input is not a transaction hash.")
    except VerificationInputError:
        # Zero RPC calls on invalid input
        await message.reply(
            format_invalid_txid_message(raw_text),
            parse_mode="HTML",
            reply_markup=get_invalid_input_keyboard(retry_callback=CB_MENU_VERIFY_TXID),
        )
        return

    # If the user typed a valid TXID directly instead of clicking network button:
    active_settings = settings or get_settings()
    enabled_adapters = adapter_registry.get_enabled_adapters() if adapter_registry else []
    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)

    # In single-network mode (e.g. BSC-only baseline), default directly to that network
    if len(enabled_adapters) <= 1:
        await state.clear()
        target_net = enabled_adapters[0].network_id if enabled_adapters else SupportedNetwork.BSC
        await _handle_tx_verification(
            message=message,
            clean_tx=clean_val,
            finality_engine=finality_engine,
            user_role=user_role,
            db_session=db_session,
            user_id=effective_user_id,
            adapter_registry=adapter_registry,
            target_network=target_net,
            settings=active_settings,
        )
        return

    # Multi-chain mode: prompt user to select network for this submitted TXID
    token_service = CallbackTokenService(db_session) if db_session is not None else None
    tok = None
    if token_service:
        tok = await token_service.create_token(
            action="net",
            user_id=effective_user_id,
            payload={"tx_hash": clean_val},
            ttl_seconds=900,
        )
    clean_tx_disp = f"{clean_val[:10]}...{clean_val[-8:]}" if len(clean_val) >= 18 else clean_val
    prompt_text = (
        "<b>SELECT NETWORK</b>\n\n"
        f"Transaction ID: <code>{html.escape(clean_tx_disp)}</code>\n\n"
        "Select the blockchain network to verify on:"
    )
    await message.reply(
        prompt_text,
        parse_mode="HTML",
        reply_markup=get_network_selection_keyboard(token=tok),
    )


@verification_router.message(UserState.waiting_for_txid, F.text & ~F.text.startswith("/"))
async def handle_state_waiting_txid(
    message: Message,
    state: FSMContext,
    finality_engine: FinalityEngine,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    user_id: int | None = None,
    adapter_registry: AdapterRegistry | None = None,
) -> None:
    """Handle TXID input while user is in waiting_for_txid state."""
    state_data = await state.get_data()
    chosen_net_str = state_data.get("chosen_network")
    target_net = SupportedNetwork(chosen_net_str) if chosen_net_str else None
    await state.clear()
    raw_text = (message.text or "").strip()
    try:
        input_type, clean_val = classify_and_parse_input(raw_text)
        if input_type != InputType.TRANSACTION_HASH:
            raise VerificationInputError("Input is not a transaction hash.")
    except VerificationInputError:
        # Zero RPC calls on invalid input!
        await message.reply(
            format_invalid_txid_message(raw_text),
            parse_mode="HTML",
            reply_markup=get_invalid_input_keyboard(retry_callback=CB_MENU_VERIFY_TXID),
        )
        return

    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)
    await _handle_tx_verification(
        message=message,
        clean_tx=clean_val,
        finality_engine=finality_engine,
        user_role=user_role,
        db_session=db_session,
        user_id=effective_user_id,
        adapter_registry=adapter_registry,
        target_network=target_net,
    )


@verification_router.message(UserState.waiting_for_address, F.text & ~F.text.startswith("/"))
async def handle_state_waiting_address(
    message: Message,
    state: FSMContext,
    balance_service: BalanceService,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    user_id: int | None = None,
    adapter_registry: AdapterRegistry | None = None,
) -> None:
    """Handle wallet address input while user is in waiting_for_address state."""
    await state.clear()
    raw_text = (message.text or "").strip()
    try:
        input_type, clean_val = classify_and_parse_input(raw_text)
        if input_type != InputType.WALLET_ADDRESS:
            raise VerificationInputError("Input is not a recognized wallet address.")
    except VerificationInputError:
        # Zero RPC calls and zero quota consumption on invalid input!
        await message.reply(
            format_invalid_wallet_message(raw_text),
            parse_mode="HTML",
            reply_markup=get_invalid_input_keyboard(retry_callback=CB_MENU_BALANCE),
        )
        return

    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)

    if is_valid_tron_address(clean_val):
        status_msg = await message.reply(
            "⏳ <i>Querying TRON API for TRC-20 USDT balance...</i>",
            parse_mode="HTML",
        )
        await execute_balance_lookup(
            wallet_address=clean_val,
            user_id=effective_user_id,
            db_session=db_session,
            status_msg=status_msg,
            network=SupportedNetwork.TRON,
            adapter_registry=adapter_registry,
            balance_service=balance_service,
        )
        return

    eth_enabled = adapter_registry is not None and adapter_registry.is_network_enabled(
        SupportedNetwork.ETHEREUM
    )
    if eth_enabled:
        await state.set_state(UserState.waiting_for_balance_network)
        await state.update_data(balance_wallet=clean_val)
        short_addr = _truncate_addr(clean_val)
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
        wallet_address=clean_val,
        user_id=effective_user_id,
        db_session=db_session,
        status_msg=status_msg,
        network=SupportedNetwork.BSC,
        adapter_registry=adapter_registry,
        balance_service=balance_service,
    )


@verification_router.message(F.text & ~F.text.startswith("/"))
async def handle_direct_raw_query(
    message: Message,
    finality_engine: FinalityEngine,
    balance_service: BalanceService,
    db_session: AsyncSession,
    user_role: TelegramUserRole,
    user_id: int | None = None,
    adapter_registry: AdapterRegistry | None = None,
    state: FSMContext | None = None,
) -> None:
    """Direct text input handler allowing users to paste a raw TXID or wallet address directly."""
    if not message.text:
        return

    raw_text = message.text.strip()
    is_explorer = any(
        domain in raw_text.lower() for domain in ("bscscan.com", "etherscan.io", "tronscan.org")
    )
    is_hash_len = len(raw_text) in (64, 66)
    is_addr_len = len(raw_text) in (34, 40, 42)
    if not (is_hash_len or is_addr_len or is_explorer):
        return

    try:
        input_type, clean_val = classify_and_parse_input(raw_text)
    except VerificationInputError:
        return

    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)

    if input_type == InputType.TRANSACTION_HASH:
        await _handle_tx_verification(
            message=message,
            clean_tx=clean_val,
            finality_engine=finality_engine,
            user_role=user_role,
            db_session=db_session,
            user_id=effective_user_id,
            adapter_registry=adapter_registry,
        )
    elif input_type == InputType.WALLET_ADDRESS:
        if is_valid_tron_address(clean_val):
            status_msg = await message.reply(
                "⏳ <i>Querying TRON API for TRC-20 USDT balance...</i>",
                parse_mode="HTML",
            )
            await execute_balance_lookup(
                wallet_address=clean_val,
                user_id=effective_user_id,
                db_session=db_session,
                status_msg=status_msg,
                network=SupportedNetwork.TRON,
                adapter_registry=adapter_registry,
                balance_service=balance_service,
            )
        else:
            if user_role == TelegramUserRole.PUBLIC and state:
                await state.set_state(UserState.waiting_for_balance_network)
                await state.update_data(balance_wallet=clean_val)
                short_addr = _truncate_addr(clean_val)
                await message.reply(
                    f"<b>SELECT NETWORK</b>\n\n"
                    f"Wallet: <code>{short_addr}</code>\n\n"
                    "Select which network to query for USDT balance:",
                    parse_mode="HTML",
                    reply_markup=get_balance_network_selection_keyboard(),
                )
            else:
                await _handle_address_query(
                    message=message,
                    clean_address=clean_val,
                    balance_service=balance_service,
                    db_session=db_session,
                    user_role=user_role,
                )


@verification_router.callback_query(F.data.startswith("chk_addr:"))
async def cb_check_address_from_token(
    callback: CallbackQuery,
    user_id: int,
    db_session: AsyncSession,
    balance_service: BalanceService,
) -> None:
    """Handle Check Sender / Check Receiver action button via secure token."""
    if not callback.data:
        return

    parts = callback.data.split(":", 1)
    if len(parts) < 2:
        await callback.answer("Invalid address action data.", show_alert=True)
        return

    token = parts[1]
    token_service = CallbackTokenService(db_session)
    try:
        payload = await token_service.resolve_and_validate(
            token=token,
            expected_action="chk_addr",
            user_id=user_id,
        )
    except CallbackUnauthorizedError:
        await callback.answer(
            "⛔ Unauthorized: Only the user who initiated this query can click this.",
            show_alert=True,
        )
        return
    except CallbackExpiredError:
        await callback.answer("⏳ This button has expired. Please verify again.", show_alert=True)
        return
    except CallbackNotFoundError:
        await callback.answer("⚠️ Address button not found or expired.", show_alert=True)
        return

    addr = payload.get("address")
    if not addr or not isinstance(callback.message, Message):
        await callback.answer("Address data unavailable.", show_alert=True)
        return

    await callback.answer("Loading address details...")
    await _handle_address_query(
        message=callback.message,
        clean_address=addr,
        balance_service=balance_service,
        db_session=db_session,
        user_role=TelegramUserRole.PUBLIC,
    )


@verification_router.callback_query(F.data.startswith("minfo:"))
async def handle_more_info_callback(
    callback: CallbackQuery,
    db_session: AsyncSession,
    user_id: int | None = None,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle 📋 More Info callback securely via server-side token reference."""
    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    token = callback.data.split(":", 1)[1]

    token_service = CallbackTokenService(db_session)
    try:
        payload = await token_service.resolve_and_validate(
            token=token,
            expected_action="minfo",
            user_id=caller_id,
            mark_used=False,
        )
    except CallbackUnauthorizedError:
        await callback.answer(
            "⛔ Access Denied: You cannot view details for another user's verification.",
            show_alert=True,
        )
        return
    except CallbackExpiredError:
        await callback.answer(
            "⚠️ Session expired. Please re-verify the transaction.",
            show_alert=True,
        )
        return
    except CallbackError as err:
        logger.warning("Callback validation error for minfo token %s: %s", token, err)
        await callback.answer("❌ Invalid or expired verification reference.", show_alert=True)
        return

    more_info_text = format_verification_more_info(payload)
    keyboard = get_more_info_keyboard(token=token)

    if callback.message and isinstance(callback.message, Message):
        await callback.message.edit_text(
            more_info_text,
            parse_mode="HTML",
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )
    await callback.answer()


@verification_router.callback_query(F.data.startswith("bresult:"))
async def handle_back_to_result_callback(
    callback: CallbackQuery,
    db_session: AsyncSession,
    user_id: int | None = None,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle ⬅️ Back to Result callback restoring the simplified verification view."""
    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    token = callback.data.split(":", 1)[1]

    token_service = CallbackTokenService(db_session)
    try:
        payload = await token_service.resolve_and_validate(
            token=token,
            expected_action="minfo",
            user_id=caller_id,
            mark_used=False,
        )
    except CallbackUnauthorizedError:
        await callback.answer(
            "⛔ Access Denied: You cannot navigate another user's verification.",
            show_alert=True,
        )
        return
    except CallbackExpiredError:
        await callback.answer(
            "⚠️ Session expired. Please re-verify the transaction.",
            show_alert=True,
        )
        return
    except CallbackError as err:
        logger.warning("Callback validation error for bresult token %s: %s", token, err)
        await callback.answer("❌ Invalid or expired verification reference.", show_alert=True)
        return

    result_text = format_public_verification_result_from_data(payload)
    keyboard = build_public_verification_keyboard(token=token)

    if callback.message and isinstance(callback.message, Message):
        await callback.message.edit_text(
            result_text,
            parse_mode="HTML",
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )
    await callback.answer()
