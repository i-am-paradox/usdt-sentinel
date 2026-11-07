"""Payment allocation command handler (/allocate) with confirmation step."""

import logging
import uuid

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import format_allocation_result
from guardian.core.config import Settings, get_settings
from guardian.security.callback_service import (
    CallbackAlreadyUsedError,
    CallbackExpiredError,
    CallbackNotFoundError,
    CallbackTokenService,
    CallbackUnauthorizedError,
)
from guardian.storage.models import PaymentStatus, TelegramUserRole
from guardian.storage.payment_service import PaymentService
from guardian.verification.finality import FinalityEngine
from guardian.verification.parser import VerificationInputError, parse_tx_hash

logger = logging.getLogger("guardian.telegram_bot.allocate_handler")
allocate_router = Router(name="allocate")


@allocate_router.message(Command("allocate"))
async def cmd_allocate(
    message: Message,
    db_session: AsyncSession,
    user_id: int | None = None,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle /allocate <invoice_id> <tx_hash> [log_index] with confirmation step (restricted)."""
    if user_role == TelegramUserRole.PUBLIC:
        await message.reply(
            "⛔ <b>Access Denied:</b> Payment allocation is restricted to administrators.",
            parse_mode="HTML",
        )
        return

    if not message.text:
        return

    effective_user_id = user_id or (message.from_user.id if message.from_user else 0)

    parts = message.text.split()
    if len(parts) < 3:
        await message.reply(
            "ℹ️ <b>Usage:</b>\n"
            "<code>/allocate &lt;invoice_id&gt; &lt;tx_hash&gt; [log_index]</code>\n\n"
            "<i>Example:</i>\n"
            "<code>/allocate a1b2c3d4-... 0x1111...1111 0</code>",
            parse_mode="HTML",
        )
        return

    raw_invoice_id = parts[1].strip()
    try:
        invoice_uuid = uuid.UUID(raw_invoice_id)
    except ValueError:
        await message.reply(
            f"❌ <b>Invalid Invoice ID:</b> '{raw_invoice_id}' is not a valid UUID.",
            parse_mode="HTML",
        )
        return

    raw_tx = parts[2].strip()
    try:
        clean_tx = parse_tx_hash(raw_tx)
    except VerificationInputError as err:
        await message.reply(
            f"❌ <b>Invalid Transaction Hash:</b> {err}",
            parse_mode="HTML",
        )
        return

    log_index = 0
    if len(parts) >= 4:
        try:
            log_index = int(parts[3].strip())
            if log_index < 0:
                raise ValueError
        except ValueError:
            await message.reply(
                f"❌ <b>Invalid Log Index:</b> '{parts[3]}' must be a non-negative integer.",
                parse_mode="HTML",
            )
            return

    service = PaymentService(db_session)
    payment = await service.get_payment(invoice_uuid)
    if not payment:
        await message.reply(
            f"❌ <b>Invoice Not Found:</b> Invoice <code>{invoice_uuid}</code> does not exist.",
            parse_mode="HTML",
        )
        return

    if payment.status == PaymentStatus.PAID:
        await message.reply(
            f"ℹ️ <b>Invoice Already Paid:</b>\n"
            f"Invoice <code>{invoice_uuid}</code> is already settled.",
            parse_mode="HTML",
        )
        return

    if payment.status == PaymentStatus.CANCELLED:
        await message.reply(
            f"❌ <b>Invoice Cancelled:</b>\n"
            f"Cancelled invoice <code>{invoice_uuid}</code> cannot be allocated.",
            parse_mode="HTML",
        )
        return

    # Create explicit confirmation markup using opaque, server-side lookup token
    token_service = CallbackTokenService(db_session)
    token = await token_service.create_token(
        action="alloc",
        user_id=effective_user_id,
        payload={
            "invoice_id": str(payment.id),
            "tx_hash": clean_tx,
            "log_index": log_index,
        },
        ttl_seconds=900,
    )
    cb_data = f"alloc:{token}"

    keyboard = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Confirm Allocation",
                    callback_data=cb_data,
                    style="success",
                ),
                InlineKeyboardButton(
                    text="❌ Cancel",
                    callback_data="alloc_cancel",
                    style="danger",
                ),
            ]
        ]
    )

    confirm_text = (
        "⚠️ <b>CONFIRM PAYMENT ALLOCATION</b>\n\n"
        f"<b>Invoice ID:</b> <code>{payment.id}</code>\n"
        f"<b>Expected Amount:</b> <b>{payment.expected_amount_usdt} USDT</b>\n"
        f"<b>Transaction Hash:</b> <code>{clean_tx}</code>\n"
        f"<b>Log Index:</b> <code>{log_index}</code>\n\n"
        "<i>Proceed with on-chain finality verification and atomic ledger allocation?</i>"
    )
    await message.reply(confirm_text, parse_mode="HTML", reply_markup=keyboard)


@allocate_router.callback_query(F.data.startswith("alloc:"))
async def callback_confirm_allocation(
    callback: CallbackQuery,
    user_role: TelegramUserRole,
    db_session: AsyncSession,
    finality_engine: FinalityEngine,
    settings: Settings | None = None,
    user_id: int | None = None,
) -> None:
    """Execute allocation upon user confirmation."""
    if user_role not in (TelegramUserRole.OWNER, TelegramUserRole.ADMIN, TelegramUserRole.OPERATOR):
        await callback.answer("Permission Denied: Cannot allocate payments.", show_alert=True)
        return

    if not callback.data:
        return

    caller_id = user_id or (callback.from_user.id if callback.from_user else 0)
    active_settings = settings or get_settings()
    parts = callback.data.split(":")

    callback_token: str | None = None
    if len(parts) == 2:
        # Secure server-side lookup token
        token = parts[1]
        token_service = CallbackTokenService(db_session)
        try:
            # Validate token without prematurely consuming it
            payload = await token_service.resolve_and_validate(
                token=token,
                expected_action="alloc",
                user_id=caller_id,
                mark_used=False,
            )
        except CallbackNotFoundError:
            await callback.answer("⚠️ Allocation session not found or expired.", show_alert=True)
            return
        except CallbackExpiredError:
            await callback.answer(
                "⏳ Allocation session expired. Please run /allocate again.", show_alert=True
            )
            return
        except CallbackUnauthorizedError:
            await callback.answer(
                "⛔ Unauthorized: Only the initiator can confirm this allocation.",
                show_alert=True,
            )
            return
        except CallbackAlreadyUsedError:
            await callback.answer("⚠️ This allocation has already been executed.", show_alert=True)
            return
        except Exception as err:
            logger.warning("Allocation token validation error: %s", err)
            await callback.answer("Error processing allocation.", show_alert=True)
            return

        inv_uuid = uuid.UUID(payload["invoice_id"])
        tx_hash = payload["tx_hash"]
        log_index = int(payload["log_index"])
        callback_token = token
    elif len(parts) == 4:
        # Legacy fallback strictly restricted to isolated test environments
        if active_settings.ENVIRONMENT != "test":
            await callback.answer(
                "⛔ Legacy allocation callbacks containing raw parameters are "
                "rejected in production. Please use /allocate to generate a secure session.",
                show_alert=True,
            )
            return
        _, raw_inv_id, tx_hash, raw_log_idx = parts
        try:
            inv_uuid = uuid.UUID(raw_inv_id)
            log_index = int(raw_log_idx)
        except ValueError:
            await callback.answer("Invalid parameters.", show_alert=True)
            return
    else:
        await callback.answer("Malformed allocation request.", show_alert=True)
        return

    await callback.answer("Verifying finality and allocating...")
    if callback.message and isinstance(callback.message, Message):
        await callback.message.edit_text(
            "⏳ <i>Validating on-chain finality and executing database transaction...</i>",
            parse_mode="HTML",
        )

    service = PaymentService(db_session, finality_engine=finality_engine)
    try:
        alloc_res = await service.allocate_verified_transfer(
            payment_id=inv_uuid,
            tx_hash=tx_hash,
            log_index=log_index,
            callback_token=callback_token,
            callback_user_id=caller_id,
        )
        updated_payment = await service.get_payment(inv_uuid)
        result_text = format_allocation_result(alloc_res, updated_payment)
        if callback.message and isinstance(callback.message, Message):
            await callback.message.edit_text(result_text, parse_mode="HTML")
    except Exception as err:
        logger.exception("Error executing allocation: %s", err)
        if callback.message and isinstance(callback.message, Message):
            await callback.message.edit_text(
                "❌ <b>Allocation Error:</b> An unexpected error occurred while processing "
                "the allocation. Please check system logs.",
                parse_mode="HTML",
            )


@allocate_router.callback_query(F.data == "alloc_cancel")
async def callback_cancel_allocation(callback: CallbackQuery) -> None:
    """Cancel allocation confirmation."""
    await callback.answer("Allocation cancelled.")
    if callback.message and isinstance(callback.message, Message):
        await callback.message.edit_text(
            "❌ <b>Allocation Cancelled.</b> No changes were made.",
            parse_mode="HTML",
        )
