"""Invoice creation command handler (/invoice) for USDT Guardian Pro."""

import logging
import uuid
from decimal import Decimal, InvalidOperation

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import Message
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import format_invoice_message
from guardian.core.config import Settings
from guardian.storage.models import TelegramUserRole
from guardian.storage.payment_service import CreatePaymentRequest, PaymentService
from guardian.verification.parser import VerificationInputError, usdt_to_base_units

logger = logging.getLogger("guardian.telegram_bot.invoice_handler")
invoice_router = Router(name="invoice")


@invoice_router.message(Command("invoice"))
async def cmd_invoice(
    message: Message,
    user_id: int,
    db_session: AsyncSession,
    settings: Settings,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle /invoice <amount> command creating a new payment invoice (restricted)."""
    if user_role == TelegramUserRole.PUBLIC:
        await message.reply(
            "⛔ <b>Access Denied:</b> Invoice generation is restricted to administrators.",
            parse_mode="HTML",
        )
        return

    if not message.text:
        return

    parts = message.text.split()
    if len(parts) < 2:
        await message.reply(
            "ℹ️ <b>Usage:</b> <code>/invoice &lt;amount_usdt&gt; [expires_in_seconds]</code>\n\n"
            "<i>Example:</i> <code>/invoice 50.00</code>",
            parse_mode="HTML",
        )
        return

    raw_amount = parts[1].strip()
    try:
        amount_dec = Decimal(raw_amount)
        if amount_dec <= 0:
            await message.reply(
                "❌ <b>Invalid Amount:</b> Invoice amount must be strictly greater than zero.",
                parse_mode="HTML",
            )
            return
        # Test 18 decimal places limit
        usdt_to_base_units(amount_dec)
    except VerificationInputError as err:
        await message.reply(
            f"❌ <b>Invalid Precision:</b> {err}",
            parse_mode="HTML",
        )
        return
    except (InvalidOperation, ValueError):
        await message.reply(
            f"❌ <b>Invalid Amount Format:</b> '{raw_amount}' is not a valid decimal number.",
            parse_mode="HTML",
        )
        return

    expires_in_secs: int | None = 3600  # Default 1 hour
    if len(parts) >= 3:
        try:
            expires_in_secs = int(parts[2].strip())
            if expires_in_secs <= 0:
                expires_in_secs = None
        except ValueError:
            pass

    service = PaymentService(db_session)
    wallet = await service.register_wallet(
        address=settings.WATCH_RECEIVING_WALLET,
        label="Merchant Receiving Wallet",
    )

    idem_key = f"tg-{user_id}-{uuid.uuid4().hex[:12]}"
    req = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=amount_dec,
        idempotency_key=idem_key,
        expires_in_seconds=expires_in_secs,
    )

    try:
        payment, is_new = await service.create_payment(req)
        reply_text = format_invoice_message(payment)
        await message.reply(reply_text, parse_mode="HTML")
    except Exception as err:
        logger.exception("Failed creating invoice: %s", err)
        await message.reply(
            "❌ <b>Invoice Creation Failed:</b> An error occurred while generating the invoice. "
            "Please check system logs.",
            parse_mode="HTML",
        )
