"""History, Pending, and Report command handlers for USDT Guardian Pro.

Enforces role-based security: strictly restricted to non-public users (admin, owner, operator).
"""

from __future__ import annotations

import logging
import uuid

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.types import Message
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import (
    format_history_message,
    format_pending_message,
    format_report_message,
)
from apps.telegram_bot.keyboards import MENU_HISTORY, get_back_to_menu_keyboard
from guardian.security.telegram_auth import ACCESS_DENIED_MESSAGE
from guardian.storage.models import (
    ChainEvent,
    PaymentStatus,
    TelegramUserRole,
    VerificationEvidence,
)
from guardian.storage.payment_service import PaymentService

logger = logging.getLogger("guardian.telegram_bot.history_handler")
history_router = Router(name="history")


@history_router.message(Command("history"))
@history_router.message(F.text.in_({MENU_HISTORY, "History"}))
async def cmd_history(
    message: Message,
    db_session: AsyncSession,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle /history command displaying recent payments (restricted)."""
    if user_role == TelegramUserRole.PUBLIC:
        await message.reply(
            f"⛔ <b>Access Denied:</b> {ACCESS_DENIED_MESSAGE}",
            parse_mode="HTML",
        )
        return

    service = PaymentService(db_session)
    payments = await service.list_payments(limit=15)
    text = format_history_message(payments)
    await message.reply(text, parse_mode="HTML", reply_markup=get_back_to_menu_keyboard())


@history_router.message(Command("pending"))
async def cmd_pending(
    message: Message,
    db_session: AsyncSession,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle /pending command displaying invoices awaiting settlement (restricted)."""
    if user_role == TelegramUserRole.PUBLIC:
        await message.reply(
            f"⛔ <b>Access Denied:</b> {ACCESS_DENIED_MESSAGE}",
            parse_mode="HTML",
        )
        return

    service = PaymentService(db_session)
    payments = await service.list_payments(status=PaymentStatus.OPEN, limit=15)
    text = format_pending_message(payments)
    await message.reply(text, parse_mode="HTML", reply_markup=get_back_to_menu_keyboard())


@history_router.message(Command("report"))
async def cmd_report(
    message: Message,
    db_session: AsyncSession,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle /report <tx_hash_or_event_id> command displaying immutable evidence (restricted)."""
    if user_role == TelegramUserRole.PUBLIC:
        await message.reply(
            f"⛔ <b>Access Denied:</b> {ACCESS_DENIED_MESSAGE}",
            parse_mode="HTML",
        )
        return

    if not message.text:
        return

    parts = message.text.split()
    if len(parts) < 2:
        await message.reply(
            "ℹ️ <b>Usage:</b> <code>/report &lt;tx_hash_or_chain_event_id&gt;</code>\n\n"
            "<i>Example:</i> <code>/report 0x1111...1111</code>",
            parse_mode="HTML",
        )
        return

    query_str = parts[1].strip()

    # Try UUID query first
    event: ChainEvent | None = None
    try:
        ev_uuid = uuid.UUID(query_str)
        stmt = select(ChainEvent).where(ChainEvent.id == ev_uuid)
        event = (await db_session.execute(stmt)).scalar_one_or_none()
    except ValueError:
        pass

    # If not UUID, query by tx_hash
    if not event:
        clean_tx = query_str.lower()
        stmt = select(ChainEvent).where(ChainEvent.tx_hash == clean_tx).limit(1)
        event = (await db_session.execute(stmt)).scalar_one_or_none()

    if not event:
        await message.reply(
            f"❌ <b>Report Not Found:</b>\n"
            f"No on-chain event found matching <code>{query_str}</code>.",
            parse_mode="HTML",
        )
        return

    # Fetch corresponding VerificationEvidence
    stmt_ev = select(VerificationEvidence).where(VerificationEvidence.chain_event_id == event.id)
    evidence = (await db_session.execute(stmt_ev)).scalar_one_or_none()

    text = format_report_message(event, evidence)
    await message.reply(text, parse_mode="HTML")
