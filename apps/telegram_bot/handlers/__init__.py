"""Handlers package for USDT Guardian Pro Telegram Bot."""

from apps.telegram_bot.handlers.admin import admin_router
from apps.telegram_bot.handlers.allocate import allocate_router
from apps.telegram_bot.handlers.balance import balance_router
from apps.telegram_bot.handlers.common import common_router
from apps.telegram_bot.handlers.history import history_router
from apps.telegram_bot.handlers.invoice import invoice_router
from apps.telegram_bot.handlers.verification import verification_router

__all__ = [
    "common_router",
    "verification_router",
    "balance_router",
    "invoice_router",
    "allocate_router",
    "history_router",
    "admin_router",
]
