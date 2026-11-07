"""In-memory sliding-window rate limiting middleware for USDT Guardian Pro Telegram Bot."""

import logging
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

from aiogram import BaseMiddleware
from aiogram.types import CallbackQuery, Message, TelegramObject

from guardian.storage.models import TelegramUserRole

logger = logging.getLogger("guardian.telegram_bot.rate_limit")


class RateLimitMiddleware(BaseMiddleware):
    """Enforces tiered per-user sliding window request rate limiting."""

    def __init__(
        self,
        rate_limit_count: int = 15,
        window_seconds: float = 10.0,
        public_rate_limit_count: int = 15,
        public_window_seconds: float = 60.0,
    ) -> None:
        super().__init__()
        self.rate_limit_count = rate_limit_count
        self.window_seconds = window_seconds
        self.public_rate_limit_count = public_rate_limit_count
        self.public_window_seconds = public_window_seconds
        self._user_requests: dict[int, list[float]] = defaultdict(list)

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        user_id: int | None = None
        if isinstance(event, Message) and event.from_user:
            user_id = event.from_user.id
        elif isinstance(event, CallbackQuery) and event.from_user:
            user_id = event.from_user.id

        if user_id is None:
            return await handler(event, data)

        role = data.get("user_role")
        is_public = role == TelegramUserRole.PUBLIC

        limit_count = self.public_rate_limit_count if is_public else self.rate_limit_count
        window = self.public_window_seconds if is_public else self.window_seconds

        now = time.time()
        cutoff = now - window

        # Clean old timestamps
        timestamps = [t for t in self._user_requests[user_id] if t > cutoff]
        if len(timestamps) >= limit_count:
            logger.warning(
                "Rate limit exceeded for user %d (role=%s, %d reqs in %.1fs)",
                user_id,
                role.value if role else "UNKNOWN",
                len(timestamps),
                window,
            )
            if isinstance(event, Message):
                await event.reply(
                    f"⚠️ <b>Rate limit exceeded.</b> "
                    f"Please wait before sending another request "
                    f"(Limit: {limit_count} per {int(window)}s).",
                    parse_mode="HTML",
                )
            elif isinstance(event, CallbackQuery):
                await event.answer(
                    f"⚠️ Rate limit exceeded. Please wait "
                    f"(Limit: {limit_count} per {int(window)}s).",
                    show_alert=True,
                )
            return None

        timestamps.append(now)
        self._user_requests[user_id] = timestamps

        return await handler(event, data)
