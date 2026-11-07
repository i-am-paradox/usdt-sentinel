"""Update deduplication middleware protecting against repeated Telegram delivery."""

import logging
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from typing import Any

from aiogram import BaseMiddleware
from aiogram.types import TelegramObject, Update

logger = logging.getLogger("guardian.telegram_bot.dedup")


class DeduplicationMiddleware(BaseMiddleware):
    """Prevents processing the same Telegram update multiple times."""

    def __init__(self, max_cached_updates: int = 10_000) -> None:
        super().__init__()
        self.max_cached_updates = max_cached_updates
        self._seen_updates: OrderedDict[int, bool] = OrderedDict()

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        update: Update | None = event if isinstance(event, Update) else data.get("event_update")
        if update and update.update_id is not None:
            up_id = update.update_id
            if up_id in self._seen_updates:
                logger.warning(
                    "Duplicate Telegram update %d dropped by DeduplicationMiddleware", up_id
                )
                return None

            self._seen_updates[up_id] = True
            if len(self._seen_updates) > self.max_cached_updates:
                self._seen_updates.popitem(last=False)

        return await handler(event, data)
