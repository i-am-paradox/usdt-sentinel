"""Server-side RBAC authorization and private-chat enforcement middleware for aiogram 3."""

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from aiogram import BaseMiddleware
from aiogram.types import CallbackQuery, Message, TelegramObject
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from guardian.core.config import Settings
from guardian.security.telegram_auth import (
    ACCESS_DENIED_MESSAGE,
    PRIVATE_CHAT_ONLY_MESSAGE,
    ROLE_PERMISSIONS,
    TelegramAuthService,
)

logger = logging.getLogger("guardian.telegram_bot.auth_middleware")


class AuthorizationMiddleware(BaseMiddleware):
    """Enforces private-chat only rules, server-side RBAC, and Default-DENY."""

    def __init__(
        self,
        session_maker: async_sessionmaker[AsyncSession],
        settings: Settings,
    ) -> None:
        super().__init__()
        self.session_maker = session_maker
        self.settings = settings

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        # Extract message or callback query
        msg: Message | None = None
        cb: CallbackQuery | None = None
        user_id: int | None = None
        chat_type: str | None = None

        if isinstance(event, Message):
            msg = event
            user_id = event.from_user.id if event.from_user else None
            chat_type = event.chat.type if event.chat else None
        elif isinstance(event, CallbackQuery):
            cb = event
            user_id = event.from_user.id if event.from_user else None
            if event.message:
                chat_type = event.message.chat.type

        if user_id is None:
            logger.warning("Dropped Telegram update without from_user ID")
            return None

        if chat_type and chat_type != "private":
            logger.warning(
                "Rejected command from user %d in non-private chat type '%s'",
                user_id,
                chat_type,
            )
            if msg:
                await msg.reply(PRIVATE_CHAT_ONLY_MESSAGE)
            elif cb:
                await cb.answer(PRIVATE_CHAT_ONLY_MESSAGE, show_alert=True)
            return None

        async with self.session_maker() as session:
            auth_service = TelegramAuthService(session, settings=self.settings)
            role = await auth_service.get_user_role(user_id)

            if role is None:
                logger.warning("Access denied: User %d has no authorized role", user_id)
                if msg:
                    await msg.reply(ACCESS_DENIED_MESSAGE)
                elif cb:
                    await cb.answer(ACCESS_DENIED_MESSAGE, show_alert=True)
                return None

            if msg and msg.text and msg.text.startswith("/"):
                raw_cmd = msg.text.split()[0].lstrip("/").split("@")[0].lower()
                allowed_cmds = ROLE_PERMISSIONS.get(role, set())
                if raw_cmd not in allowed_cmds:
                    logger.warning(
                        "Permission denied: User %d with role %s attempted /%s",
                        user_id,
                        role.value,
                        raw_cmd,
                    )
                    await msg.reply(
                        f"⛔ <b>Permission Denied</b>\n"
                        f"Your role (<b>{role.value}</b>) is not authorized to execute "
                        f"<code>/{raw_cmd}</code>.",
                        parse_mode="HTML",
                    )
                    return None

            data["user_role"] = role
            data["user_id"] = user_id
            data["auth_service"] = auth_service
            data["db_session"] = session

            return await handler(event, data)
