"""Server-side callback registry and security token service for Telegram inline keyboards.

Guarantees inline keyboard buttons never exceed Telegram's strict 64 UTF-8 byte limit
by substituting verbose payloads (such as 66-character EVM transaction hashes and UUIDs)
with compact 24-character cryptographically random tokens backed by persistent database storage.

Enforces ownership validation, expiry checks, replay prevention,
and immutable transaction/log binding.
"""

import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from guardian.storage.models import TelegramCallbackToken

logger = logging.getLogger("guardian.security.callback_service")


class CallbackError(Exception):
    """Base exception for callback token validation failures."""


class CallbackNotFoundError(CallbackError):
    """Token does not exist or has been deleted."""


class CallbackExpiredError(CallbackError):
    """Token has exceeded its configured time-to-live."""


class CallbackUnauthorizedError(CallbackError):
    """Attempted execution by a user who does not own this callback."""


class CallbackAlreadyUsedError(CallbackError):
    """Token was previously marked as used and cannot be re-executed."""


class CallbackTokenService:
    """Provides secure creation, persistence, lookup, and atomic validation of callback tokens."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_token(
        self,
        action: str,
        user_id: int,
        payload: dict[str, Any],
        ttl_seconds: int = 900,
    ) -> str:
        """Issue and persist a compact, opaque callback token.

        Args:
            action: Action identifier (e.g., 'vlog', 'vtx', 'alloc').
            user_id: Telegram user ID authorized to click this callback.
            payload: Server-side payload containing verified transaction/log parameters.
            ttl_seconds: Lifespan in seconds (default: 900s = 15 minutes).

        Returns:
            A 24-character hexadecimal token string.
        """
        token = secrets.token_hex(12)  # 24 hex characters
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=ttl_seconds)

        record = TelegramCallbackToken(
            token=token,
            action=action,
            user_id=user_id,
            payload=payload,
            created_at=now,
            expires_at=expires_at,
            is_used=False,
        )
        self.session.add(record)
        await self.session.commit()
        return token

    async def resolve_and_validate(
        self,
        token: str,
        expected_action: str,
        user_id: int,
        mark_used: bool = False,
    ) -> dict[str, Any]:
        """Resolve and validate a callback token.

        Validates:
        1. Token existence in database.
        2. Expected action matches token action.
        3. Ownership (clicking user matches token user).
        4. Expiration timestamp.
        5. Single-use status (if mark_used is requested or token was already used).

        Args:
            token: The 24-character token from callback_data.
            expected_action: Expected action category ('vlog', 'vtx', 'alloc').
            user_id: The Telegram user ID clicking the button.
            mark_used: Whether to atomically flag the token as used
                (e.g. for financial allocations).

        Returns:
            The securely stored server-side payload dictionary.

        Raises:
            CallbackNotFoundError: If token does not exist or action mismatches.
            CallbackAlreadyUsedError: If token has already been processed.
            CallbackExpiredError: If current time exceeds token expiration.
            CallbackUnauthorizedError: If clicking user ID does not match the token owner.
        """
        stmt = (
            select(TelegramCallbackToken)
            .where(TelegramCallbackToken.token == token)
            .with_for_update()
        )
        result = await self.session.execute(stmt)
        record = result.scalar_one_or_none()

        if record is None:
            raise CallbackNotFoundError(f"Callback token '{token}' not found.")

        if record.action != expected_action:
            raise CallbackNotFoundError(
                f"Callback token '{token}' action mismatch: "
                f"expected '{expected_action}', got '{record.action}'."
            )

        if record.is_used:
            raise CallbackAlreadyUsedError(f"Callback token '{token}' has already been processed.")

        now = datetime.now(UTC)
        if now > record.expires_at:
            raise CallbackExpiredError(f"Callback token '{token}' expired at {record.expires_at}.")

        if record.user_id != user_id:
            raise CallbackUnauthorizedError(
                f"Unauthorized callback click: user {user_id} does not match "
                f"token owner {record.user_id}."
            )

        payload = dict(record.payload)
        if mark_used:
            record.is_used = True
            await self.session.commit()

        return payload

    async def mark_token_used(self, token: str, user_id: int) -> bool:
        """Atomically mark a callback token as used and commit.

        Args:
            token: The 24-character token string.
            user_id: The authorized user ID.

        Returns:
            True if token was found and updated to used, False otherwise.
        """
        stmt = (
            select(TelegramCallbackToken)
            .where(
                TelegramCallbackToken.token == token,
                TelegramCallbackToken.user_id == user_id,
            )
            .with_for_update()
        )
        result = await self.session.execute(stmt)
        record = result.scalar_one_or_none()
        if record and not record.is_used:
            record.is_used = True
            await self.session.commit()
            return True
        return False

    async def reset_token_usage(self, token: str, user_id: int) -> bool:
        """Reset token is_used state to False to permit safe retry after unrecoverable abort.

        Args:
            token: The 24-character token string.
            user_id: The authorized user ID.

        Returns:
            True if token was found and reset to unused, False otherwise.
        """
        stmt = (
            select(TelegramCallbackToken)
            .where(
                TelegramCallbackToken.token == token,
                TelegramCallbackToken.user_id == user_id,
            )
            .with_for_update()
        )
        result = await self.session.execute(stmt)
        record = result.scalar_one_or_none()
        if record and record.is_used:
            record.is_used = False
            await self.session.commit()
            return True
        return False
