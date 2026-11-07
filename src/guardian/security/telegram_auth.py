"""Server-side RBAC and authorization service for USDT Guardian Pro Telegram Bot."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from guardian.storage.models import AuditLog, TelegramUser, TelegramUserRole

if TYPE_CHECKING:
    from guardian.core.config import Settings

logger = logging.getLogger("guardian.security.telegram_auth")

ACCESS_DENIED_MESSAGE = "Access denied. This is a private verification bot."
PRIVATE_CHAT_ONLY_MESSAGE = (
    "Security Notice: Bot commands are only accepted in private 1-on-1 chats."
)

# Canonical Permission Matrix
ROLE_PERMISSIONS: dict[TelegramUserRole, set[str]] = {
    TelegramUserRole.OWNER: {
        "start",
        "help",
        "verify",
        "balance",
        "invoice",
        "allocate",
        "history",
        "pending",
        "report",
        "health",
        "admins",
        "claim_owner",
        "killswitch",
    },
    TelegramUserRole.ADMIN: {
        "start",
        "help",
        "verify",
        "balance",
        "invoice",
        "allocate",
        "history",
        "pending",
        "report",
        "health",
    },
    TelegramUserRole.OPERATOR: {
        "start",
        "help",
        "verify",
        "invoice",
        "allocate",
        "history",
        "pending",
        "report",
    },
    TelegramUserRole.VIEWER: {
        "start",
        "help",
        "report",
        "balance",
    },
    TelegramUserRole.PUBLIC: {
        "start",
        "help",
        "verify",
        "balance",
    },
}


class TelegramAuthError(Exception):
    """Base exception for telegram authentication errors."""


class UnauthorizedError(TelegramAuthError):
    """Raised when an unrecognized or unauthorized user attempts an operation."""


class PermissionDeniedError(TelegramAuthError):
    """Raised when an authorized user attempts an action outside their role."""


class TelegramAuthService:
    """Asynchronous server-side authorization and user management service."""

    def __init__(self, session: AsyncSession, settings: Settings | None = None) -> None:
        self.session = session
        if settings is None:
            from guardian.core.config import get_settings

            self.settings = get_settings()
        else:
            self.settings = settings

    def get_bootstrap_owner_id(self) -> int | None:
        """Return the immutable numeric Telegram user ID of the bootstrap owner.

        Strict Security Invariant:
        Only the preconfigured OWNER_TELEGRAM_ID may become owner.
        If it is missing, return None and fail closed. Secondary admins
        in TELEGRAM_ADMIN_IDS are never elevated to owner.
        """
        if self.settings.OWNER_TELEGRAM_ID:
            return self.settings.OWNER_TELEGRAM_ID
        return None

    async def get_user_role(self, telegram_id: int) -> TelegramUserRole | None:
        """Determine user role strictly by immutable numeric ID with Default-DENY."""
        if not isinstance(telegram_id, int):
            return None

        owner_id = self.get_bootstrap_owner_id()
        if owner_id is not None and telegram_id == owner_id:
            return TelegramUserRole.OWNER

        stmt = select(TelegramUser).where(
            TelegramUser.telegram_id == telegram_id,
            TelegramUser.is_active.is_(True),
        )
        user = (await self.session.execute(stmt)).scalar_one_or_none()
        if user:
            try:
                return TelegramUserRole(user.role)
            except ValueError:
                logger.error("Invalid role '%s' configured for user %d", user.role, telegram_id)
                return None

        if telegram_id in self.settings.TELEGRAM_ADMIN_IDS:
            return TelegramUserRole.ADMIN

        if self.settings.PUBLIC_ACCESS_ENABLED:
            return TelegramUserRole.PUBLIC

        return None

    async def is_authorized(self, telegram_id: int) -> bool:
        """Return True if user has any active role, False otherwise."""
        role = await self.get_user_role(telegram_id)
        return role is not None

    async def check_permission(self, telegram_id: int, command: str) -> TelegramUserRole:
        """Validate that user has permission for the specified command.

        Raises UnauthorizedError if unknown user.
        Raises PermissionDeniedError if user lacks permission for command.
        Returns the user's role on success.
        """
        role = await self.get_user_role(telegram_id)
        if role is None:
            raise UnauthorizedError(ACCESS_DENIED_MESSAGE)

        clean_cmd = command.lower().lstrip("/")
        allowed_commands = ROLE_PERMISSIONS.get(role, set())
        if clean_cmd not in allowed_commands:
            logger.warning(
                "Security: User %d with role %s attempted forbidden command /%s",
                telegram_id,
                role.value,
                clean_cmd,
            )
            raise PermissionDeniedError(
                f"Role '{role.value}' is not permitted to execute /{clean_cmd}."
            )

        return role

    async def add_or_update_user(
        self,
        actor_id: int,
        target_id: int,
        role: TelegramUserRole,
        username: str | None = None,
        label: str | None = None,
    ) -> TelegramUser:
        """Add or update an authorized Telegram user (OWNER only)."""
        actor_role = await self.get_user_role(actor_id)
        if actor_role != TelegramUserRole.OWNER:
            raise PermissionDeniedError("Only OWNER can manage authorized users.")

        bootstrap_owner = self.get_bootstrap_owner_id()
        is_owner_target = bootstrap_owner is not None and target_id == bootstrap_owner
        if is_owner_target and role != TelegramUserRole.OWNER:
            raise PermissionDeniedError("Cannot demote or alter the bootstrap OWNER.")

        stmt = select(TelegramUser).where(TelegramUser.telegram_id == target_id)
        user = (await self.session.execute(stmt)).scalar_one_or_none()

        now = datetime.now(UTC)
        if user:
            old_role = user.role
            user.role = role.value
            user.username = username or user.username
            user.label = label or user.label
            user.is_active = True
            user.updated_at = now
            action = "USER_ROLE_CHANGED"
            audit_metadata: dict[str, Any] = {
                "actor_id": actor_id,
                "target_id": target_id,
                "old_role": old_role,
                "new_role": role.value,
            }
        else:
            user = TelegramUser(
                telegram_id=target_id,
                role=role.value,
                username=username,
                label=label,
                is_active=True,
                created_at=now,
                updated_at=now,
            )
            self.session.add(user)
            action = "USER_ADDED"
            audit_metadata = {
                "actor_id": actor_id,
                "target_id": target_id,
                "role": role.value,
                "username": username,
            }

        audit = AuditLog(
            actor_id=str(actor_id),
            action=action,
            target_type="telegram_user",
            target_id=str(target_id),
            metadata_=audit_metadata,
        )
        self.session.add(audit)
        await self.session.flush()
        await self.session.commit()
        return user

    async def revoke_user(self, actor_id: int, target_id: int) -> bool:
        """Revoke user access by marking inactive (OWNER only)."""
        actor_role = await self.get_user_role(actor_id)
        if actor_role != TelegramUserRole.OWNER:
            raise PermissionDeniedError("Only OWNER can revoke users.")

        bootstrap_owner = self.get_bootstrap_owner_id()
        if bootstrap_owner is not None and target_id == bootstrap_owner:
            raise PermissionDeniedError("Cannot remove or revoke the bootstrap OWNER.")

        stmt = select(TelegramUser).where(TelegramUser.telegram_id == target_id)
        user = (await self.session.execute(stmt)).scalar_one_or_none()
        if not user or not user.is_active:
            return False

        user.is_active = False
        user.updated_at = datetime.now(UTC)

        audit = AuditLog(
            actor_id=str(actor_id),
            action="USER_REVOKED",
            target_type="telegram_user",
            target_id=str(target_id),
            metadata_={"actor_id": actor_id, "target_id": target_id},
        )
        self.session.add(audit)
        await self.session.flush()
        await self.session.commit()
        return True

    async def list_users(self) -> list[TelegramUser]:
        """List all registered users from database."""
        stmt = select(TelegramUser).order_by(TelegramUser.created_at.asc())
        return list((await self.session.execute(stmt)).scalars().all())
