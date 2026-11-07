"""Emergency persistent kill switch service with fail-closed security invariants."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from guardian.core.config import Settings, get_settings
from guardian.storage.models import AuditLog, SystemKillSwitch

if TYPE_CHECKING:
    pass

logger = logging.getLogger("guardian.security.kill_switch")

PUBLIC_VERIFICATION_FEATURE = "public_verification"


class KillSwitchService:
    """Persistent, distributed emergency kill switch with fail-closed semantics.

    Invariants:
    1. Fast Rejection: Rejects public requests BEFORE calling RPC or incurring costs.
    2. Fail-Closed: If shared database state cannot be trusted, verification is disabled.
    3. Multi-Process Consistency: Stored in PostgreSQL so all instances share state.
    4. Protected Operator Override: KILL_SWITCH_PUBLIC_VERIFICATION=true env var
       takes precedence over database state to enable rapid CLI-based operator shutdown.
    5. Non-Destructive: Never modifies or deletes financial ledgers or event history.
    6. Auditability: All kill switch activations and deactivations are strictly audited.
    """

    def __init__(self, session: AsyncSession, settings: Settings | None = None) -> None:
        self.session = session
        self.settings = settings or get_settings()

    async def is_public_verification_killed(self) -> tuple[bool, str]:
        """Check if public verification is currently disabled by kill switch.

        Returns (True, reason) if killed.
        Returns (False, "") if public verification is healthy and active.
        """
        if getattr(self.settings, "KILL_SWITCH_PUBLIC_VERIFICATION", False):
            return True, "Emergency kill switch enabled via server environment configuration."

        try:
            stmt = select(SystemKillSwitch).where(
                SystemKillSwitch.feature_key == PUBLIC_VERIFICATION_FEATURE
            )
            entry = (await self.session.execute(stmt)).scalar_one_or_none()
            if entry and entry.is_killed:
                reason = entry.reason or "Emergency public verification kill switch activated."
                return True, reason
            return False, ""
        except Exception as err:
            logger.error("Fail-closed: Error checking kill switch database state: %s", err)
            # Strict Fail-Closed invariant
            return (
                True,
                "FAIL-CLOSED: Unable to securely verify system kill switch status from database.",
            )

    async def activate_kill_switch(
        self,
        actor_id: int,
        reason: str = "Operator engaged emergency kill switch",
    ) -> None:
        """Engage the public verification kill switch and write audit log."""
        now = datetime.now(UTC)
        stmt = select(SystemKillSwitch).where(
            SystemKillSwitch.feature_key == PUBLIC_VERIFICATION_FEATURE
        )
        entry = (await self.session.execute(stmt)).scalar_one_or_none()

        if entry:
            entry.is_killed = True
            entry.reason = reason
            entry.updated_by = actor_id
            entry.updated_at = now
        else:
            entry = SystemKillSwitch(
                feature_key=PUBLIC_VERIFICATION_FEATURE,
                is_killed=True,
                reason=reason,
                updated_by=actor_id,
                updated_at=now,
            )
            self.session.add(entry)

        audit_meta: dict[str, Any] = {
            "actor_id": actor_id,
            "feature": PUBLIC_VERIFICATION_FEATURE,
            "reason": reason,
            "timestamp": now.isoformat(),
        }
        audit = AuditLog(
            actor_id=str(actor_id),
            action="KILL_SWITCH_ACTIVATED",
            target_type="system",
            target_id=PUBLIC_VERIFICATION_FEATURE,
            metadata_=audit_meta,
        )
        self.session.add(audit)
        await self.session.flush()
        await self.session.commit()
        logger.warning(
            "EMERGENCY KILL SWITCH ENGAGED by user %d: %s",
            actor_id,
            reason,
        )

    async def deactivate_kill_switch(self, actor_id: int) -> None:
        """Disengage the public verification kill switch after explicit operator confirmation."""
        now = datetime.now(UTC)
        stmt = select(SystemKillSwitch).where(
            SystemKillSwitch.feature_key == PUBLIC_VERIFICATION_FEATURE
        )
        entry = (await self.session.execute(stmt)).scalar_one_or_none()

        if entry:
            entry.is_killed = False
            entry.reason = None
            entry.updated_by = actor_id
            entry.updated_at = now
        else:
            entry = SystemKillSwitch(
                feature_key=PUBLIC_VERIFICATION_FEATURE,
                is_killed=False,
                reason=None,
                updated_by=actor_id,
                updated_at=now,
            )
            self.session.add(entry)

        audit_meta: dict[str, Any] = {
            "actor_id": actor_id,
            "feature": PUBLIC_VERIFICATION_FEATURE,
            "timestamp": now.isoformat(),
        }
        audit = AuditLog(
            actor_id=str(actor_id),
            action="KILL_SWITCH_DEACTIVATED",
            target_type="system",
            target_id=PUBLIC_VERIFICATION_FEATURE,
            metadata_=audit_meta,
        )
        self.session.add(audit)
        await self.session.flush()
        await self.session.commit()
        logger.info("Emergency kill switch disengaged by user %d", actor_id)
