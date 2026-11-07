"""PostgreSQL-backed persistent rate limiting, concurrency locks, and verification caching."""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from guardian.core.config import Settings, get_settings
from guardian.storage.models import (
    ActiveVerificationLock,
    RateLimitEntry,
    TelegramUserRole,
    VerificationCacheEntry,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger("guardian.security.rate_limiter")


class PersistentRateLimiter:
    """PostgreSQL-backed sliding window rate limiter and cross-process concurrency controller.

    Guarantees:
    1. Durability: Limits survive bot restarts and host reboots.
    2. Cross-process Synchronization: Enforces global MAX_CONCURRENT_VERIFICATIONS.
    3. Anti-Spam Protection: Rejects burst requests and enforces daily public caps.
    4. Infrastructure Budget Protection: Bounded concurrency protects RPC nodes.
    5. Safe Caching: Finalized canonical transactions are safely served from cache,
       preventing RPC exhaustion. Incomplete/pending checks are never cached as valid.
    """

    def __init__(self, session: AsyncSession, settings: Settings | None = None) -> None:
        self.session = session
        self.settings = settings or get_settings()

    async def check_and_record_request(
        self,
        user_id: int,
        user_role: TelegramUserRole,
        record_daily: bool = False,
    ) -> tuple[bool, str | None]:
        """Validate sliding-window rate limits for a user request.

        Enforces:
        - Per-user per-minute throttle (anti-abuse)
        - Global per-minute throttle (infrastructure protection)
        - Per-user daily UTC calendar quota (resets automatically at 00:00 UTC)

        Returns (True, None) if permitted.
        Returns (False, error_message) with RATE_LIMITED or SERVICE_BUSY reason if rejected.
        """
        # Non-public roles (OWNER, ADMIN, OPERATOR, VIEWER) bypass public rate limits
        if user_role != TelegramUserRole.PUBLIC:
            return True, None

        now = datetime.now(UTC)
        one_minute_ago = now - timedelta(seconds=60)
        utc_midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)

        user_ident = f"user:{user_id}"

        user_min_count = (
            await self.session.execute(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.identifier == user_ident,
                    RateLimitEntry.scope == "minute",
                    RateLimitEntry.created_at >= one_minute_ago,
                )
            )
        ).scalar() or 0

        if user_min_count >= self.settings.PUBLIC_REQUESTS_PER_MINUTE:
            oldest_user_min_entry = (
                await self.session.execute(
                    select(RateLimitEntry.created_at)
                    .where(
                        RateLimitEntry.identifier == user_ident,
                        RateLimitEntry.scope == "minute",
                        RateLimitEntry.created_at >= one_minute_ago,
                    )
                    .order_by(RateLimitEntry.created_at.asc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            retry_after = 60
            if oldest_user_min_entry:
                elapsed = (now - oldest_user_min_entry).total_seconds()
                retry_after = max(1, int(60 - elapsed))
            logger.warning(
                "Rate limit exceeded: user %d has %d reqs in last minute (max %d)",
                user_id,
                user_min_count,
                self.settings.PUBLIC_REQUESTS_PER_MINUTE,
            )
            max_req = self.settings.PUBLIC_REQUESTS_PER_MINUTE
            return (
                False,
                f"RATE_LIMITED: You have reached the limit of {max_req} "
                f"requests per minute. Please retry in {retry_after}s.",
            )

        user_day_count = (
            await self.session.execute(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.identifier == user_ident,
                    RateLimitEntry.scope == "day",
                    RateLimitEntry.created_at >= utc_midnight,
                )
            )
        ).scalar() or 0

        if user_day_count >= self.settings.PUBLIC_REQUESTS_PER_DAY:
            logger.warning(
                "Daily quota exceeded: user %d has %d reqs today (max %d)",
                user_id,
                user_day_count,
                self.settings.PUBLIC_REQUESTS_PER_DAY,
            )
            return (
                False,
                f"RATE_LIMITED: Daily quota exceeded ({self.settings.PUBLIC_REQUESTS_PER_DAY} "
                "requests/day). Your allowance resets at 00:00 UTC.",
            )

        global_min_count = (
            await self.session.execute(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.identifier == "global:verification",
                    RateLimitEntry.scope == "minute",
                    RateLimitEntry.created_at >= one_minute_ago,
                )
            )
        ).scalar() or 0

        if global_min_count >= self.settings.GLOBAL_VERIFICATIONS_PER_MINUTE:
            logger.warning(
                "Global verification limit reached: %d reqs in last minute (max %d)",
                global_min_count,
                self.settings.GLOBAL_VERIFICATIONS_PER_MINUTE,
            )
            return (
                False,
                "SERVICE_BUSY: Verification network is experiencing high global volume. "
                "Please retry in a few moments.",
            )

        # Record entries for anti-abuse minute throttles
        entries = [
            RateLimitEntry(identifier=user_ident, scope="minute", created_at=now),
            RateLimitEntry(identifier="global:verification", scope="minute", created_at=now),
        ]
        if record_daily:
            entries.append(RateLimitEntry(identifier=user_ident, scope="day", created_at=now))

        self.session.add_all(entries)
        await self.session.flush()
        await self.session.commit()

        return True, None

    async def record_successful_verification(self, user_id: int) -> None:
        """Atomically record a successful verification against user daily UTC quota (200/day)."""
        now = datetime.now(UTC)
        user_ident = f"user:{user_id}"
        entry = RateLimitEntry(identifier=user_ident, scope="day", created_at=now)
        self.session.add(entry)
        try:
            await self.session.flush()
            await self.session.commit()
        except Exception as err:
            logger.warning("Failed recording daily quota for user %d: %s", user_id, err)
            await self.session.rollback()

    async def acquire_concurrency_lock(
        self,
        user_id: int,
        tx_hash: str | None = None,
        ttl_seconds: int = 45,
    ) -> tuple[bool, uuid.UUID | None, str | None]:
        """Acquire an active in-flight verification slot enforcing MAX_CONCURRENT_VERIFICATIONS.

        Returns (True, lock_id, None) on success.
        Returns (False, None, error_message) if concurrency limit is reached.
        """
        now = datetime.now(UTC)

        # Serialize check-and-insert across all bot workers with a DB transaction lock.
        # PostgreSQL releases this advisory lock automatically on commit/rollback.
        await self.session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": 427319920},
        )

        await self.session.execute(
            delete(ActiveVerificationLock).where(ActiveVerificationLock.expires_at < now)
        )
        await self.session.flush()

        active_count = (
            await self.session.execute(
                select(func.count(ActiveVerificationLock.id)).where(
                    ActiveVerificationLock.expires_at >= now
                )
            )
        ).scalar() or 0

        if active_count >= self.settings.MAX_CONCURRENT_VERIFICATIONS:
            logger.warning(
                "Concurrency limit reached: %d active verification locks (max %d)",
                active_count,
                self.settings.MAX_CONCURRENT_VERIFICATIONS,
            )
            max_c = self.settings.MAX_CONCURRENT_VERIFICATIONS
            return (
                False,
                None,
                f"SERVICE_BUSY: Maximum concurrent verification capacity ({max_c}) "
                "reached. Please try again shortly.",
            )

        expires_at = now + timedelta(seconds=ttl_seconds)
        lock = ActiveVerificationLock(
            user_id=user_id,
            tx_hash=tx_hash,
            created_at=now,
            expires_at=expires_at,
        )
        self.session.add(lock)
        await self.session.flush()
        lock_id = lock.id
        await self.session.commit()

        return True, lock_id, None

    async def release_concurrency_lock(self, lock_id: uuid.UUID | None) -> None:
        """Release an active in-flight verification lock."""
        if not lock_id:
            return
        try:
            await self.session.execute(
                delete(ActiveVerificationLock).where(ActiveVerificationLock.id == lock_id)
            )
            await self.session.commit()
        except Exception as err:
            logger.warning("Error releasing verification lock %s: %s", lock_id, err)
            await self.session.rollback()

    @staticmethod
    def _cache_identity(tx_hash: str, network: str) -> str:
        """Use an independent, 66-char cache key for each chain without a schema migration.

        Preserve legacy BSC keys so previously verified BSC entries remain readable.
        Other chains get domain-separated SHA-256 keys that fit the existing String(66) PK.
        """
        normalized_tx = tx_hash.lower().strip()
        if network == "bsc":
            return normalized_tx
        digest = hashlib.sha256(f"guardian-cache:v2:{network}:{normalized_tx}".encode()).hexdigest()
        return f"0x{digest}"

    async def get_cached_verification(
        self, tx_hash: str, network: str = "bsc"
    ) -> dict[str, Any] | None:
        """Fetch only fully finalized evidence for this exact network."""
        normalized_tx = self._cache_identity(tx_hash, network)
        now = datetime.now(UTC)

        stmt = select(VerificationCacheEntry).where(
            VerificationCacheEntry.tx_hash == normalized_tx,
            VerificationCacheEntry.is_finalized.is_(True),
        )
        entry = (await self.session.execute(stmt)).scalar_one_or_none()
        if not entry:
            return None

        if entry.expires_at and entry.expires_at < now:
            return None
        # A legacy entry without network metadata is unsafe to reuse on non-BSC chains.
        payload_net = entry.result_payload.get("network")
        if payload_net is not None:
            if payload_net != network:
                return None
        elif network != "bsc":
            return None
        return entry.result_payload

    async def cache_finalized_verification(
        self,
        tx_hash: str,
        payload: dict[str, Any],
        is_finalized: bool,
        ttl_hours: int = 24,
        network: str = "bsc",
    ) -> None:
        """Cache verified transaction evidence.

        INVARIANT: Incomplete, pending, or non-finalized results are strictly REJECTED
        from being permanently cached.
        """
        if not is_finalized:
            logger.debug("Refusing to cache non-finalized transaction %s", tx_hash)
            return

        if payload.get("network") is not None and payload.get("network") != network:
            logger.warning("Refusing cache write with mismatched network metadata")
            return
        if "network" not in payload:
            payload["network"] = network

        normalized_tx = self._cache_identity(tx_hash, network)
        now = datetime.now(UTC)
        expires_at = now + timedelta(hours=ttl_hours)

        stmt = select(VerificationCacheEntry).where(VerificationCacheEntry.tx_hash == normalized_tx)
        existing = (await self.session.execute(stmt)).scalar_one_or_none()

        if existing:
            existing.result_payload = payload
            existing.is_finalized = True
            existing.created_at = now
            existing.expires_at = expires_at
        else:
            entry = VerificationCacheEntry(
                tx_hash=normalized_tx,
                is_finalized=True,
                result_payload=payload,
                created_at=now,
                expires_at=expires_at,
            )
            self.session.add(entry)

        try:
            await self.session.flush()
            await self.session.commit()
        except Exception as err:
            logger.warning("Failed to store verification cache for %s: %s", tx_hash, err)
            await self.session.rollback()
