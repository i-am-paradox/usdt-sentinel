"""PostgreSQL-backed atomic daily balance lookup quota enforcement (10 checks/user/UTC day).

Requirements:
- Maximum 10 successfully completed balance lookups per Telegram user per UTC calendar day.
- Reset automatically at 00:00 UTC.
- Enforce atomically across multiple workers and application restarts using row-level locking.
- Prevent concurrent requests from exceeding the limit.
- Reserve a quota slot atomically before RPC execution, finalize consumption only on success,
  and release safely on failure, invalid result, or timeout.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from guardian.storage.models import BalanceLookupReservation, DailyBalanceQuota

logger = logging.getLogger("guardian.security.balance_quota")

DAILY_BALANCE_LIMIT: Final[int] = 10
RESERVATION_TTL_SECONDS: Final[int] = 60
LIMIT_EXHAUSTED_MESSAGE: Final[str] = (
    "Daily balance limit reached (10/10). Your allowance resets at 00:00 UTC."
)


class DailyBalanceQuotaService:
    """Atomic, persistent daily balance quota manager ensuring strict 10 checks/UTC day."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def check_and_reserve(
        self,
        user_id: int,
    ) -> tuple[bool, uuid.UUID | None, int, str | None]:
        """Atomically check daily allowance and reserve an in-flight slot before RPC execution.

        Returns:
            (allowed, reservation_id, remaining_checks, error_message)
            - allowed: True if quota slot reserved, False if exhausted.
            - reservation_id: UUID of active reservation if permitted, None otherwise.
            - remaining_checks: Remaining allowed lookups for user today after this check.
            - error_message: User-facing error message if exhausted.
        """
        now = datetime.now(UTC)
        today = now.date()

        expire_stmt = (
            update(BalanceLookupReservation)
            .where(
                BalanceLookupReservation.user_id == user_id,
                BalanceLookupReservation.status == "RESERVED",
                BalanceLookupReservation.expires_at < now,
            )
            .values(status="EXPIRED")
        )
        await self.session.execute(expire_stmt)

        stmt_upsert = (
            pg_insert(DailyBalanceQuota)
            .values(
                id=uuid.uuid4(),
                user_id=user_id,
                lookup_date=today,
                successful_lookups=0,
                updated_at=now,
            )
            .on_conflict_do_nothing(
                index_elements=["user_id", "lookup_date"],
            )
        )
        await self.session.execute(stmt_upsert)

        stmt_lock = (
            select(DailyBalanceQuota)
            .where(
                DailyBalanceQuota.user_id == user_id,
                DailyBalanceQuota.lookup_date == today,
            )
            .with_for_update()
        )
        quota_record = (await self.session.execute(stmt_lock)).scalar_one_or_none()
        successful = quota_record.successful_lookups if quota_record else 0

        stmt_reserved = select(func.count(BalanceLookupReservation.id)).where(
            BalanceLookupReservation.user_id == user_id,
            BalanceLookupReservation.lookup_date == today,
            BalanceLookupReservation.status == "RESERVED",
            BalanceLookupReservation.expires_at >= now,
        )
        in_flight = (await self.session.execute(stmt_reserved)).scalar() or 0

        if successful + in_flight >= DAILY_BALANCE_LIMIT:
            logger.warning(
                "Daily balance limit reached for user %d on %s: %d success, %d in-flight",
                user_id,
                today,
                successful,
                in_flight,
            )
            await self.session.commit()
            return False, None, 0, LIMIT_EXHAUSTED_MESSAGE

        res_id = uuid.uuid4()
        reservation = BalanceLookupReservation(
            id=res_id,
            user_id=user_id,
            lookup_date=today,
            status="RESERVED",
            created_at=now,
            expires_at=now + timedelta(seconds=RESERVATION_TTL_SECONDS),
        )
        self.session.add(reservation)
        await self.session.flush()
        await self.session.commit()

        remaining_after_this = max(0, DAILY_BALANCE_LIMIT - successful - 1)
        return True, res_id, remaining_after_this, None

    async def finalize_consumption(self, reservation_id: uuid.UUID) -> int:
        """Finalize reservation slot as COMPLETED and increment persistent successful count.

        Called ONLY after blockchain RPC returns a verified, consistent balance.
        Returns the updated remaining checks for today.
        """
        now = datetime.now(UTC)

        stmt_res = select(BalanceLookupReservation).where(
            BalanceLookupReservation.id == reservation_id,
        )
        reservation = (await self.session.execute(stmt_res)).scalar_one_or_none()
        if not reservation or reservation.status != "RESERVED":
            # Already finalized or released
            return await self.get_remaining_allowance(reservation.user_id if reservation else 0)

        # Lock daily quota row
        stmt_lock = (
            select(DailyBalanceQuota)
            .where(
                DailyBalanceQuota.user_id == reservation.user_id,
                DailyBalanceQuota.lookup_date == reservation.lookup_date,
            )
            .with_for_update()
        )
        quota_record = (await self.session.execute(stmt_lock)).scalar_one_or_none()

        # Update reservation status to COMPLETED
        reservation.status = "COMPLETED"
        reservation.finalized_at = now

        # Increment persistent successful lookups
        if quota_record:
            quota_record.successful_lookups += 1
            quota_record.updated_at = now
            new_success = quota_record.successful_lookups
        else:
            new_record = DailyBalanceQuota(
                id=uuid.uuid4(),
                user_id=reservation.user_id,
                lookup_date=reservation.lookup_date,
                successful_lookups=1,
                updated_at=now,
            )
            self.session.add(new_record)
            new_success = 1

        await self.session.flush()
        await self.session.commit()

        remaining = max(0, DAILY_BALANCE_LIMIT - new_success)
        logger.info(
            "Finalized balance check for user %d (today: %d/%d used, %d remaining)",
            reservation.user_id,
            new_success,
            DAILY_BALANCE_LIMIT,
            remaining,
        )
        return remaining

    async def release_reservation(self, reservation_id: uuid.UUID) -> None:
        """Release reservation on failed RPC, exception, invalid input, or timeout.

        Guarantees zero successful quota is consumed on failure.
        """
        stmt = (
            update(BalanceLookupReservation)
            .where(
                BalanceLookupReservation.id == reservation_id,
                BalanceLookupReservation.status == "RESERVED",
            )
            .values(status="RELEASED")
        )
        await self.session.execute(stmt)
        await self.session.commit()
        logger.debug("Released balance reservation %s", reservation_id)

    async def get_remaining_allowance(self, user_id: int) -> int:
        """Return the current number of remaining balance checks for user today."""
        today = datetime.now(UTC).date()
        stmt = select(DailyBalanceQuota.successful_lookups).where(
            DailyBalanceQuota.user_id == user_id,
            DailyBalanceQuota.lookup_date == today,
        )
        successful = (await self.session.execute(stmt)).scalar() or 0
        return max(0, DAILY_BALANCE_LIMIT - successful)

    async def reset_user_quota_for_test(self, user_id: int) -> None:
        """Helper for test suites to reset quota for a given user."""
        today = datetime.now(UTC).date()
        await self.session.execute(
            delete(BalanceLookupReservation).where(BalanceLookupReservation.user_id == user_id)
        )
        await self.session.execute(
            delete(DailyBalanceQuota).where(
                DailyBalanceQuota.user_id == user_id,
                DailyBalanceQuota.lookup_date == today,
            )
        )
        await self.session.commit()
