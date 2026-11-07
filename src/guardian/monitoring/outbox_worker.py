"""Transactional outbox worker for reliable, at-least-once Telegram alert delivery.

Delivers verified incoming payment notifications using PostgreSQL row-level locks
(FOR UPDATE SKIP LOCKED), bounded exponential backoff with jitter, Telegram rate-limit
handling, and automatic recovery of expired claims after process crashes.

DELIVERY GUARANTEE & LIMITATIONS:
Telegram message delivery cannot be mathematically guaranteed exactly-once if the Telegram
HTTP API processes a message but the network acknowledgement is dropped before reaching the
client. This service implements durable at-least-once delivery with best-effort idempotency.
"""

import logging
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

from aiogram import Bot
from aiogram.enums import ParseMode
from aiogram.exceptions import (
    TelegramAPIError,
    TelegramBadRequest,
    TelegramForbiddenError,
    TelegramNetworkError,
    TelegramRetryAfter,
)
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from guardian.storage.models import NotificationOutbox, OutboxDeliveryStatus

logger = logging.getLogger("guardian.monitoring.outbox_worker")


class OutboxDeliveryWorker:
    """Asynchronous worker responsible for draining and dispatching outbox notifications."""

    def __init__(
        self,
        session_maker: async_sessionmaker[AsyncSession],
        bot: Bot,
        max_retries: int = 5,
        base_backoff_seconds: float = 2.0,
        max_backoff_seconds: float = 300.0,
        claim_timeout_seconds: int = 300,
    ) -> None:
        self.session_maker = session_maker
        self.bot = bot
        self.max_retries = max_retries
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.claim_timeout_seconds = claim_timeout_seconds

    async def recover_expired_claims(self, session: AsyncSession) -> int:
        """Reset records stuck in SENDING due to previous worker crashes or timeouts."""
        threshold = datetime.now(UTC) - timedelta(seconds=self.claim_timeout_seconds)
        stmt = (
            update(NotificationOutbox)
            .where(
                NotificationOutbox.delivery_status == OutboxDeliveryStatus.SENDING.value,
                NotificationOutbox.next_attempt_at < threshold,
            )
            .values(
                delivery_status=OutboxDeliveryStatus.RETRY.value,
                last_error_code="WORKER_CRASH_RECOVERED",
                next_attempt_at=datetime.now(UTC),
            )
        )
        res = await session.execute(stmt)
        recovered = int(getattr(res, "rowcount", 0) or 0)
        if recovered > 0:
            logger.warning("Recovered %d expired outbox claims stuck in SENDING", recovered)
        return recovered

    async def claim_due_records(
        self,
        session: AsyncSession,
        limit: int = 50,
    ) -> list[NotificationOutbox]:
        """Atomically claim due pending or retry notifications using FOR UPDATE SKIP LOCKED."""
        now = datetime.now(UTC)
        stmt = (
            select(NotificationOutbox)
            .where(
                NotificationOutbox.delivery_status.in_(
                    [
                        OutboxDeliveryStatus.PENDING.value,
                        OutboxDeliveryStatus.RETRY.value,
                    ]
                ),
                NotificationOutbox.next_attempt_at <= now,
            )
            .order_by(NotificationOutbox.next_attempt_at.asc())
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        records = (await session.execute(stmt)).scalars().all()

        for rec in records:
            rec.delivery_status = OutboxDeliveryStatus.SENDING.value
            # Update next_attempt_at as a lease timeout boundary
            rec.next_attempt_at = now + timedelta(seconds=self.claim_timeout_seconds)

        return list(records)

    async def _send_single_notification(
        self,
        record: NotificationOutbox,
    ) -> tuple[OutboxDeliveryStatus, str | None, datetime | None]:
        """Dispatch a single Telegram alert and classify delivery outcome."""
        payload = record.payload or {}
        text_content = payload.get("text", "")
        if not text_content:
            logger.error("Outbox item %s has empty text payload", record.id)
            return OutboxDeliveryStatus.FAILED, "EMPTY_PAYLOAD", None

        now = datetime.now(UTC)
        try:
            await self.bot.send_message(
                chat_id=record.recipient_telegram_id,
                text=text_content,
                parse_mode=ParseMode.HTML,
            )
            logger.info(
                "Successfully delivered outbox %s to chat %s",
                record.id,
                record.recipient_telegram_id,
            )
            return OutboxDeliveryStatus.SENT, None, None

        except TelegramRetryAfter as err:
            retry_seconds = max(1.0, float(err.retry_after))
            jitter = secrets.SystemRandom().uniform(0.1, 0.5)
            next_attempt = now + timedelta(seconds=retry_seconds + jitter)
            logger.warning(
                "Telegram rate-limited outbox %s. Retry after %.1fs",
                record.id,
                retry_seconds,
            )
            return OutboxDeliveryStatus.RETRY, "RATE_LIMITED", next_attempt

        except (TelegramForbiddenError, TelegramBadRequest) as err:
            # Non-retryable terminal errors (blocked by user, chat deleted, invalid id)
            logger.error(
                "Terminal Telegram error delivering outbox %s: %s",
                record.id,
                err,
            )
            code = f"TELEGRAM_TERMINAL_{type(err).__name__}"
            return OutboxDeliveryStatus.FAILED, code, None

        except (TelegramNetworkError, TelegramAPIError, TimeoutError, OSError) as err:
            # Retryable transient network or server errors
            attempts = record.attempts + 1
            if attempts >= self.max_retries:
                logger.error(
                    "Outbox %s exceeded max retry attempts (%d/%d): %s",
                    record.id,
                    attempts,
                    self.max_retries,
                    err,
                )
                return OutboxDeliveryStatus.FAILED, "MAX_RETRIES_EXCEEDED", None

            backoff = min(
                self.max_backoff_seconds,
                self.base_backoff_seconds * (2 ** (attempts - 1)),
            ) + secrets.SystemRandom().uniform(0.1, 0.5)
            next_attempt = now + timedelta(seconds=backoff)
            logger.warning(
                "Transient failure on outbox %s (attempt %d/%d). Retry in %.1fs: %s",
                record.id,
                attempts,
                self.max_retries,
                backoff,
                err,
            )
            return OutboxDeliveryStatus.RETRY, type(err).__name__, next_attempt

        except Exception as err:
            logger.exception("Unexpected error sending outbox notification %s: %s", record.id, err)
            return OutboxDeliveryStatus.FAILED, f"UNEXPECTED_{type(err).__name__}", None

    async def process_outbox_batch(self, limit: int = 50) -> dict[str, int]:
        """Claim and dispatch a batch of due notifications, updating persistence atomically."""
        metrics = {
            "recovered": 0,
            "claimed": 0,
            "sent": 0,
            "retried": 0,
            "failed": 0,
        }

        claimed_ids: list[UUID] = []
        async with self.session_maker() as session:
            metrics["recovered"] = await self.recover_expired_claims(session)
            claimed_records = await self.claim_due_records(session, limit=limit)
            claimed_ids = [r.id for r in claimed_records]
            await session.commit()

        metrics["claimed"] = len(claimed_ids)
        if not claimed_ids:
            return metrics

        for rec_id in claimed_ids:
            async with self.session_maker() as session:
                rec = (
                    await session.execute(
                        select(NotificationOutbox).where(NotificationOutbox.id == rec_id)
                    )
                ).scalar_one_or_none()
                if not rec or rec.delivery_status != OutboxDeliveryStatus.SENDING.value:
                    continue

                outcome_status, error_code, next_try = await self._send_single_notification(rec)

                rec.attempts += 1
                rec.delivery_status = outcome_status.value
                rec.last_error_code = error_code

                now = datetime.now(UTC)
                if outcome_status == OutboxDeliveryStatus.SENT:
                    rec.delivered_at = now
                    metrics["sent"] += 1
                elif outcome_status == OutboxDeliveryStatus.RETRY:
                    rec.next_attempt_at = next_try or (now + timedelta(seconds=10))
                    metrics["retried"] += 1
                elif outcome_status == OutboxDeliveryStatus.FAILED:
                    rec.next_attempt_at = now + timedelta(days=365)  # park permanently
                    metrics["failed"] += 1

                await session.commit()

        return metrics
