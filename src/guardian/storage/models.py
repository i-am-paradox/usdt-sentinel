"""SQLAlchemy 2.0 relational models for USDT payment ledger, chain events,
and duplicate protection.
"""

import uuid
from datetime import UTC, date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy declarative models."""


class PaymentStatus(StrEnum):
    """Allowed payment lifecycle states."""

    OPEN = "OPEN"
    PAID = "PAID"
    CANCELLED = "CANCELLED"


class Wallet(Base):
    """Merchant watch-only receiving wallets registered on BSC."""

    __tablename__ = "wallets"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    chain_id: Mapped[int] = mapped_column(Integer, nullable=False)
    address_normalized: Mapped[str] = mapped_column(String(42), nullable=False)
    label: Mapped[str] = mapped_column(String(100), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    payments: Mapped[list["Payment"]] = relationship("Payment", back_populates="wallet")

    __table_args__ = (
        UniqueConstraint("chain_id", "address_normalized", name="uq_wallets_chain_address"),
    )


class Payment(Base):
    """Payment invoice intents awaiting genuine, finalized on-chain USDT settlement."""

    __tablename__ = "payments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    wallet_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("wallets.id", ondelete="RESTRICT"), nullable=False
    )
    chain_id: Mapped[int] = mapped_column(Integer, nullable=False)
    token_contract: Mapped[str] = mapped_column(String(42), nullable=False)
    expected_amount_raw: Mapped[Decimal] = mapped_column(Numeric(78, 0), nullable=False)
    expected_sender: Mapped[str | None] = mapped_column(String(42), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default=PaymentStatus.OPEN, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    wallet: Mapped["Wallet"] = relationship("Wallet", back_populates="payments")
    allocation: Mapped["PaymentAllocation | None"] = relationship(
        "PaymentAllocation", back_populates="payment", uselist=False
    )

    __table_args__ = (
        CheckConstraint("expected_amount_raw > 0", name="chk_payments_expected_amount_positive"),
    )


class ChainEvent(Base):
    """Immutable record of unique on-chain BEP-20 Transfer events."""

    __tablename__ = "chain_events"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    chain_id: Mapped[int] = mapped_column(Integer, nullable=False)
    tx_hash: Mapped[str] = mapped_column(String(66), nullable=False)
    log_index: Mapped[int] = mapped_column(Integer, nullable=False)
    block_number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    block_hash: Mapped[str] = mapped_column(String(66), nullable=False)
    block_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    token_contract: Mapped[str] = mapped_column(String(42), nullable=False)
    sender_address: Mapped[str] = mapped_column(String(42), nullable=False)
    recipient_address: Mapped[str] = mapped_column(String(42), nullable=False)
    amount_raw: Mapped[Decimal] = mapped_column(Numeric(78, 0), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    evidence: Mapped[list["VerificationEvidence"]] = relationship(
        "VerificationEvidence", back_populates="chain_event"
    )
    allocation: Mapped["PaymentAllocation | None"] = relationship(
        "PaymentAllocation", back_populates="chain_event", uselist=False
    )

    __table_args__ = (
        UniqueConstraint("chain_id", "tx_hash", "log_index", name="uq_chain_events_identity"),
        CheckConstraint("amount_raw > 0", name="chk_chain_events_amount_positive"),
    )


class VerificationEvidence(Base):
    """Cryptographic consensus evidence produced by Phase 4 finality validation."""

    __tablename__ = "verification_evidence"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    chain_event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("chain_events.id", ondelete="CASCADE"), nullable=False
    )
    verification_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False)
    finalized_block_hash: Mapped[str] = mapped_column(String(66), nullable=False)
    verification_algorithm_version: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    evidence_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    chain_event: Mapped["ChainEvent"] = relationship("ChainEvent", back_populates="evidence")


class PaymentAllocation(Base):
    """Enforces atomic, 1-to-1 allocation of a genuine finalized transfer to a payment invoice."""

    __tablename__ = "payment_allocations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    payment_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("payments.id", ondelete="RESTRICT"), nullable=False
    )
    chain_event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("chain_events.id", ondelete="RESTRICT"), nullable=False
    )
    allocated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    payment: Mapped["Payment"] = relationship("Payment", back_populates="allocation")
    chain_event: Mapped["ChainEvent"] = relationship("ChainEvent", back_populates="allocation")

    __table_args__ = (
        UniqueConstraint("chain_event_id", name="uq_allocations_event_singleton"),
        UniqueConstraint("payment_id", name="uq_allocations_payment_singleton"),
    )


class AuditLog(Base):
    """Append-only audit ledger recording lifecycle transitions and security events."""

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)
    target_id: Mapped[str] = mapped_column(String(100), nullable=False)
    metadata_: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, default=dict, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class TelegramUserRole(StrEnum):
    """RBAC roles for Telegram bot interactions."""

    OWNER = "OWNER"
    ADMIN = "ADMIN"
    OPERATOR = "OPERATOR"
    VIEWER = "VIEWER"
    PUBLIC = "PUBLIC"


class TelegramUser(Base):
    """Authorized Telegram users with immutable numeric Telegram IDs and RBAC roles."""

    __tablename__ = "telegram_users"

    telegram_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    role: Mapped[str] = mapped_column(
        String(20), nullable=False, default=TelegramUserRole.VIEWER.value
    )
    username: Mapped[str | None] = mapped_column(String(100), nullable=True)
    label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )


class CursorStatus(StrEnum):
    """Lifecycle statuses for a wallet monitoring cursor."""

    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    ERROR = "ERROR"


class ScanRunStatus(StrEnum):
    """Outcome statuses for an individual block-range scanning pass."""

    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    DEGRADED = "DEGRADED"
    BLOCKED = "BLOCKED"


class OutboxDeliveryStatus(StrEnum):
    """Delivery progression states for transactional outbox notifications."""

    PENDING = "PENDING"
    SENDING = "SENDING"
    SENT = "SENT"
    RETRY = "RETRY"
    FAILED = "FAILED"


class MonitorCursor(Base):
    """Persistent blockchain scanning cursor for gap-free wallet monitoring."""

    __tablename__ = "monitor_cursors"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    chain_id: Mapped[int] = mapped_column(Integer, nullable=False)
    token_contract: Mapped[str] = mapped_column(String(42), nullable=False)
    wallet_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("wallets.id", ondelete="CASCADE"), nullable=False
    )
    last_completed_block: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_completed_block_hash: Mapped[str] = mapped_column(String(66), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(20), default=CursorStatus.ACTIVE.value, nullable=False
    )

    wallet: Mapped["Wallet"] = relationship("Wallet")

    __table_args__ = (
        UniqueConstraint(
            "chain_id", "token_contract", "wallet_id", name="uq_monitor_cursors_identity"
        ),
    )


class MonitorScanRun(Base):
    """Record of individual block-range scanning attempts and metrics."""

    __tablename__ = "monitor_scan_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    wallet_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("wallets.id", ondelete="CASCADE"), nullable=False
    )
    from_block: Mapped[int] = mapped_column(BigInteger, nullable=False)
    to_block: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)
    events_discovered: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    events_persisted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    wallet: Mapped["Wallet"] = relationship("Wallet")


class NotificationOutbox(Base):
    """Transactional outbox for reliable, at-least-once Telegram alert delivery."""

    __tablename__ = "notification_outbox"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("chain_events.id", ondelete="CASCADE"), nullable=False
    )
    recipient_telegram_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    notification_type: Mapped[str] = mapped_column(String(50), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    delivery_status: Mapped[str] = mapped_column(
        String(20), default=OutboxDeliveryStatus.PENDING.value, nullable=False
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)

    chain_event: Mapped["ChainEvent"] = relationship("ChainEvent")

    __table_args__ = (
        UniqueConstraint(
            "event_id",
            "recipient_telegram_id",
            "notification_type",
            name="uq_outbox_event_recipient_type",
        ),
    )


class TelegramCallbackToken(Base):
    """Short-lived, server-side lookup tokens for Telegram inline keyboard callbacks.

    Guarantees callback_data payload strictly adheres to Telegram Bot API's 64-byte limit
    while preventing client-side parameter tampering, authorization bypass, and replay attacks.
    """

    __tablename__ = "telegram_callback_tokens"

    token: Mapped[str] = mapped_column(String(32), primary_key=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class RateLimitEntry(Base):
    """Persistent sliding-window rate limit entry surviving process restarts."""

    __tablename__ = "rate_limit_entries"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    identifier: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False, index=True
    )


class ActiveVerificationLock(Base):
    """Cross-process active in-flight verification lock enforcing MAX_CONCURRENT_VERIFICATIONS."""

    __tablename__ = "active_verification_locks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    tx_hash: Mapped[str | None] = mapped_column(String(66), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )


class SystemKillSwitch(Base):
    """Persistent system emergency kill switch state synchronized across all processes."""

    __tablename__ = "system_kill_switches"

    feature_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    is_killed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_by: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class VerificationCacheEntry(Base):
    """Safe caching of finalized verification results to prevent RPC budget exhaustion.

    Invariant: Only verified, fully finalized transfers can be stored here.
    Pending, unconfirmed, or disputed results are NEVER cached as permanently valid.
    """

    __tablename__ = "verification_cache_entries"

    tx_hash: Mapped[str] = mapped_column(String(66), primary_key=True)
    is_finalized: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    result_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )


class DailyBalanceQuota(Base):
    """Persistent user daily balance lookup quota tracking (10 checks/UTC calendar day)."""

    __tablename__ = "daily_balance_quotas"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    lookup_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    successful_lookups: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        UniqueConstraint("user_id", "lookup_date", name="uq_daily_balance_quotas_user_date"),
    )


class BalanceLookupReservation(Base):
    """In-flight atomic reservation tracking for balance lookups."""

    __tablename__ = "balance_lookup_reservations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    lookup_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="RESERVED", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
