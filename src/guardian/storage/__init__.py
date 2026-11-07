"""Storage layer for USDT Guardian Pro.

Provides:
- PostgreSQL async engine, sessionmaker, and schema management
- SQLAlchemy 2.0 async models for payments, chain events, evidence, and audit logs
- Typed PaymentService managing payments, duplicate protection, and on-chain allocations
"""

from guardian.storage.database import (
    drop_db_schema,
    get_async_engine,
    get_async_session_maker,
    init_db_schema,
)
from guardian.storage.models import (
    AuditLog,
    Base,
    ChainEvent,
    CursorStatus,
    MonitorCursor,
    MonitorScanRun,
    NotificationOutbox,
    OutboxDeliveryStatus,
    Payment,
    PaymentAllocation,
    PaymentStatus,
    ScanRunStatus,
    TelegramUser,
    TelegramUserRole,
    VerificationEvidence,
    Wallet,
)
from guardian.storage.payment_service import (
    AllocationResult,
    CreatePaymentRequest,
    IdempotencyConflictError,
    IllegalStateTransitionError,
    PaymentNotFoundError,
    PaymentResponse,
    PaymentService,
    PaymentServiceError,
    PaymentServiceOutcome,
    WalletNotFoundError,
)

__all__ = [
    # Database helpers
    "get_async_engine",
    "get_async_session_maker",
    "init_db_schema",
    "drop_db_schema",
    # Models
    "Base",
    "Wallet",
    "Payment",
    "PaymentStatus",
    "ChainEvent",
    "VerificationEvidence",
    "PaymentAllocation",
    "AuditLog",
    "TelegramUser",
    "TelegramUserRole",
    "MonitorCursor",
    "MonitorScanRun",
    "NotificationOutbox",
    "CursorStatus",
    "ScanRunStatus",
    "OutboxDeliveryStatus",
    # Service & Schemas
    "PaymentService",
    "PaymentServiceOutcome",
    "CreatePaymentRequest",
    "PaymentResponse",
    "AllocationResult",
    "PaymentServiceError",
    "IdempotencyConflictError",
    "IllegalStateTransitionError",
    "WalletNotFoundError",
    "PaymentNotFoundError",
]
