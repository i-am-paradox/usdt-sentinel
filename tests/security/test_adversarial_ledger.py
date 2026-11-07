"""Adversarial and security test suite: Payment Ledger Integrity & Concurrency Protection.

Mandatory Audit Scenarios Covered:
15. Duplicate transaction allocation is rejected (same event cannot pay multiple invoices).
16. Concurrent allocation attempts produce only one committed allocation (real PostgreSQL race).
17. Database rollback preserves unpaid state (no corrupt partial state).
"""

import asyncio
import uuid
from datetime import UTC, datetime
from decimal import Decimal

import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    WATCH_RECEIVING_WALLET,
)
from guardian.storage.models import (
    Base,
    ChainEvent,
    Payment,
    PaymentAllocation,
    PaymentStatus,
)
from guardian.storage.payment_service import (
    CreatePaymentRequest,
    PaymentService,
    PaymentServiceOutcome,
)
from guardian.verification.finality import (
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
    generate_evidence_digest,
)
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationResult,
)
from guardian.verification.parser import usdt_to_base_units

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"

SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
SAMPLE_TX_HASH = "0x" + "ee" * 32
SAMPLE_BLOCK_HASH = "0x" + "ff" * 32


@pytest_asyncio.fixture
async def db_engine():
    """Create test engine connected to usdt_guardian_test."""
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def clean_db(db_engine):
    """Truncate tables in reverse foreign key order before and after tests."""
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE payment_allocations, verification_evidence, chain_events, "
                "audit_logs, payments, wallets, monitor_scan_runs, monitor_cursors, "
                "notification_outbox RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE payment_allocations, verification_evidence, chain_events, "
                "audit_logs, payments, wallets, monitor_scan_runs, monitor_cursors, "
                "notification_outbox RESTART IDENTITY CASCADE;"
            )
        )


def _build_finalized_result(
    tx_hash: str = SAMPLE_TX_HASH,
    amount_usdt: Decimal = Decimal("100.00"),
    log_index: int = 0,
) -> FinalizedVerificationResult:
    raw_amount = usdt_to_base_units(amount_usdt)
    transfer = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=raw_amount,
        amount_usdt=amount_usdt,
        log_index=log_index,
        transaction_hash=tx_hash,
        block_number=40_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    v_res = VerificationResult(
        transaction_hash=tx_hash,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        block_number=40_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
        rpc_agreement=True,
        matching_transfers=[transfer],
        all_transfers=[transfer],
    )
    evidence_payload = {"tx_hash": tx_hash, "confirmations": 25}
    f_evidence = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=40_000_000,
        finalized_block_hash=SAMPLE_BLOCK_HASH,
        confirmations=25,
        required_confirmations=15,
        provider_evidence=evidence_payload,
        evidence_digest=generate_evidence_digest(evidence_payload),
        verified_at=datetime.now(UTC),
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evidence)


class MockFinalityService:
    def __init__(self, result: FinalizedVerificationResult):
        self.result = result

    async def verify_and_finalize(self, **kwargs) -> FinalizedVerificationResult:
        return self.result


@pytest.mark.asyncio
async def test_case_15_duplicate_transaction_allocation_rejected(db_engine, clean_db):
    """Case 15: One on-chain transfer event cannot be allocated to multiple invoices."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Secured Merchant")

        payment1, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-sec-001",
            )
        )
        payment2, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-sec-002",
            )
        )

        mock_finality = MockFinalityService(_build_finalized_result(SAMPLE_TX_HASH))
        service.finality_engine = mock_finality  # type: ignore

        # Allocate to Payment 1 -> SUCCESS
        res1 = await service.allocate_verified_transfer(payment1.id, SAMPLE_TX_HASH, 0)
        assert res1.outcome == PaymentServiceOutcome.PAYMENT_PAID

        # Attempt to allocate SAME event to Payment 2 -> MUST BE REJECTED
        res2 = await service.allocate_verified_transfer(payment2.id, SAMPLE_TX_HASH, 0)
        assert res2.outcome == PaymentServiceOutcome.ALREADY_ALLOCATED
        assert str(payment1.id) in res2.detail

        # Verify Payment 2 remains OPEN and unpaid
        p2_fresh = await service.get_payment(payment2.id)
        assert p2_fresh is not None
        assert p2_fresh.status == PaymentStatus.OPEN
        assert p2_fresh.paid_at is None


@pytest.mark.asyncio
async def test_case_16_concurrent_allocation_attempts_produce_one_committed_allocation(
    db_engine, clean_db
):
    """Case 16: Two concurrent allocation requests produce exactly one committed allocation."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Race Merchant")
        payment1, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-race-sec-01",
            )
        )
        payment2, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-race-sec-02",
            )
        )
        p1_id, p2_id = payment1.id, payment2.id

    async def worker(payment_id: uuid.UUID):
        async with session_maker() as worker_session:
            mock_finality = MockFinalityService(_build_finalized_result(SAMPLE_TX_HASH))
            svc = PaymentService(worker_session, finality_engine=mock_finality)  # type: ignore
            return await svc.allocate_verified_transfer(payment_id, SAMPLE_TX_HASH, 0)

    # Launch concurrent allocation on two separate connections in PostgreSQL
    res1, res2 = await asyncio.gather(worker(p1_id), worker(p2_id))

    outcomes = [res1.outcome, res2.outcome]
    assert PaymentServiceOutcome.PAYMENT_PAID in outcomes
    assert PaymentServiceOutcome.ALREADY_ALLOCATED in outcomes

    # Verify exactly ONE allocation and ONE ChainEvent in database
    async with session_maker() as session:
        allocs = (await session.execute(select(PaymentAllocation))).scalars().all()
        events = (await session.execute(select(ChainEvent))).scalars().all()
        assert len(allocs) == 1
        assert len(events) == 1


@pytest.mark.asyncio
async def test_case_17_database_rollback_preserves_unpaid_state(db_engine, clean_db):
    """Case 17: In-flight database transaction failure cleanly rolls back
    without marking invoice PAID.
    """
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Rollback Merchant")
        payment, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-rollback-sec",
            )
        )
        pid = payment.id

    # Simulate an operation where session fails mid-flight
    async with session_maker() as session:
        stmt = select(Payment).where(Payment.id == pid).with_for_update()
        locked = (await session.execute(stmt)).scalar_one()
        # Deliberately modify in memory
        locked.status = PaymentStatus.PAID
        locked.paid_at = datetime.now(UTC)
        # Deliberately trigger rollback instead of commit
        await session.rollback()

    # Query in fresh session: Status MUST remain OPEN
    async with session_maker() as session:
        stmt = select(Payment).where(Payment.id == pid)
        fresh_payment = (await session.execute(stmt)).scalar_one()
        assert fresh_payment.status == PaymentStatus.OPEN
        assert fresh_payment.paid_at is None

        # Verify no rogue allocations exist
        allocs = (await session.execute(select(PaymentAllocation))).scalars().all()
        assert len(allocs) == 0
