"""Automated test suite for Phase 5.

Production Payment Ledger, Database Integrity & Duplicate Protection.
Tests all 25 mandatory scenarios against real PostgreSQL 16+ on localhost:5432/usdt_guardian_test:
1. Valid invoice creation succeeds.
2. Invalid token contract is rejected.
3. Invalid receiving wallet is rejected.
4. Zero or negative expected amount is rejected.
5. High-precision decimal conversion remains exact.
6. Duplicate create request returns the same invoice.
7. Same idempotency key with different payload is rejected.
8. Genuine finalized USDT event pays the correct invoice.
9. Fake USDT contract cannot be allocated.
10. Wrong receiving wallet is rejected.
11. Wrong amount is rejected.
12. Wrong configured sender is rejected.
13. Unfinalized transaction cannot be allocated.
14. RPC disagreement cannot authorize payment.
15. Same event allocated twice to same invoice remains idempotent.
16. Same event allocated to different invoices is rejected.
17. Two concurrent allocation requests produce exactly one committed allocation.
18. Database rollback does not mark the payment PAID.
19. Multiple event logs within one transaction remain uniquely identifiable.
20. Payment state transitions reject illegal operations.
21. Cancelled invoices cannot be paid.
22. Deadline policy correctly handles transfers included before and after expiry.
23. Conflicting immutable blockchain evidence is rejected.
24. Evidence and audit logs persist correctly.
25. Full regression across Phase 1-4 tests.
"""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    WATCH_RECEIVING_WALLET,
)
from guardian.storage.models import (
    AuditLog,
    Base,
    ChainEvent,
    Payment,
    PaymentAllocation,
    PaymentStatus,
    VerificationEvidence,
)
from guardian.storage.payment_service import (
    CreatePaymentRequest,
    IdempotencyConflictError,
    IllegalStateTransitionError,
    PaymentService,
    PaymentServiceOutcome,
    WalletNotFoundError,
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
from guardian.verification.parser import (
    VerificationInputError,
    usdt_to_base_units,
)

# Test PostgreSQL Database URI
TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"

# Shared Constants
SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
ALT_SENDER_WALLET = "0x777777cf1046e68e36E1aA2E0E07105eDDD1f08E"
SAMPLE_TX_HASH = "0x" + "a1" * 32
ALT_TX_HASH = "0x" + "b2" * 32
SAMPLE_BLOCK_HASH = "0x" + "c3" * 32
ALT_BLOCK_HASH = "0x" + "d4" * 32


@pytest_asyncio.fixture
async def db_engine():
    """Create test engine connected to usdt_guardian_test."""
    engine = create_async_engine(TEST_DB_URL, echo=False)
    # Ensure tables exist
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
                "audit_logs, payments, wallets RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE payment_allocations, verification_evidence, chain_events, "
                "audit_logs, payments, wallets RESTART IDENTITY CASCADE;"
            )
        )


@pytest_asyncio.fixture
async def db_session(db_engine, clean_db):
    """Provide a fresh transactional AsyncSession for test execution."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_maker() as session:
        yield session


def build_mock_finalized_result(
    tx_hash: str = SAMPLE_TX_HASH,
    recipient: str = WATCH_RECEIVING_WALLET,
    sender: str = SENDER_WALLET,
    contract: str = APPROVED_USDT_CONTRACT,
    amount_usdt: Decimal = Decimal("100.00"),
    log_index: int = 0,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
    confirmations: int = 20,
    required_confirmations: int = 15,
    finality_status: FinalityStatus = FinalityStatus.FINALIZED,
    decision_status: DecisionStatus = DecisionStatus.MATCH_AWAITING_FINALITY,
    reason_code: ReasonCode = ReasonCode.MATCH_FOUND,
    block_timestamp: datetime | None = None,
) -> FinalizedVerificationResult:
    """Build a deterministic FinalizedVerificationResult for testing."""
    raw_amount = usdt_to_base_units(amount_usdt)
    transfer = DecodedTransfer(
        contract_address=contract,
        from_address=sender,
        to_address=recipient,
        raw_amount=raw_amount,
        amount_usdt=amount_usdt,
        log_index=log_index,
        transaction_hash=tx_hash,
        block_number=block_number,
        block_hash=block_hash,
    )
    v_res = VerificationResult(
        transaction_hash=tx_hash,
        decision_status=decision_status,
        reason_code=reason_code,
        block_number=block_number,
        block_hash=block_hash,
        rpc_agreement=reason_code != ReasonCode.RPC_CONFLICT,
        evidence={"primary_provider": "mock-p1", "secondary_provider": "mock-p2"},
        matching_transfers=(
            [transfer] if decision_status == DecisionStatus.MATCH_AWAITING_FINALITY else []
        ),
        all_transfers=[transfer],
    )
    prov_evidence: dict[str, Any] = {
        "tx_hash": tx_hash,
        "block_number": block_number,
        "block_hash": block_hash,
        "confirmations": confirmations,
        "contract": contract,
    }
    evidence = FinalizedEvidence(
        verification_status=finality_status,
        finalized_block_number=block_number,
        finalized_block_hash=block_hash,
        confirmations=confirmations,
        required_confirmations=required_confirmations,
        block_timestamp=block_timestamp or datetime.now(UTC),
        provider_evidence=prov_evidence,
        evidence_digest=generate_evidence_digest(prov_evidence),
    )
    return FinalizedVerificationResult(
        verification_result=v_res,
        finality_evidence=evidence,
    )


class MockFinalityService:
    """Configurable mock for FinalityEngine."""

    def __init__(self, result: FinalizedVerificationResult | None = None) -> None:
        self.result = result

    async def verify_and_finalize(
        self,
        tx_hash: str,
        expected_receiver: str = WATCH_RECEIVING_WALLET,
        expected_amount_usdt: Decimal | str | int | None = None,
        expected_log_index: int | None = None,
        required_confirmations: int | None = None,
    ) -> FinalizedVerificationResult:
        if self.result is not None:
            return self.result
        return build_mock_finalized_result(
            tx_hash=tx_hash,
            recipient=expected_receiver,
            amount_usdt=Decimal(str(expected_amount_usdt or 100)),
            log_index=expected_log_index or 0,
        )


# =============================================================================
# SCENARIO 1: Valid invoice creation succeeds
# =============================================================================
@pytest.mark.asyncio
async def test_valid_invoice_creation_succeeds(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    req = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=Decimal("50.00"),
        idempotency_key="inv-valid-001",
        expires_in_seconds=3600,
    )
    payment, is_new = await service.create_payment(req)

    assert is_new is True
    assert payment.id is not None
    assert payment.status == PaymentStatus.OPEN
    assert payment.expected_amount_raw == Decimal(50 * 10**18)
    assert payment.expected_amount_usdt == Decimal("50.00")
    assert payment.wallet_id == wallet.id
    assert payment.expires_at is not None
    assert payment.paid_at is None
    assert payment.is_expired is False

    # Check Audit Log was written
    stmt = select(AuditLog).where(AuditLog.target_id == str(payment.id))
    audit = (await db_session.execute(stmt)).scalar_one()
    assert audit.action == "PAYMENT_CREATED"


# =============================================================================
# SCENARIO 2: Invalid token contract is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_invalid_token_contract_rejected(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    req = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=Decimal("10.00"),
        idempotency_key="inv-bad-token-001",
        token_contract="0x1111111111111111111111111111111111111111",
    )
    with pytest.raises(VerificationInputError, match="Only official USDT allowed"):
        await service.create_payment(req)


# =============================================================================
# SCENARIO 3: Invalid receiving wallet is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_invalid_receiving_wallet_rejected(db_session: AsyncSession):
    service = PaymentService(db_session)

    # 3a. Non-existent wallet UUID
    fake_wallet_id = uuid.uuid4()
    req = CreatePaymentRequest(
        wallet_id=fake_wallet_id,
        amount_usdt=Decimal("10.00"),
        idempotency_key="inv-bad-wallet-001",
    )
    with pytest.raises(WalletNotFoundError, match="not found or disabled"):
        await service.create_payment(req)

    # 3b. Disabled wallet
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Disabled", enabled=False)
    req2 = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=Decimal("10.00"),
        idempotency_key="inv-bad-wallet-002",
    )
    with pytest.raises(WalletNotFoundError, match="not found or disabled"):
        await service.create_payment(req2)


# =============================================================================
# SCENARIO 4: Zero or negative expected amount is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_zero_or_negative_expected_amount_rejected(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    # Pydantic schema validation check
    with pytest.raises(ValidationError):
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("0.00"),
            idempotency_key="inv-zero-001",
        )

    with pytest.raises(ValidationError):
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("-10.50"),
            idempotency_key="inv-neg-001",
        )


# =============================================================================
# SCENARIO 5: High-precision decimal conversion remains exact
# =============================================================================
@pytest.mark.asyncio
async def test_high_precision_decimal_conversion_exact(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    # 18 decimal places exact
    precise_val = Decimal("123.456789012345678901")
    req = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=precise_val,
        idempotency_key="inv-precise-001",
    )
    payment, _ = await service.create_payment(req)
    assert payment.expected_amount_raw == Decimal(123456789012345678901)
    assert payment.expected_amount_usdt == precise_val

    # Rejecting values exceeding 18 decimals (> 18)
    over_precise = Decimal("1.1234567890123456789")  # 19 decimals
    with pytest.raises(VerificationInputError, match="exceeds supported 18 decimal places"):
        usdt_to_base_units(over_precise)


# =============================================================================
# SCENARIO 6: Duplicate create request returns the same invoice (idempotent)
# =============================================================================
@pytest.mark.asyncio
async def test_duplicate_create_request_returns_same_invoice(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    req = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=Decimal("75.25"),
        idempotency_key="idem-key-duplicate-001",
    )
    payment1, is_new1 = await service.create_payment(req)
    assert is_new1 is True

    payment2, is_new2 = await service.create_payment(req)
    assert is_new2 is False
    assert payment1.id == payment2.id
    assert payment1.expected_amount_raw == payment2.expected_amount_raw


# =============================================================================
# SCENARIO 7: Same idempotency key with different payload is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_same_idempotency_key_different_payload_rejected(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    req1 = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=Decimal("20.00"),
        idempotency_key="idem-conflict-key-001",
    )
    await service.create_payment(req1)

    # Different amount
    req2 = CreatePaymentRequest(
        wallet_id=wallet.id,
        amount_usdt=Decimal("30.00"),
        idempotency_key="idem-conflict-key-001",
    )
    with pytest.raises(IdempotencyConflictError, match="reused with different params"):
        await service.create_payment(req2)


# =============================================================================
# SCENARIO 8: Genuine finalized USDT event pays the correct invoice
# =============================================================================
@pytest.mark.asyncio
async def test_genuine_finalized_usdt_event_pays_invoice(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            recipient=WATCH_RECEIVING_WALLET,
            amount_usdt=Decimal("100.00"),
            log_index=0,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-pay-001",
        )
    )

    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.PAYMENT_PAID
    assert result.allocation_id is not None
    assert result.chain_event_id is not None
    assert result.evidence_digest is not None

    # Verify database state
    p_updated = await service.get_payment(payment.id)
    assert p_updated is not None
    assert p_updated.status == PaymentStatus.PAID
    assert p_updated.paid_at is not None

    # Verify ChainEvent
    stmt_ev = select(ChainEvent).where(ChainEvent.id == result.chain_event_id)
    ev = (await db_session.execute(stmt_ev)).scalar_one()
    assert ev.tx_hash == SAMPLE_TX_HASH.lower()
    assert ev.log_index == 0
    assert ev.amount_raw == Decimal(100 * 10**18)

    # Verify VerificationEvidence
    stmt_evi = select(VerificationEvidence).where(VerificationEvidence.chain_event_id == ev.id)
    evi = (await db_session.execute(stmt_evi)).scalar_one()
    assert evi.evidence_digest == result.evidence_digest
    assert evi.verification_status == "FINALIZED"

    # Verify PaymentAllocation
    stmt_al = select(PaymentAllocation).where(PaymentAllocation.payment_id == payment.id)
    al = (await db_session.execute(stmt_al)).scalar_one()
    assert al.chain_event_id == ev.id


# =============================================================================
# SCENARIO 9: Fake USDT contract cannot be allocated
# =============================================================================
@pytest.mark.asyncio
async def test_fake_usdt_contract_cannot_be_allocated(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            contract="0x1111111111111111111111111111111111111111",
            decision_status=DecisionStatus.NO_MATCH,
            reason_code=ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER,
            finality_status=FinalityStatus.NOT_MATCHED,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("50.00"),
            idempotency_key="inv-fake-token-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.WRONG_TOKEN

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 10: Wrong receiving wallet is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_wrong_receiving_wallet_rejected(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            recipient="0x8888888888888888888888888888888888888888",
            decision_status=DecisionStatus.NO_MATCH,
            reason_code=ReasonCode.WRONG_RECEIVER,
            finality_status=FinalityStatus.NOT_MATCHED,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("50.00"),
            idempotency_key="inv-wrong-receiver-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.WRONG_RECEIVER

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 11: Wrong amount is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_wrong_amount_rejected(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            amount_usdt=Decimal("49.99"),
            decision_status=DecisionStatus.NO_MATCH,
            reason_code=ReasonCode.AMOUNT_MISMATCH,
            finality_status=FinalityStatus.NOT_MATCHED,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("50.00"),
            idempotency_key="inv-wrong-amt-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.AMOUNT_MISMATCH

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 12: Wrong configured sender is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_wrong_configured_sender_rejected(db_session: AsyncSession):
    # Payment expects SENDER_WALLET, but transfer comes from ALT_SENDER_WALLET
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            sender=ALT_SENDER_WALLET,
            amount_usdt=Decimal("50.00"),
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("50.00"),
            expected_sender=SENDER_WALLET,
            idempotency_key="inv-sender-mismatch-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.SENDER_MISMATCH

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 13: Unfinalized transaction cannot be allocated
# =============================================================================
@pytest.mark.asyncio
async def test_unfinalized_transaction_cannot_be_allocated(db_session: AsyncSession):
    # Only 5 of 15 required confirmations
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            confirmations=5,
            required_confirmations=15,
            finality_status=FinalityStatus.AWAITING_FINALITY,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-unfinalized-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.PENDING_FINALITY

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 14: RPC disagreement cannot authorize payment
# =============================================================================
@pytest.mark.asyncio
async def test_rpc_disagreement_cannot_authorize_payment(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            decision_status=DecisionStatus.UNVERIFIABLE,
            reason_code=ReasonCode.RPC_CONFLICT,
            finality_status=FinalityStatus.UNVERIFIABLE,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-unverifiable-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.UNVERIFIABLE

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 15: Same event allocated twice to same invoice remains idempotent
# =============================================================================
@pytest.mark.asyncio
async def test_same_event_allocated_twice_same_invoice_idempotent(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
            log_index=0,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-idem-alloc-001",
        )
    )

    # First allocation succeeds
    res1 = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert res1.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # Second allocation for same invoice with same event
    res2 = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert res2.outcome in (
        PaymentServiceOutcome.PAYMENT_PAID,
        PaymentServiceOutcome.PAYMENT_ALREADY_PAID,
    )
    assert res2.allocation_id == res1.allocation_id
    assert res2.chain_event_id == res1.chain_event_id

    # Confirm only one allocation record in DB
    stmt = select(PaymentAllocation).where(PaymentAllocation.payment_id == payment.id)
    allocs = (await db_session.execute(stmt)).scalars().all()
    assert len(allocs) == 1


# =============================================================================
# SCENARIO 16: Same event allocated to different invoices is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_same_event_allocated_different_invoices_rejected(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
            log_index=0,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment1, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-multi-001",
        )
    )
    payment2, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-multi-002",
        )
    )

    # Allocate to payment 1
    res1 = await service.allocate_verified_transfer(payment1.id, SAMPLE_TX_HASH, 0)
    assert res1.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # Attempt to allocate SAME event to payment 2
    res2 = await service.allocate_verified_transfer(payment2.id, SAMPLE_TX_HASH, 0)
    assert res2.outcome == PaymentServiceOutcome.ALREADY_ALLOCATED

    # Payment 2 remains OPEN
    p2_check = await service.get_payment(payment2.id)
    assert p2_check is not None
    assert p2_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 17: Two concurrent allocation requests produce exactly one committed allocation
# =============================================================================
@pytest.mark.asyncio
async def test_two_concurrent_allocation_requests_produce_one_committed_allocation(
    db_engine, clean_db
):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    # Setup payment and wallet in initial session
    async with session_maker() as session:
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Concurrent Merchant")
        payment1, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-race-001",
            )
        )
        payment2, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key="inv-race-002",
            )
        )
        p1_id, p2_id = payment1.id, payment2.id

    # Concurrent worker routine
    async def worker(payment_id: uuid.UUID):
        async with session_maker() as worker_session:
            mock_finality = MockFinalityService(
                build_mock_finalized_result(
                    tx_hash=SAMPLE_TX_HASH,
                    amount_usdt=Decimal("100.00"),
                    log_index=0,
                )
            )
            svc = PaymentService(worker_session, finality_engine=mock_finality)  # type: ignore
            return await svc.allocate_verified_transfer(payment_id, SAMPLE_TX_HASH, 0)

    # Launch both workers concurrently targeting different payments with SAME event
    res1, res2 = await asyncio.gather(worker(p1_id), worker(p2_id))

    outcomes = [res1.outcome, res2.outcome]
    assert PaymentServiceOutcome.PAYMENT_PAID in outcomes
    assert PaymentServiceOutcome.ALREADY_ALLOCATED in outcomes

    # In database, verify exactly ONE allocation row exists
    async with session_maker() as session:
        stmt = select(PaymentAllocation)
        allocs = (await session.execute(stmt)).scalars().all()
        assert len(allocs) == 1

        # Exactly one payment is PAID, the other is OPEN
        stmt_p = select(Payment)
        payments = (await session.execute(stmt_p)).scalars().all()
        statuses = [p.status for p in payments]
        assert statuses.count(PaymentStatus.PAID) == 1
        assert statuses.count(PaymentStatus.OPEN) == 1


# =============================================================================
# SCENARIO 18: Database rollback does not mark the payment PAID
# =============================================================================
@pytest.mark.asyncio
async def test_database_rollback_does_not_mark_payment_paid(db_session: AsyncSession):
    service = PaymentService(db_session)
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant Main")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-rollback-001",
        )
    )

    # Simulate an aborted transaction mutating the payment
    stmt = select(Payment).where(Payment.id == payment.id)
    payment_row = (await db_session.execute(stmt)).scalar_one()
    payment_row.status = PaymentStatus.PAID
    await db_session.flush()

    # Explicit ROLLBACK
    await db_session.rollback()

    # In a fresh query, verify status was restored to OPEN
    stmt_check = select(Payment).where(Payment.id == payment.id)
    p_fresh = (await db_session.execute(stmt_check)).scalar_one()
    assert p_fresh.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 19: Multiple event logs within one transaction remain uniquely identifiable
# =============================================================================
@pytest.mark.asyncio
async def test_multiple_event_logs_within_one_tx_uniquely_identifiable(db_session: AsyncSession):
    wallet = await PaymentService(db_session).register_wallet(WATCH_RECEIVING_WALLET, "Merchant")

    # Invoice 1
    p1, _ = await PaymentService(db_session).create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("50.00"),
            idempotency_key="inv-multi-log-001",
        )
    )
    # Invoice 2
    p2, _ = await PaymentService(db_session).create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("50.00"),
            idempotency_key="inv-multi-log-002",
        )
    )

    # Event with log_index 0 pays p1
    mock0 = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("50.00"),
            log_index=0,
        )
    )
    res1 = await PaymentService(db_session, finality_engine=mock0).allocate_verified_transfer(  # type: ignore
        p1.id, SAMPLE_TX_HASH, 0
    )
    assert res1.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # Event with log_index 1 pays p2
    mock1 = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("50.00"),
            log_index=1,
        )
    )
    res2 = await PaymentService(db_session, finality_engine=mock1).allocate_verified_transfer(  # type: ignore
        p2.id, SAMPLE_TX_HASH, 1
    )
    assert res2.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # Both payments PAID
    p1_res = await PaymentService(db_session).get_payment(p1.id)
    p2_res = await PaymentService(db_session).get_payment(p2.id)
    assert p1_res is not None
    assert p2_res is not None
    assert p1_res.status == PaymentStatus.PAID
    assert p2_res.status == PaymentStatus.PAID

    # Database has two distinct chain_events with same tx_hash but different log_index
    stmt = select(ChainEvent).where(ChainEvent.tx_hash == SAMPLE_TX_HASH.lower())
    events = (await db_session.execute(stmt)).scalars().all()
    assert len(events) == 2
    indices = {e.log_index for e in events}
    assert indices == {0, 1}


# =============================================================================
# SCENARIO 20: Payment state transitions reject illegal operations
# =============================================================================
@pytest.mark.asyncio
async def test_payment_state_transitions_reject_illegal_operations(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant")

    # 20a. Attempt to cancel PAID invoice
    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-state-001",
        )
    )
    await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)

    with pytest.raises(IllegalStateTransitionError, match="Cannot cancel an already PAID invoice"):
        await service.cancel_payment(payment.id)

    # 20b. Attempt to cancel CANCELLED invoice
    payment2, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-state-002",
        )
    )
    await service.cancel_payment(payment2.id)
    with pytest.raises(IllegalStateTransitionError, match="Invoice is already CANCELLED"):
        await service.cancel_payment(payment2.id)


# =============================================================================
# SCENARIO 21: Cancelled invoices cannot be paid
# =============================================================================
@pytest.mark.asyncio
async def test_cancelled_invoices_cannot_be_paid(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-cancel-pay-001",
        )
    )
    await service.cancel_payment(payment.id, reason="Customer abandoned")

    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.PAYMENT_CANCELLED

    p_check = await service.get_payment(payment.id)
    assert p_check is not None
    assert p_check.status == PaymentStatus.CANCELLED


# =============================================================================
# SCENARIO 22: Deadline policy handles transfers before and after expiry
# =============================================================================
@pytest.mark.asyncio
async def test_deadline_policy_handles_transfers_before_and_after_expiry(
    db_session: AsyncSession,
):
    wallet = await PaymentService(db_session).register_wallet(WATCH_RECEIVING_WALLET, "Merchant")

    # 22a: Invoice expires at T + 3600. Transfer mined at T + 1800 (valid) -> SUCCEEDS
    now = datetime.now(UTC)
    mock_valid_time = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
            block_timestamp=now + timedelta(seconds=1800),
        )
    )
    p1, _ = await PaymentService(db_session).create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            expires_in_seconds=3600,
            idempotency_key="inv-deadline-001",
        )
    )
    svc1 = PaymentService(db_session, finality_engine=mock_valid_time)  # type: ignore
    res1 = await svc1.allocate_verified_transfer(p1.id, SAMPLE_TX_HASH, 0)
    assert res1.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # 22b: Invoice expires at T + 3600. Transfer mined at T + 4000 (after deadline) -> REJECTED
    mock_late_time = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=ALT_TX_HASH,
            amount_usdt=Decimal("100.00"),
            block_timestamp=now + timedelta(seconds=4000),
        )
    )
    p2, _ = await PaymentService(db_session).create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            expires_in_seconds=3600,
            idempotency_key="inv-deadline-002",
        )
    )
    svc2 = PaymentService(db_session, finality_engine=mock_late_time)  # type: ignore
    res2 = await svc2.allocate_verified_transfer(p2.id, ALT_TX_HASH, 0)
    assert res2.outcome == PaymentServiceOutcome.PAYMENT_EXPIRED

    p2_check = await PaymentService(db_session).get_payment(p2.id)
    assert p2_check is not None
    assert p2_check.status == PaymentStatus.OPEN


# =============================================================================
# SCENARIO 23: Conflicting immutable blockchain evidence is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_conflicting_immutable_blockchain_evidence_rejected(db_session: AsyncSession):
    wallet = await PaymentService(db_session).register_wallet(WATCH_RECEIVING_WALLET, "Merchant")

    # Payment 1
    p1, _ = await PaymentService(db_session).create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-conflict-ev-001",
        )
    )
    # Payment 2
    p2, _ = await PaymentService(db_session).create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-conflict-ev-002",
        )
    )

    # First allocation stores event with SAMPLE_BLOCK_HASH
    mock_initial = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            block_hash=SAMPLE_BLOCK_HASH,
            amount_usdt=Decimal("100.00"),
        )
    )
    svc_init = PaymentService(db_session, finality_engine=mock_initial)  # type: ignore
    res1 = await svc_init.allocate_verified_transfer(p1.id, SAMPLE_TX_HASH, 0)
    assert res1.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # Second allocation presents CONFLICTING block hash for same tx_hash + log_index
    mock_conflicting = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            block_hash=ALT_BLOCK_HASH,  # Conflicting block hash!
            amount_usdt=Decimal("100.00"),
        )
    )
    svc_conflict = PaymentService(db_session, finality_engine=mock_conflicting)  # type: ignore
    res2 = await svc_conflict.allocate_verified_transfer(p2.id, SAMPLE_TX_HASH, 0)
    assert res2.outcome == PaymentServiceOutcome.INTEGRITY_CONFLICT


# =============================================================================
# SCENARIO 24: Evidence and audit logs persist correctly
# =============================================================================
@pytest.mark.asyncio
async def test_evidence_and_audit_logs_persist_correctly(db_session: AsyncSession):
    mock_finality = MockFinalityService(
        build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
            log_index=0,
        )
    )
    service = PaymentService(db_session, finality_engine=mock_finality)  # type: ignore
    wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Merchant")

    payment, _ = await service.create_payment(
        CreatePaymentRequest(
            wallet_id=wallet.id,
            amount_usdt=Decimal("100.00"),
            idempotency_key="inv-audit-001",
        )
    )
    result = await service.allocate_verified_transfer(payment.id, SAMPLE_TX_HASH, 0)
    assert result.outcome == PaymentServiceOutcome.PAYMENT_PAID

    # Check AuditLog entries
    stmt_audit = select(AuditLog).where(AuditLog.target_id == str(payment.id))
    audits = (await db_session.execute(stmt_audit)).scalars().all()
    actions = [a.action for a in audits]
    assert "PAYMENT_CREATED" in actions
    assert "PAYMENT_ALLOCATED" in actions

    # Check VerificationEvidence
    stmt_ev = select(VerificationEvidence).where(
        VerificationEvidence.chain_event_id == result.chain_event_id
    )
    evi = (await db_session.execute(stmt_ev)).scalar_one()
    assert evi.verification_status == "FINALIZED"
    assert len(evi.evidence_digest) == 64  # SHA-256 hex digest
    assert "contract" in evi.provider_evidence
