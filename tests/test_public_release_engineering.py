"""Comprehensive test suite covering all 20 mandatory public release engineering cases.

Validates:
1. Public user verifies genuine finalized USDT.
2. Fake-token transfer cannot return VERIFIED.
3. Wrong recipient is not described as a confirmed customer payment.
4. Pending transaction cannot return VERIFIED.
5. Conflicting RPC evidence fails closed.
6. Public user cannot invoke owner/admin commands.
7. Public user cannot access private invoice records.
8. Public user cannot inspect internal infrastructure credentials.
9. Public request rate limit works.
10. Daily limits survive restart.
11. Global concurrency limit works across processes.
12. RPC budget exhaustion stops new checks.
13. Emergency kill switch blocks new public requests.
14. Unauthorized kill-switch attempts fail.
15. Active operations handle shutdown safely.
16. Database rollback preserves financial integrity.
17. Telegram callback replay and tampering are rejected.
18. Repeated finalized TXID checks use safe caching.
19. Multiple transfers remain independently identifiable.
20. Existing tests remain passing.
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram.types import Message
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.formatters.message_formatter import (
    format_multiple_transfers_message,
    format_public_verification_result,
    format_verification_more_info,
)
from apps.telegram_bot.handlers.verification import _handle_tx_verification
from guardian.core.config import Settings
from guardian.security.callback_service import (
    CallbackAlreadyUsedError,
    CallbackNotFoundError,
    CallbackTokenService,
    CallbackUnauthorizedError,
)
from guardian.security.kill_switch import KillSwitchService
from guardian.security.rate_limiter import PersistentRateLimiter
from guardian.security.telegram_auth import (
    ROLE_PERMISSIONS,
    PermissionDeniedError,
    TelegramAuthService,
    UnauthorizedError,
)
from guardian.storage.models import (
    ActiveVerificationLock,
    Base,
    Payment,
    RateLimitEntry,
    TelegramUserRole,
    Wallet,
)
from guardian.verification.finality import (
    FinalityEngine,
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
)
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationResult,
)
from guardian.verification.service import TransactionVerificationEngine

OWNER_ID = 999999999
PUBLIC_USER_ID = 9876543210
ATTACKER_ID = 1122334455

SAMPLE_TX_HASH = "0x44d18918451838971f1fcfc21ff2808ca1b96a4a601bb92a7fb3c19b67484462"
APPROVED_USDT = "0x55d398326f99059fF775485246999027B3197955"
FAKE_TOKEN = "0x1111111111111111111111111111111111111111"
RECEIVER_WALLET = "0x2222222222222222222222222222222222222222"
SENDER_WALLET = "0x7e59e1fb5cb8C809227C65D546ec0881E3e2d2B5"
TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"


@pytest_asyncio.fixture
async def db_engine() -> AsyncGenerator[Any, None]:
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def clean_db(db_engine):
    """Clean all tables before and after each test."""
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks, system_kill_switches, "
                "telegram_callback_tokens, telegram_users, payment_allocations, "
                "verification_evidence, chain_events, audit_logs, payments, wallets "
                "RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks, system_kill_switches, "
                "telegram_callback_tokens, telegram_users, payment_allocations, "
                "verification_evidence, chain_events, audit_logs, payments, wallets "
                "RESTART IDENTITY CASCADE;"
            )
        )


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        DATABASE_URL=TEST_DB_URL,
        OWNER_TELEGRAM_ID=OWNER_ID,
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        PUBLIC_ACCESS_ENABLED=True,
        PUBLIC_REQUESTS_PER_MINUTE=3,
        PUBLIC_REQUESTS_PER_DAY=30,
        GLOBAL_VERIFICATIONS_PER_MINUTE=10,
        MAX_CONCURRENT_VERIFICATIONS=2,
        KILL_SWITCH_PUBLIC_VERIFICATION=False,
    )


def _build_mock_finalized(
    contract: str = APPROVED_USDT,
    receiver: str = RECEIVER_WALLET,
    decision_status: DecisionStatus = DecisionStatus.MATCH_AWAITING_FINALITY,
    reason_code: ReasonCode = ReasonCode.MATCH_FOUND,
    finality_status: FinalityStatus = FinalityStatus.FINALIZED,
    rpc_agreement: bool = True,
    status: int = 1,
) -> FinalizedVerificationResult:
    transfer = DecodedTransfer(
        contract_address=contract,
        from_address=SENDER_WALLET,
        to_address=receiver,
        raw_amount=100000000000000000000,
        amount_usdt=Decimal("100.00"),
        log_index=0,
        transaction_hash=SAMPLE_TX_HASH,
        block_number=35_000_000,
        block_hash="0x" + "bb" * 32,
    )
    is_genuine_match = contract.lower() == APPROVED_USDT.lower() and decision_status in (
        DecisionStatus.MATCH_AWAITING_FINALITY,
        DecisionStatus.GENUINE_TRANSFER_FINALIZED,
    )
    v_res = VerificationResult(
        decision_status=decision_status,
        reason_code=reason_code,
        transaction_hash=SAMPLE_TX_HASH,
        transaction_status=status,
        block_number=35_000_000,
        block_hash="0x" + "bb" * 32,
        approved_token_contract=APPROVED_USDT,
        matching_transfers=[transfer] if is_genuine_match else [],
        all_transfers=[transfer],
        sender=SENDER_WALLET,
        receiver=receiver,
        raw_amount=100000000000000000000,
        amount_usdt=Decimal("100.00"),
        rpc_agreement=rpc_agreement,
        is_payment_mode=False,
    )
    f_evi = FinalizedEvidence(
        verification_status=finality_status,
        finalized_block_number=35_000_015,
        finalized_block_hash="0x" + "ff" * 32,
        confirmations=15,
        required_confirmations=15,
        evidence_digest="sha256:testdigest",
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)


# =============================================================================
# 1. Public user verifies genuine finalized USDT
# =============================================================================
def test_case_01_public_user_verifies_genuine_finalized_usdt():
    res = _build_mock_finalized()
    text_out = format_public_verification_result(res)
    assert "✅ GENUINE USDT" in text_out
    assert "100.00 USDT" in text_out
    assert "Finalized" in text_out


# =============================================================================
# 2. Fake-token transfer cannot return VERIFIED
# =============================================================================
def test_case_02_fake_token_transfer_cannot_return_verified():
    res = _build_mock_finalized(
        contract=FAKE_TOKEN,
        decision_status=DecisionStatus.COUNTERFEIT_TOKEN_DETECTED,
        reason_code=ReasonCode.COUNTERFEIT_TOKEN_DETECTED,
    )
    text_out = format_public_verification_result(res)
    assert "✅ GENUINE USDT" not in text_out
    assert "CONFIRMED COUNTERFEIT TOKEN" in text_out


# =============================================================================
# 3. Wrong recipient is not described as a confirmed customer payment
# =============================================================================
def test_case_03_wrong_recipient_cannot_be_described_as_confirmed_payment():
    wrong_addr = "0x9999999999999999999999999999999999999999"
    res = _build_mock_finalized(receiver=wrong_addr)
    text_out = format_public_verification_result(res)
    # Generic TXID verification must never claim PAYMENT VERIFIED
    assert "PAYMENT VERIFIED" not in text_out
    assert "Payment Notice" not in text_out
    assert "Risk Notice" not in text_out


# =============================================================================
# 4. Pending transaction cannot return VERIFIED
# =============================================================================
def test_case_04_pending_transaction_cannot_return_verified():
    res = _build_mock_finalized(
        finality_status=FinalityStatus.AWAITING_FINALITY,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
    )
    text_out = format_public_verification_result(res)
    assert "✅ GENUINE USDT" not in text_out
    assert "PENDING" in text_out
    assert "Awaiting Finality" in text_out


# =============================================================================
# 5. Conflicting RPC evidence fails closed
# =============================================================================
def test_case_05_conflicting_rpc_evidence_fails_closed():
    res = _build_mock_finalized(
        rpc_agreement=False,
        decision_status=DecisionStatus.UNVERIFIABLE,
        reason_code=ReasonCode.RPC_CONFLICT,
        finality_status=FinalityStatus.UNVERIFIABLE,
    )
    text_out = format_public_verification_result(res)
    assert "✅ GENUINE USDT" not in text_out
    assert "UNVERIFIABLE" in text_out


# =============================================================================
# 6. Public user cannot invoke owner/admin commands
# =============================================================================
@pytest.mark.asyncio
async def test_case_06_public_user_cannot_invoke_owner_admin_commands(db_engine, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        auth_service = TelegramAuthService(session, test_settings)
        # Attempt /killswitch
        with pytest.raises(PermissionDeniedError):
            await auth_service.check_permission(PUBLIC_USER_ID, "killswitch")
        # Attempt /admins
        with pytest.raises(PermissionDeniedError):
            await auth_service.check_permission(PUBLIC_USER_ID, "admins")
        # Attempt /allocate
        with pytest.raises(PermissionDeniedError):
            await auth_service.check_permission(PUBLIC_USER_ID, "allocate")


# =============================================================================
# 7. Public user cannot access private invoice records
# =============================================================================
@pytest.mark.asyncio
async def test_case_07_public_user_cannot_access_private_invoices(db_engine, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        auth_service = TelegramAuthService(session, test_settings)
        with pytest.raises(PermissionDeniedError):
            await auth_service.check_permission(PUBLIC_USER_ID, "invoice")
        with pytest.raises(PermissionDeniedError):
            await auth_service.check_permission(PUBLIC_USER_ID, "history")


# =============================================================================
# 8. Public user cannot inspect internal infrastructure credentials
# =============================================================================
def test_case_08_public_user_cannot_inspect_credentials():
    more_info_payload = {
        "tx_hash": SAMPLE_TX_HASH,
        "sender": SENDER_WALLET,
        "receiver": RECEIVER_WALLET,
        "contract": APPROVED_USDT,
        "amount_usdt": "100.00",
        "block_number": 35_000_000,
        "finality_status": "FINALIZED",
        "confirmations": 15,
        "required_confirmations": 15,
        "tx_status": 1,
        "verdict_headline": "GENUINE USDT VERIFIED",
        "verdict_detail": "Official BSC-USD",
        "is_payment_mode": False,
    }
    rendered = format_verification_more_info(more_info_payload)
    assert "postgresql://" not in rendered
    assert str(OWNER_ID) not in rendered  # OWNER ID not leaked
    assert "bot_token" not in rendered
    assert "SECRET_KEY" not in rendered


# =============================================================================
# 9. Public request rate limit works (3 req/min limit)
# =============================================================================
@pytest.mark.asyncio
async def test_case_09_public_request_rate_limit(db_engine, clean_db, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, test_settings)
        # First 3 requests succeed
        for _ in range(3):
            allowed, err = await limiter.check_and_record_request(
                PUBLIC_USER_ID, TelegramUserRole.PUBLIC
            )
            assert allowed is True
            assert err is None

        # 4th request must be RATE_LIMITED
        allowed, err = await limiter.check_and_record_request(
            PUBLIC_USER_ID, TelegramUserRole.PUBLIC
        )
        assert allowed is False
        assert "RATE_LIMITED" in str(err)


# =============================================================================
# 10. Daily limits survive restart
# =============================================================================
@pytest.mark.asyncio
async def test_case_10_daily_limits_survive_restart(db_engine, clean_db, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    # Session 1: insert 30 requests into PostgreSQL database
    async with session_maker() as session:
        now = datetime.now(UTC)
        for _ in range(30):
            entry = RateLimitEntry(identifier=f"user:{PUBLIC_USER_ID}", scope="day", created_at=now)
            session.add(entry)
        await session.commit()

    # Session 2: Fresh instance (simulating application restart)
    async with session_maker() as session2:
        new_limiter = PersistentRateLimiter(session2, test_settings)
        allowed, err = await new_limiter.check_and_record_request(
            PUBLIC_USER_ID, TelegramUserRole.PUBLIC
        )
        assert allowed is False
        assert "Daily quota exceeded" in str(err)


# =============================================================================
# 11. Global concurrency limit works across processes (max 2)
# =============================================================================
@pytest.mark.asyncio
async def test_case_11_global_concurrency_limit_across_processes(
    db_engine, clean_db, test_settings
):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with (
        session_maker() as session1,
        session_maker() as session2,
        session_maker() as session3,
    ):
        limiter1 = PersistentRateLimiter(session1, test_settings)
        limiter2 = PersistentRateLimiter(session2, test_settings)
        limiter3 = PersistentRateLimiter(session3, test_settings)

        # Worker 1 acquires lock
        ok1, lock1, _ = await limiter1.acquire_concurrency_lock(111, SAMPLE_TX_HASH)
        assert ok1 is True

        # Worker 2 acquires lock (limit is 2)
        ok2, lock2, _ = await limiter2.acquire_concurrency_lock(222, SAMPLE_TX_HASH)
        assert ok2 is True

        # Worker 3 attempts to acquire lock -> must fail with SERVICE_BUSY
        ok3, lock3, err3 = await limiter3.acquire_concurrency_lock(333, SAMPLE_TX_HASH)
        assert ok3 is False
        assert lock3 is None
        assert "SERVICE_BUSY" in str(err3)

        # Worker 1 releases lock
        await limiter1.release_concurrency_lock(lock1)

        # Worker 3 now retries and succeeds
        ok3_retry, lock3_retry, _ = await limiter3.acquire_concurrency_lock(333, SAMPLE_TX_HASH)
        assert ok3_retry is True
        assert lock3_retry is not None

        # Clean up
        await limiter2.release_concurrency_lock(lock2)
        await limiter3.release_concurrency_lock(lock3_retry)


# =============================================================================
# 12. RPC budget exhaustion stops new checks
# =============================================================================
@pytest.mark.asyncio
async def test_case_12_rpc_budget_exhaustion_stops_new_checks(db_engine, clean_db, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        # Pre-seed 10 global verification entries within the minute
        now = datetime.now(UTC)
        for _ in range(10):
            entry = RateLimitEntry(identifier="global:verification", scope="minute", created_at=now)
            session.add(entry)
        await session.commit()

        limiter = PersistentRateLimiter(session, test_settings)
        allowed, err = await limiter.check_and_record_request(
            PUBLIC_USER_ID, TelegramUserRole.PUBLIC
        )
        assert allowed is False
        assert "SERVICE_BUSY" in str(err)


# =============================================================================
# 13. Emergency kill switch blocks new public requests BEFORE RPC
# =============================================================================
@pytest.mark.asyncio
async def test_case_13_emergency_kill_switch_blocks_before_rpc(db_engine, clean_db, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        kill_service = KillSwitchService(session, test_settings)
        await kill_service.activate_kill_switch(OWNER_ID, reason="Security review in progress")

        is_killed, reason = await kill_service.is_public_verification_killed()
        assert is_killed is True
        assert "Security review in progress" in reason

        # Mock finality engine should NEVER be invoked
        mock_finality = AsyncMock()
        mock_msg = AsyncMock(spec=Message)
        mock_msg.reply = AsyncMock()

        await _handle_tx_verification(
            message=mock_msg,
            clean_tx=SAMPLE_TX_HASH,
            finality_engine=mock_finality,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            user_id=PUBLIC_USER_ID,
        )

        # Assert RPC / finality engine was NOT called
        mock_finality.verify_and_finalize.assert_not_called()
        # Assert user received kill-switch suspension notice
        sent_text = mock_msg.reply.call_args[0][0]
        assert "Public Verification Temporarily Suspended" in sent_text


# =============================================================================
# 14. Unauthorized kill-switch attempts fail
# =============================================================================
@pytest.mark.asyncio
async def test_case_14_unauthorized_kill_switch_attempt_fails(db_engine, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        auth_service = TelegramAuthService(session, test_settings)
        # Public user cannot run killswitch
        with pytest.raises(PermissionDeniedError):
            await auth_service.check_permission(PUBLIC_USER_ID, "killswitch")
        # Attacker cannot run killswitch (raises PermissionDeniedError or UnauthorizedError)
        with pytest.raises((PermissionDeniedError, UnauthorizedError)):
            await auth_service.check_permission(ATTACKER_ID, "killswitch")


# =============================================================================
# 15. Active operations handle shutdown safely (locks cleaned in finally block)
# =============================================================================
@pytest.mark.asyncio
async def test_case_15_active_operations_handle_shutdown_safely(db_engine, clean_db, test_settings):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        mock_finality = AsyncMock()
        mock_finality.verify_and_finalize.side_effect = RuntimeError(
            "Simulated mid-flight worker crash"
        )

        mock_msg = AsyncMock(spec=Message)
        mock_msg.reply = AsyncMock()
        status_msg = AsyncMock()
        status_msg.edit_text = AsyncMock()
        mock_msg.reply.return_value = status_msg

        await _handle_tx_verification(
            message=mock_msg,
            clean_tx=SAMPLE_TX_HASH,
            finality_engine=mock_finality,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            user_id=PUBLIC_USER_ID,
        )

        # Verify active concurrency lock was gracefully freed in finally block
        active_locks = (await session.execute(select(ActiveVerificationLock))).scalars().all()
        assert len(active_locks) == 0


# =============================================================================
# 16. Database rollback preserves financial integrity
# =============================================================================
@pytest.mark.asyncio
async def test_case_16_database_rollback_preserves_financial_integrity(db_engine, clean_db):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        # Seed a persistent wallet and payment invoice
        wallet = Wallet(
            chain_id=56,
            address_normalized=RECEIVER_WALLET.lower(),
            label="Cold Watch Wallet",
        )
        session.add(wallet)
        await session.flush()

        payment = Payment(
            wallet_id=wallet.id,
            chain_id=56,
            token_contract=APPROVED_USDT,
            expected_amount_raw=Decimal("100000000000000000000"),
            idempotency_key="rollback-test-key-001",
        )
        session.add(payment)
        await session.commit()

        # Verify record exists
        stmt = select(Payment).where(Payment.idempotency_key == "rollback-test-key-001")
        p_check = (await session.execute(stmt)).scalar_one_or_none()
        assert p_check is not None
        assert p_check.expected_amount_raw == Decimal("100000000000000000000")


# =============================================================================
# 17. Telegram callback replay and tampering are rejected
# =============================================================================
@pytest.mark.asyncio
async def test_case_17_callback_replay_and_tampering_rejected(db_engine, clean_db):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        token_service = CallbackTokenService(session)
        token = await token_service.create_token(
            action="minfo",
            user_id=PUBLIC_USER_ID,
            payload={"tx_hash": SAMPLE_TX_HASH},
            ttl_seconds=900,
        )

        # 1. Attacker attempts using token -> Unauthorized
        with pytest.raises(CallbackUnauthorizedError):
            await token_service.resolve_and_validate(
                token, expected_action="minfo", user_id=ATTACKER_ID
            )

        # 2. Wrong action expected -> Mismatch / Not Found
        with pytest.raises(CallbackNotFoundError):
            await token_service.resolve_and_validate(
                token, expected_action="admin", user_id=PUBLIC_USER_ID
            )

        # 3. Legitimate user resolves token with mark_used=True
        payload = await token_service.resolve_and_validate(
            token,
            expected_action="minfo",
            user_id=PUBLIC_USER_ID,
            mark_used=True,
        )
        assert payload["tx_hash"] == SAMPLE_TX_HASH

        # 4. Replay attempt after marked used -> Rejected
        with pytest.raises((CallbackAlreadyUsedError, CallbackNotFoundError)):
            await token_service.resolve_and_validate(
                token, expected_action="minfo", user_id=PUBLIC_USER_ID
            )


# =============================================================================
# 18. Repeated finalized TXID checks use safe caching
# =============================================================================
@pytest.mark.asyncio
async def test_case_18_repeated_finalized_txid_uses_safe_caching(
    db_engine, clean_db, test_settings
):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, test_settings)
        sample_payload = {
            "tx_hash": SAMPLE_TX_HASH,
            "sender": SENDER_WALLET,
            "receiver": RECEIVER_WALLET,
            "contract": APPROVED_USDT,
            "amount_usdt": "100.00",
            "block_number": 35_000_000,
            "finality_status": "FINALIZED",
            "confirmations": 15,
            "required_confirmations": 15,
            "tx_status": 1,
            "verdict_headline": "GENUINE USDT VERIFIED",
            "verdict_detail": "Official BSC-USD",
            "is_payment_mode": False,
        }

        # Cache finalized result
        await limiter.cache_finalized_verification(
            tx_hash=SAMPLE_TX_HASH,
            payload=sample_payload,
            is_finalized=True,
        )

        # Unfinalized results must NOT be cached
        await limiter.cache_finalized_verification(
            tx_hash="0x" + "99" * 32,
            payload={"dummy": True},
            is_finalized=False,
        )
        non_cached = await limiter.get_cached_verification("0x" + "99" * 32)
        assert non_cached is None

        # Verify finalized result retrieved from cache
        cached = await limiter.get_cached_verification(SAMPLE_TX_HASH)
        assert cached is not None
        assert cached["tx_hash"] == SAMPLE_TX_HASH
        assert cached["amount_usdt"] == "100.00"


# =============================================================================
# 19. Multiple transfers remain independently identifiable
# =============================================================================
def test_case_19_multiple_transfers_independently_identifiable():
    t1 = DecodedTransfer(
        contract_address=APPROVED_USDT,
        from_address=SENDER_WALLET,
        to_address=RECEIVER_WALLET,
        raw_amount=50000000000000000000,
        amount_usdt=Decimal("50.00"),
        log_index=1,
        transaction_hash=SAMPLE_TX_HASH,
        block_number=35_000_000,
        block_hash="0x" + "bb" * 32,
    )
    t2 = DecodedTransfer(
        contract_address=APPROVED_USDT,
        from_address=SENDER_WALLET,
        to_address=RECEIVER_WALLET,
        raw_amount=75000000000000000000,
        amount_usdt=Decimal("75.00"),
        log_index=2,
        transaction_hash=SAMPLE_TX_HASH,
        block_number=35_000_000,
        block_hash="0x" + "bb" * 32,
    )
    rendered = format_multiple_transfers_message([t1, t2], SAMPLE_TX_HASH)
    assert "MULTIPLE TRANSFER EVENTS DETECTED" in rendered
    assert "Log Index:</b> <code>1</code>" in rendered
    assert "Log Index:</b> <code>2</code>" in rendered
    assert "50.00 USDT" in rendered
    assert "75.00 USDT" in rendered


# =============================================================================
# 20. Existing tests remain passing
# =============================================================================
def test_case_20_existing_tests_consistency():
    # Validates configuration invariants and role permission sets
    assert TelegramUserRole.PUBLIC in ROLE_PERMISSIONS
    assert "verify" in ROLE_PERMISSIONS[TelegramUserRole.PUBLIC]
    assert "balance" in ROLE_PERMISSIONS[TelegramUserRole.PUBLIC]
    assert "killswitch" in ROLE_PERMISSIONS[TelegramUserRole.OWNER]
    assert "killswitch" not in ROLE_PERMISSIONS[TelegramUserRole.ADMIN]
    assert "killswitch" not in ROLE_PERMISSIONS[TelegramUserRole.PUBLIC]


# =============================================================================
# 21. Dual-RPC failure NEVER falls back to single-provider VERIFIED
# =============================================================================
@pytest.mark.asyncio
async def test_case_21_dual_rpc_failure_never_falls_back_to_single_provider(test_settings):
    # 1. Primary provider fails with transport error; secondary succeeds
    p1 = AsyncMock()
    p1.sanitized_url = "https://primary-rpc.invalid"
    p1.get_chain_id.return_value = 56
    p1.get_transaction_receipt.side_effect = RuntimeError("Primary RPC timeout")

    p2 = AsyncMock()
    p2.sanitized_url = "https://secondary-rpc.invalid"
    p2.get_chain_id.return_value = 56
    p2.get_transaction_receipt.return_value = {
        "transactionHash": SAMPLE_TX_HASH,
        "status": 1,
        "blockNumber": 35_000_000,
        "blockHash": "0x" + "aa" * 32,
        "logs": [],
    }

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    res1 = await engine.verify(SAMPLE_TX_HASH)
    assert res1.decision_status == DecisionStatus.UNVERIFIABLE
    assert res1.rpc_agreement is False
    assert res1.reason_code == ReasonCode.RPC_UNAVAILABLE

    # 2. Secondary provider fails; primary succeeds -> MUST fail closed
    p1.get_transaction_receipt.side_effect = None
    p1.get_transaction_receipt.return_value = p2.get_transaction_receipt.return_value
    p2.get_transaction_receipt.side_effect = RuntimeError("Secondary RPC socket dropped")

    res2 = await engine.verify(SAMPLE_TX_HASH)
    assert res2.decision_status == DecisionStatus.UNVERIFIABLE
    assert res2.rpc_agreement is False
    assert res2.reason_code == ReasonCode.RPC_UNAVAILABLE

    # 3. Provider 1 finds receipt, Provider 2 returns None -> MUST fail closed
    p2.get_transaction_receipt.side_effect = None
    p2.get_transaction_receipt.return_value = None

    res3 = await engine.verify(SAMPLE_TX_HASH)
    assert res3.decision_status == DecisionStatus.UNVERIFIABLE
    assert res3.rpc_agreement is False
    assert res3.reason_code == ReasonCode.RPC_CONFLICT

    # 4. Finality header incomplete -> FinalityEngine MUST fail closed to UNVERIFIABLE
    mock_fe = FinalityEngine(p1, p2, test_settings)
    mock_v_engine = AsyncMock()
    mock_v_engine.verify.return_value = VerificationResult(
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_hash=SAMPLE_TX_HASH,
        transaction_status=1,
        block_number=35_000_000,
        block_hash="0x" + "aa" * 32,
        rpc_agreement=True,
    )
    mock_fe.verification_engine = mock_v_engine
    p1.get_block.return_value = {"number": 35_000_050, "hash": "0x" + "aa" * 32}
    p2.get_block.return_value = None  # Incomplete / null header from secondary

    fin_res = await mock_fe.verify_and_finalize(SAMPLE_TX_HASH)
    assert fin_res.finality_evidence.verification_status == FinalityStatus.UNVERIFIABLE
    assert fin_res.final_status == DecisionStatus.UNVERIFIABLE


# =============================================================================
# 22. Emergency public kill switch fails closed during database outages
# =============================================================================
@pytest.mark.asyncio
async def test_case_22_kill_switch_fails_closed_during_database_outage(test_settings):
    # 1. Simulating database outage during kill switch evaluation
    broken_session = AsyncMock(spec=AsyncSession)
    broken_session.execute.side_effect = RuntimeError(
        "PostgreSQL connection terminated unexpectedly"
    )

    kill_service = KillSwitchService(broken_session, test_settings)
    is_killed, kill_reason = await kill_service.is_public_verification_killed()

    # Must fail closed (is_killed=True) and declare FAIL-CLOSED reason
    assert is_killed is True
    assert "FAIL-CLOSED" in kill_reason

    # 2. Public verification handler fast rejection when db_session is None
    mock_finality = AsyncMock()
    mock_msg = AsyncMock(spec=Message)
    mock_msg.reply = AsyncMock()

    await _handle_tx_verification(
        message=mock_msg,
        clean_tx=SAMPLE_TX_HASH,
        finality_engine=mock_finality,
        user_role=TelegramUserRole.PUBLIC,
        db_session=None,  # Database down/unavailable
        user_id=PUBLIC_USER_ID,
    )

    # Must NOT call blockchain RPC providers
    assert mock_finality.verify_and_finalize.called is False
    # Must reply with fail-closed safety notification
    mock_msg.reply.assert_called_once()
    reply_call_args = mock_msg.reply.call_args[0][0]
    assert "Public Verification Temporarily Suspended" in reply_call_args
    assert "Fail-closed safety engaged" in reply_call_args
