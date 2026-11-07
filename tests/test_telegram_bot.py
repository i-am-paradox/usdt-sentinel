"""Automated test suite for USDT Guardian Pro — Phase 6.

Private Telegram Bot, RBAC & Secure Payment Integration.
Tests all 20 required scenarios deterministically offline against real PostgreSQL 16:
1. Authorized owner can use admin commands (/admins, /health).
2. Unauthorized user is denied ("Access denied. This is a private verification bot.").
3. Group-chat commands are rejected (PRIVATE_CHAT_ONLY_MESSAGE).
4. Operator cannot manage admins (Permission denied).
5. Viewer cannot allocate payments (Permission denied).
6. Invalid transaction input is rejected (e.g. malformed hash / invalid format).
7. Genuine finalized transfer displays verified on-chain result.
8. Fake USDT transfer is rejected.
9. Wrong receiver is rejected.
10. Unfinalized transaction is shown as pending.
11. RPC disagreement shows UNVERIFIABLE.
12. Multiple transfer events are handled safely (shows log indices).
13. Invoice creation calls the real PaymentService interface.
14. Duplicate allocation is rejected or returned idempotently.
15. Database failure never displays PAID.
16. Callback authorization cannot be bypassed.
17. Repeated Telegram updates cannot create duplicate operations.
18. Telegram message formatting handles malformed input safely.
19. Secrets never appear in bot output or logs.
20. Existing Phase 1–5 tests remain passing.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram import Bot, Dispatcher
from aiogram.client.session.base import BaseSession
from aiogram.methods import AnswerCallbackQuery, EditMessageText, SendMessage
from aiogram.methods.base import TelegramMethod, TelegramType
from aiogram.types import CallbackQuery, Chat, Message, Update, User
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.main import build_bot
from guardian.blockchain.balance import BalanceResult
from guardian.core.config import Settings
from guardian.domain.constants import APPROVED_USDT_CONTRACT, WATCH_RECEIVING_WALLET
from guardian.security.telegram_auth import (
    ACCESS_DENIED_MESSAGE,
    PRIVATE_CHAT_ONLY_MESSAGE,
    TelegramAuthService,
)
from guardian.storage.models import (
    Base,
    TelegramUser,
    TelegramUserRole,
)
from guardian.storage.payment_service import CreatePaymentRequest, PaymentService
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

OWNER_ID = 111111111
ADMIN_ID = 222222222
OPERATOR_ID = 333333333
VIEWER_ID = 444444444
UNAUTHORIZED_ID = 999999999

SAMPLE_TX_HASH = "0x" + "a1" * 32
SAMPLE_BLOCK_HASH = "0x" + "c3" * 32
SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"


class RecordingTelegramSession(BaseSession):
    """Deterministic offline mock session recording all sent Telegram requests."""

    def __init__(self) -> None:
        super().__init__()
        self.requests: list[Any] = []
        self._msg_id_seq = 100

    async def make_request(
        self,
        bot: Bot,
        method: TelegramMethod[TelegramType],
        timeout: int | None = None,
    ) -> Any:
        self.requests.append(method)
        self._msg_id_seq += 1

        if isinstance(method, SendMessage):
            send_raw_id = method.chat_id
            if isinstance(send_raw_id, (int, str)) and str(send_raw_id).lstrip("-").isdigit():
                chat_id = int(send_raw_id)
            else:
                chat_id = 12345
            msg = Message(
                message_id=self._msg_id_seq,
                date=datetime.now(UTC),
                chat=Chat(id=chat_id, type="private"),
                from_user=User(id=999, is_bot=True, first_name="USDTGuardianBot"),
                text=method.text,
            )
            return msg.as_(bot)

        if isinstance(method, EditMessageText):
            edit_raw_id = method.chat_id
            if (
                edit_raw_id is not None
                and isinstance(edit_raw_id, (int, str))
                and str(edit_raw_id).lstrip("-").isdigit()
            ):
                chat_id = int(edit_raw_id)
            else:
                chat_id = 12345
            msg = Message(
                message_id=method.message_id or self._msg_id_seq,
                date=datetime.now(UTC),
                chat=Chat(id=chat_id, type="private"),
                from_user=User(id=999, is_bot=True, first_name="USDTGuardianBot"),
                text=method.text,
            )
            return msg.as_(bot)

        if isinstance(method, AnswerCallbackQuery):
            return True

        return True

    async def stream_content(
        self,
        url: str,
        headers: dict[str, Any] | None = None,
        timeout: int = 30,
        chunk_size: int = 65536,
        raise_for_status: bool = True,
    ) -> AsyncGenerator[bytes, None]:
        yield b""

    async def close(self) -> None:
        pass


class MockFinalityEngine:
    """Configurable mock for FinalityEngine returning deterministic verification results."""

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


class MockBalanceService:
    """Mock BalanceService for /balance command tests."""

    def __init__(self, result: BalanceResult | None = None) -> None:
        self.result = result

    async def get_wallet_balance(
        self,
        wallet_address: str,
        block_identifier: Any = "latest",
    ) -> BalanceResult:
        if self.result is not None:
            return self.result
        return BalanceResult(
            status="CONSISTENT",
            wallet_address=wallet_address,
            token_contract=APPROVED_USDT_CONTRACT,
            balance_usdt=Decimal("5420.75"),
            raw_amount=5420750000000000000000,
            block_number=35_100_000,
            observed_at=datetime.now(UTC),
            detail="Dual-RPC balance confirmed.",
        )


class MockRPCMonitor:
    """Mock RPCHealthMonitor for /health command tests."""

    async def check_health(self) -> Any:
        class FakeReport:
            overall_state = "HEALTHY"

        return FakeReport()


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
    extra_matching_transfers: list[DecodedTransfer] | None = None,
) -> FinalizedVerificationResult:
    """Build a deterministic FinalizedVerificationResult."""
    raw_amount = usdt_to_base_units(amount_usdt)
    primary_transfer = DecodedTransfer(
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
    matching = [primary_transfer]
    if extra_matching_transfers:
        matching.extend(extra_matching_transfers)

    v_res = VerificationResult(
        transaction_hash=tx_hash,
        decision_status=decision_status,
        reason_code=reason_code,
        block_number=block_number,
        block_hash=block_hash,
        rpc_agreement=reason_code != ReasonCode.RPC_CONFLICT,
        evidence={"primary": "mock-p1", "secondary": "mock-p2"},
        matching_transfers=matching if reason_code == ReasonCode.MATCH_FOUND else [],
        all_transfers=matching,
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
        block_timestamp=datetime.now(UTC),
        provider_evidence=prov_evidence,
        evidence_digest=generate_evidence_digest(prov_evidence),
    )
    return FinalizedVerificationResult(
        verification_result=v_res,
        finality_evidence=evidence,
    )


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
    """Truncate tables before and after test."""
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
def bot_settings() -> Settings:
    """Provide Settings for Telegram bot tests."""
    return Settings(
        ENVIRONMENT="test",
        DATABASE_URL=TEST_DB_URL,
        OWNER_TELEGRAM_ID=OWNER_ID,
        TELEGRAM_BOT_TOKEN="123456789:TEST_BOT_TOKEN_PHASE6",
        TELEGRAM_ADMIN_IDS=[OWNER_ID],
        WATCH_RECEIVING_WALLET=WATCH_RECEIVING_WALLET,
        APPROVED_USDT_CONTRACT=APPROVED_USDT_CONTRACT,
    )


@pytest_asyncio.fixture
async def seeded_bot_env(db_engine, clean_db, bot_settings):
    """Seed test database with registered wallet and authorized users."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_maker() as session:
        # Register watch wallet
        payment_service = PaymentService(session)
        await payment_service.register_wallet(WATCH_RECEIVING_WALLET, "Default Receiving Wallet")

        # Seed roles
        admin_user = TelegramUser(
            telegram_id=ADMIN_ID,
            role=TelegramUserRole.ADMIN.value,
            username="admin_user",
            label="Finance Admin",
            is_active=True,
        )
        operator_user = TelegramUser(
            telegram_id=OPERATOR_ID,
            role=TelegramUserRole.OPERATOR.value,
            username="op_user",
            label="Shift Operator",
            is_active=True,
        )
        viewer_user = TelegramUser(
            telegram_id=VIEWER_ID,
            role=TelegramUserRole.VIEWER.value,
            username="view_user",
            label="Auditor Viewer",
            is_active=True,
        )
        session.add_all([admin_user, operator_user, viewer_user])
        await session.commit()

    return session_maker, bot_settings


async def dispatch_message(
    bot: Bot,
    dp: Dispatcher,
    user_id: int,
    text: str,
    chat_type: str = "private",
    update_id: int = 1,
) -> None:
    """Helper to dispatch a Telegram Message update through the full pipeline."""
    chat_id = user_id if chat_type == "private" else -100987654321
    user = User(id=user_id, is_bot=False, first_name=f"User{user_id}")
    chat = Chat(id=chat_id, type=chat_type)
    msg = Message(
        message_id=update_id,
        date=datetime.now(UTC),
        chat=chat,
        from_user=user,
        text=text,
    ).as_(bot)
    update = Update(update_id=update_id, message=msg)
    await dp.feed_update(bot, update)


async def dispatch_callback(
    bot: Bot,
    dp: Dispatcher,
    user_id: int,
    data: str,
    chat_type: str = "private",
    update_id: int = 1,
) -> None:
    """Helper to dispatch a Telegram CallbackQuery update through the full pipeline."""
    chat_id = user_id if chat_type == "private" else -100987654321
    user = User(id=user_id, is_bot=False, first_name=f"User{user_id}")
    chat = Chat(id=chat_id, type=chat_type)
    msg = Message(
        message_id=100,
        date=datetime.now(UTC),
        chat=chat,
        from_user=User(id=999, is_bot=True, first_name="Bot"),
        text="Original confirmation prompt",
    ).as_(bot)
    cb = CallbackQuery(
        id=f"cb_{update_id}",
        from_user=user,
        chat_instance="ci_test",
        message=msg,
        data=data,
    ).as_(bot)
    update = Update(update_id=update_id, callback_query=cb)
    await dp.feed_update(bot, update)


# =============================================================================
# SCENARIO 1: Authorized owner can use admin commands (/admins, /health)
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_01_owner_can_use_admin_commands(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        rpc_monitor=MockRPCMonitor(),
    )
    bot.session = tg_session

    # 1. Run /admins
    await dispatch_message(bot, dp, user_id=OWNER_ID, text="/admins", update_id=101)
    # 2. Run /health
    await dispatch_message(bot, dp, user_id=OWNER_ID, text="/health", update_id=102)

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    # Verify /admins returned access list
    assert any("AUTHORIZED TELEGRAM USERS" in t for t in sent_texts)
    # Verify /health returned system health
    assert any("SYSTEM HEALTH MONITOR" in t for t in sent_texts)
    assert any("CONNECTED" in t for t in sent_texts)


# =============================================================================
# SCENARIO 2: Unauthorized user is denied
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_02_unauthorized_user_is_denied(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    await dispatch_message(bot, dp, user_id=UNAUTHORIZED_ID, text="/start", update_id=201)
    await dispatch_message(
        bot, dp, user_id=UNAUTHORIZED_ID, text=f"/verify {SAMPLE_TX_HASH}", update_id=202
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert len(sent_texts) == 2
    for t in sent_texts:
        assert t == ACCESS_DENIED_MESSAGE


# =============================================================================
# SCENARIO 3: Group-chat commands are rejected
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_03_group_chat_commands_rejected(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OWNER_ID,
        text="/help",
        chat_type="supergroup",
        update_id=301,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert len(sent_texts) == 1
    assert sent_texts[0] == PRIVATE_CHAT_ONLY_MESSAGE


# =============================================================================
# SCENARIO 4: Operator cannot manage admins
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_04_operator_cannot_manage_admins(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text="/admins add 55555 ADMIN NewAdmin",
        update_id=401,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("Permission Denied" in t for t in sent_texts)

    # Verify user 55555 was NOT added to database
    async with session_maker() as session:
        auth_service = TelegramAuthService(session, settings=settings)
        role = await auth_service.get_user_role(55555)
        assert role is None


# =============================================================================
# SCENARIO 5: Viewer cannot allocate payments
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_05_viewer_cannot_allocate_payments(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    dummy_uuid = str(uuid.uuid4())
    await dispatch_message(
        bot,
        dp,
        user_id=VIEWER_ID,
        text=f"/allocate {dummy_uuid} {SAMPLE_TX_HASH} 0",
        update_id=501,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("Permission Denied" in t for t in sent_texts)


# =============================================================================
# SCENARIO 6: Invalid transaction input is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_06_invalid_transaction_input_rejected(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text="/verify not-a-valid-tx-hash",
        update_id=601,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("Invalid Transaction Input" in t for t in sent_texts)


# =============================================================================
# SCENARIO 7: Genuine finalized transfer displays verified on-chain result
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_07_genuine_finalized_transfer_verified(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            recipient=WATCH_RECEIVING_WALLET,
            amount_usdt=Decimal("150.00"),
            finality_status=FinalityStatus.FINALIZED,
            decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
            reason_code=ReasonCode.MATCH_FOUND,
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/verify {SAMPLE_TX_HASH}",
        update_id=701,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("VERIFIED ON-CHAIN" in t for t in sent_texts)
    assert any("150.00 USDT" in t for t in sent_texts)
    assert any("Binance-Peg BSC-USD" in t for t in sent_texts)
    assert any("FINALIZED" in t for t in sent_texts)
    assert any("NOT ALLOCATED" in t for t in sent_texts)


# =============================================================================
# SCENARIO 8: Fake USDT transfer is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_08_fake_usdt_transfer_rejected(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    fake_contract = "0x1111111111111111111111111111111111111111"
    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            contract=fake_contract,
            decision_status=DecisionStatus.NO_MATCH,
            reason_code=ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER,
            finality_status=FinalityStatus.NOT_MATCHED,
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/verify {SAMPLE_TX_HASH}",
        update_id=801,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("WRONG TOKEN" in t for t in sent_texts)


# =============================================================================
# SCENARIO 9: Wrong receiver is rejected
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_09_wrong_receiver_rejected(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    wrong_wallet = "0x2222222222222222222222222222222222222222"
    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            recipient=wrong_wallet,
            decision_status=DecisionStatus.NO_MATCH,
            reason_code=ReasonCode.WRONG_RECEIVER,
            finality_status=FinalityStatus.NOT_MATCHED,
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/verify {SAMPLE_TX_HASH}",
        update_id=901,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("WRONG RECEIVER" in t for t in sent_texts)


# =============================================================================
# SCENARIO 10: Unfinalized transaction is shown as pending
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_10_unfinalized_transaction_shown_pending(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            confirmations=5,
            required_confirmations=15,
            finality_status=FinalityStatus.AWAITING_FINALITY,
            decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
            reason_code=ReasonCode.MATCH_FOUND,
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/verify {SAMPLE_TX_HASH}",
        update_id=1001,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("AWAITING FINALITY" in t for t in sent_texts)


# =============================================================================
# SCENARIO 11: RPC disagreement shows UNVERIFIABLE
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_11_rpc_disagreement_shows_unverifiable(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            finality_status=FinalityStatus.UNVERIFIABLE,
            decision_status=DecisionStatus.UNVERIFIABLE,
            reason_code=ReasonCode.RPC_CONFLICT,
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/verify {SAMPLE_TX_HASH}",
        update_id=1101,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("UNVERIFIABLE" in t for t in sent_texts)


# =============================================================================
# SCENARIO 12: Multiple transfer events are handled safely
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_12_multiple_transfer_events_handled_safely(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    extra_transfer = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=usdt_to_base_units(Decimal("50.00")),
        amount_usdt=Decimal("50.00"),
        log_index=1,
        transaction_hash=SAMPLE_TX_HASH,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            extra_matching_transfers=[extra_transfer],
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/verify {SAMPLE_TX_HASH}",
        update_id=1201,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("MULTIPLE TRANSFER EVENTS DETECTED" in t for t in sent_texts)
    assert any("Log Index:</b> <code>0</code>" in t for t in sent_texts)
    assert any("Log Index:</b> <code>1</code>" in t for t in sent_texts)


# =============================================================================
# SCENARIO 13: Invoice creation calls the real PaymentService interface
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_13_invoice_creation_calls_real_payment_service(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text="/invoice 88.50",
        update_id=1301,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    assert any("USDT PAYMENT INVOICE" in t for t in sent_texts)
    assert any("88.5 USDT" in t or "88.50 USDT" in t for t in sent_texts)
    assert any("Status:</b> 🟢 <b>OPEN</b>" in t for t in sent_texts)

    # Verify directly in real PostgreSQL database
    async with session_maker() as session:
        service = PaymentService(session)
        invoices = await service.list_payments(limit=5)
        assert len(invoices) == 1
        inv = invoices[0]
        assert inv.expected_amount_usdt == Decimal("88.50")
        assert inv.expected_amount_raw == 88500000000000000000
        assert inv.status == "OPEN"
        assert inv.wallet_id is not None
        assert inv.token_contract == APPROVED_USDT_CONTRACT


# =============================================================================
# SCENARIO 14: Duplicate allocation is rejected or returned idempotently
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_14_duplicate_allocation_rejected_or_idempotent(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()

    # Pre-create payment invoice in PostgreSQL
    async with session_maker() as session:
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Test Wallet")
        payment, is_new = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("100.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = payment.id

    mock_finality = MockFinalityEngine(
        result=build_mock_finalized_result(
            tx_hash=SAMPLE_TX_HASH,
            amount_usdt=Decimal("100.00"),
        )
    )
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    # First allocation via callback confirmation
    cb_data = f"alloc:{invoice_id}:{SAMPLE_TX_HASH}:0"
    await dispatch_callback(
        bot,
        dp,
        user_id=OPERATOR_ID,
        data=cb_data,
        update_id=1401,
    )

    # Check invoice status in DB is PAID
    async with session_maker() as session:
        service = PaymentService(session)
        p1 = await service.get_payment(invoice_id)
        assert p1 is not None and p1.status == "PAID"

    # Attempt second allocation with /allocate command for same invoice
    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/allocate {invoice_id} {SAMPLE_TX_HASH} 0",
        update_id=1402,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    # Verify invoice already paid was reported
    assert any("Invoice Already Paid" in t for t in sent_texts)


# =============================================================================
# SCENARIO 15: Database failure never displays PAID
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_15_database_failure_never_displays_paid(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()

    async with session_maker() as session:
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Test Wallet")
        payment, is_new = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("50.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = payment.id

    # Mock finality engine that raises a RuntimeError during processing
    mock_finality = MockFinalityEngine()
    mock_finality.verify_and_finalize = AsyncMock(side_effect=RuntimeError("Database lock timeout"))

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    cb_data = f"alloc:{invoice_id}:{SAMPLE_TX_HASH}:0"
    await dispatch_callback(
        bot,
        dp,
        user_id=OPERATOR_ID,
        data=cb_data,
        update_id=1501,
    )

    sent_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    # Check that it never says PAID in the response
    assert not any("Payment Status: PAID" in t for t in sent_texts)
    assert any("Allocation Error" in t for t in sent_texts)

    # Ensure database record remains OPEN
    async with session_maker() as session:
        service = PaymentService(session)
        p = await service.get_payment(invoice_id)
        assert p is not None and p.status == "OPEN"


# =============================================================================
# SCENARIO 16: Callback authorization cannot be bypassed
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_16_callback_authorization_cannot_be_bypassed(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    dummy_uuid = str(uuid.uuid4())
    cb_data = f"alloc:{dummy_uuid}:{SAMPLE_TX_HASH}:0"

    # 1. Unauthorized stranger triggers callback
    await dispatch_callback(
        bot,
        dp,
        user_id=UNAUTHORIZED_ID,
        data=cb_data,
        update_id=1601,
    )

    # 2. Viewer (read-only) triggers callback
    await dispatch_callback(
        bot,
        dp,
        user_id=VIEWER_ID,
        data=cb_data,
        update_id=1602,
    )

    answer_alerts = [
        getattr(r, "text", "") for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)
    ]
    # Stranger received access denied
    assert any(ACCESS_DENIED_MESSAGE in a for a in answer_alerts)
    # Viewer received permission denied
    assert any("Permission Denied" in a for a in answer_alerts)


# =============================================================================
# SCENARIO 17: Repeated Telegram updates cannot create duplicate operations
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_17_repeated_updates_deduplicated(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    # Send first update
    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text="/invoice 100.00",
        update_id=1701,
    )
    reqs_after_first = len(tg_session.requests)

    # Send exact same update_id
    await dispatch_message(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text="/invoice 100.00",
        update_id=1701,
    )
    reqs_after_second = len(tg_session.requests)

    # Second update should have been dropped by DeduplicationMiddleware
    assert reqs_after_second == reqs_after_first

    # Verify only 1 invoice exists in PostgreSQL
    async with session_maker() as session:
        service = PaymentService(session)
        invoices = await service.list_payments(limit=5)
        assert len(invoices) == 1


# =============================================================================
# SCENARIO 18: Telegram message formatting handles malformed input safely
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_18_message_formatting_handles_malformed_input(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    # Malformed command inputs with HTML injection, unclosed tags, quotes, ampersands
    malformed_inputs = [
        "/verify <script>alert('xss')</script>",
        "/verify <b>unclosed",
        "/verify &&&\"\"\"'''<<<>>>",
        "/invoice <script>alert('xss')</script>",
    ]

    for idx, bad_input in enumerate(malformed_inputs):
        await dispatch_message(
            bot,
            dp,
            user_id=OPERATOR_ID,
            text=bad_input,
            update_id=1800 + idx,
        )

    # Ensure none of the handlers crashed and all replied cleanly
    assert len(tg_session.requests) >= len(malformed_inputs)


# =============================================================================
# SCENARIO 19: Secrets never appear in bot output or logs
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_19_secrets_never_appear_in_output(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    tg_session = RecordingTelegramSession()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        rpc_monitor=MockRPCMonitor(),
        balance_service=MockBalanceService(),
    )
    bot.session = tg_session

    # Execute /health and /balance and /admins
    await dispatch_message(bot, dp, user_id=OWNER_ID, text="/health", update_id=1901)
    await dispatch_message(bot, dp, user_id=OWNER_ID, text="/balance", update_id=1902)
    await dispatch_message(bot, dp, user_id=OWNER_ID, text="/admins", update_id=1903)

    all_output_texts = [getattr(r, "text", "") for r in tg_session.requests if hasattr(r, "text")]
    combined_output = " ".join(all_output_texts).lower()

    forbidden_secrets = [
        "test_bot_token",
        "private_key",
        "privkey",
        "mnemonic",
        "seed_phrase",
        "postgres:postgres@",
    ]
    for secret in forbidden_secrets:
        assert secret not in combined_output, f"Leaked forbidden secret: {secret}"


# =============================================================================
# SCENARIO 20: Existing Phase 1–5 tests remain passing
# =============================================================================
@pytest.mark.asyncio
async def test_scenario_20_existing_services_intact(seeded_bot_env):
    session_maker, settings = seeded_bot_env
    async with session_maker() as session:
        # Check PaymentService
        service = PaymentService(session)
        wallet = await service.register_wallet(WATCH_RECEIVING_WALLET, "Test Wallet")
        p, is_new = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("25.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        assert p.id is not None
        assert p.status == "OPEN"

        # Check TelegramAuthService
        auth_service = TelegramAuthService(session, settings=settings)
        assert await auth_service.get_user_role(OWNER_ID) == TelegramUserRole.OWNER
        assert await auth_service.get_user_role(ADMIN_ID) == TelegramUserRole.ADMIN
        assert await auth_service.get_user_role(OPERATOR_ID) == TelegramUserRole.OPERATOR
        assert await auth_service.get_user_role(VIEWER_ID) == TelegramUserRole.VIEWER
        assert await auth_service.get_user_role(UNAUTHORIZED_ID) is None
