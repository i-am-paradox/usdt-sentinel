"""Adversarial and security test suite: Telegram Inline Keyboard Callbacks & Server-Side Tokens.

Validates:
1. Strict <= 64 UTF-8 byte limit on all Telegram callback_data payloads (vlog:, vtx:, alloc:).
2. Multi-transfer log selection backed by server-side opaque lookup tokens.
3. Expiration enforcement: expired callbacks are rejected with user-facing alerts.
4. Ownership & authorization validation: buttons can only be clicked by their initiator.
5. Bot restart persistence: tokens survive runtime restarts because they are backed by PostgreSQL.
6. Client tampering & replay prevention: client cannot supply payment parameters;
   replay clicks are rejected.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram import Bot, Dispatcher
from aiogram.methods import AnswerCallbackQuery, EditMessageText, SendMessage
from aiogram.types import CallbackQuery, Chat, InlineKeyboardMarkup, Message, Update, User
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.main import build_bot
from guardian.blockchain.balance import BalanceResult
from guardian.core.config import Settings
from guardian.domain.constants import APPROVED_USDT_CONTRACT, WATCH_RECEIVING_WALLET
from guardian.security.callback_service import CallbackTokenService
from guardian.security.telegram_auth import ACCESS_DENIED_MESSAGE
from guardian.storage.models import (
    Base,
    ChainEvent,
    PaymentStatus,
    TelegramCallbackToken,
    TelegramUser,
    TelegramUserRole,
    Wallet,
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
from tests.test_telegram_bot import RecordingTelegramSession

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"

OWNER_ID = 111111111
ADMIN_ID = 222222222
OPERATOR_ID = 333333333
VIEWER_ID = 444444444
UNAUTHORIZED_ID = 999999999

# Full 66-character EVM transaction hash (0x + 64 hex characters)
FULL_66_CHAR_TXID = "0x44d18918451838971f1fcfc21ff2808ca1b96a4a601bb92a7fb3c19b67484462"
SAMPLE_BLOCK_HASH = "0x" + "c3" * 32
SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"


@pytest_asyncio.fixture
async def db_engine():
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def clean_db(db_engine):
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


@pytest_asyncio.fixture
async def seeded_env(db_engine, clean_db):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_maker() as session:
        # Register watch wallet
        payment_service = PaymentService(session)
        await payment_service.register_wallet(WATCH_RECEIVING_WALLET, "Default Receiving Wallet")

        # Seed roles
        admin = TelegramUser(
            telegram_id=ADMIN_ID,
            role=TelegramUserRole.ADMIN.value,
            username="admin_user",
            label="Admin",
            is_active=True,
        )
        operator = TelegramUser(
            telegram_id=OPERATOR_ID,
            role=TelegramUserRole.OPERATOR.value,
            username="op_user",
            label="Operator",
            is_active=True,
        )
        viewer = TelegramUser(
            telegram_id=VIEWER_ID,
            role=TelegramUserRole.VIEWER.value,
            username="view_user",
            label="Viewer",
            is_active=True,
        )
        session.add_all([admin, operator, viewer])
        await session.commit()

    settings = Settings(
        ENVIRONMENT="test",
        DATABASE_URL=TEST_DB_URL,
        OWNER_TELEGRAM_ID=OWNER_ID,
        TELEGRAM_ADMIN_IDS=[ADMIN_ID],
        TELEGRAM_OPERATOR_IDS=[OPERATOR_ID],
        TELEGRAM_VIEWER_IDS=[VIEWER_ID],
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        PUBLIC_ACCESS_ENABLED=False,
    )
    return session_maker, settings


def build_mock_multi_transfer_result(tx_hash: str) -> FinalizedVerificationResult:
    """Build mock verification result with two distinct transfer events."""
    t0 = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=usdt_to_base_units(Decimal("100.00")),
        amount_usdt=Decimal("100.00"),
        log_index=0,
        transaction_hash=tx_hash,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    t1 = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=usdt_to_base_units(Decimal("50.00")),
        amount_usdt=Decimal("50.00"),
        log_index=1,
        transaction_hash=tx_hash,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    v_res = VerificationResult(
        transaction_hash=tx_hash,
        decision_status=DecisionStatus.AMBIGUOUS,
        reason_code=ReasonCode.AMBIGUOUS_TRANSFERS,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
        rpc_agreement=True,
        evidence={"primary": "mock-p1", "secondary": "mock-p2"},
        matching_transfers=[t0, t1],
        all_transfers=[t0, t1],
    )
    evidence = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=35_000_000,
        finalized_block_hash=SAMPLE_BLOCK_HASH,
        confirmations=20,
        required_confirmations=15,
        block_timestamp=datetime.now(UTC),
        provider_evidence={"tx_hash": tx_hash},
        evidence_digest=generate_evidence_digest({"tx_hash": tx_hash}),
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=evidence)


def build_mock_single_transfer_result(
    tx_hash: str,
    amount_usdt: Decimal = Decimal("100.00"),
    log_index: int = 0,
) -> FinalizedVerificationResult:
    """Build mock verification result with a single verified transfer event."""
    t = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=usdt_to_base_units(amount_usdt),
        amount_usdt=amount_usdt,
        log_index=log_index,
        transaction_hash=tx_hash,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    v_res = VerificationResult(
        transaction_hash=tx_hash,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
        rpc_agreement=True,
        evidence={"primary": "mock-p1", "secondary": "mock-p2"},
        matching_transfers=[t],
        all_transfers=[t],
    )
    evidence = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=35_000_000,
        finalized_block_hash=SAMPLE_BLOCK_HASH,
        confirmations=20,
        required_confirmations=15,
        block_timestamp=datetime.now(UTC),
        provider_evidence={"tx_hash": tx_hash},
        evidence_digest=generate_evidence_digest({"tx_hash": tx_hash}),
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=evidence)


async def dispatch_msg(bot: Bot, dp: Dispatcher, user_id: int, text: str, update_id: int) -> None:
    msg = Message(
        message_id=update_id,
        date=datetime.now(UTC),
        chat=Chat(id=user_id, type="private"),
        from_user=User(id=user_id, is_bot=False, first_name=f"User{user_id}"),
        text=text,
    ).as_(bot)
    await dp.feed_update(bot, Update(update_id=update_id, message=msg))


async def dispatch_cb(bot: Bot, dp: Dispatcher, user_id: int, data: str, update_id: int) -> None:
    cb = CallbackQuery(
        id=f"cb_{update_id}",
        from_user=User(id=user_id, is_bot=False, first_name=f"User{user_id}"),
        chat_instance="inst_1",
        data=data,
        message=Message(
            message_id=100,
            date=datetime.now(UTC),
            chat=Chat(id=user_id, type="private"),
            from_user=User(id=999, is_bot=True, first_name="Bot"),
            text="Prompt",
        ).as_(bot),
    ).as_(bot)
    await dp.feed_update(bot, Update(update_id=update_id, callback_query=cb))


@pytest.mark.asyncio
async def test_callback_data_strictly_under_64_bytes_for_full_txid(seeded_env):
    """Verify that vlog, vtx, and alloc callbacks strictly stay under 64 UTF-8 bytes."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    mock_finality = AsyncMock()
    mock_finality.verify_and_finalize.return_value = build_mock_multi_transfer_result(
        FULL_66_CHAR_TXID
    )

    mock_balance = AsyncMock()
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        status="CONSISTENT",
        wallet_address=WATCH_RECEIVING_WALLET,
        token_contract=APPROVED_USDT_CONTRACT,
        balance_usdt=Decimal("250.00"),
        raw_amount=250000000000000000000,
        block_number=35_100_000,
        observed_at=datetime.now(UTC),
        detail="OK",
    )

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = tg_session

    # 1. Test /verify with full 66-character TXID producing multiple transfers (vlog:)
    await dispatch_msg(
        bot, dp, user_id=OPERATOR_ID, text=f"/verify {FULL_66_CHAR_TXID}", update_id=2001
    )

    # Inspect EditMessageText requests for inline keyboard buttons
    edit_reqs = [r for r in tg_session.requests if isinstance(r, EditMessageText)]
    assert len(edit_reqs) >= 1
    vlog_edit = [
        r for r in edit_reqs if r.reply_markup and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ][0]
    keyboard = vlog_edit.reply_markup
    assert keyboard is not None
    assert len(keyboard.inline_keyboard) == 2  # Log #0 and Log #1

    for row in keyboard.inline_keyboard:
        for btn in row:
            raw_data = btn.callback_data or ""
            byte_len = len(raw_data.encode("utf-8"))
            # Must strictly adhere to Telegram's 64-byte limit
            assert byte_len <= 64, (
                f"vlog callback_data '{raw_data}' exceeds 64 bytes ({byte_len} bytes)"
            )
            assert raw_data.startswith("vlog:")
            token_part = raw_data.split(":")[1]
            assert len(token_part) == 24, "Opaque token should be 24 hex chars"
            assert byte_len == 29, f"Expected 29 bytes for 'vlog:<24chars>', got {byte_len}"

    # 2. Test /verify with wallet address producing indexed transactions (vtx:)
    # Seed a chain event with full 66-character TXID
    async with session_maker() as session:
        ev = ChainEvent(
            chain_id=56,
            tx_hash=FULL_66_CHAR_TXID,
            log_index=0,
            block_number=35_000_000,
            block_hash=SAMPLE_BLOCK_HASH,
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=SENDER_WALLET,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(usdt_to_base_units(Decimal("100.00"))),
        )
        session.add(ev)
        await session.commit()

    tg_session.requests.clear()
    await dispatch_msg(
        bot, dp, user_id=OPERATOR_ID, text=f"/verify {WATCH_RECEIVING_WALLET}", update_id=2002
    )

    edit_reqs2 = [r for r in tg_session.requests if isinstance(r, EditMessageText)]
    vtx_edit = [
        r for r in edit_reqs2 if r.reply_markup and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ][0]
    keyboard2 = vtx_edit.reply_markup
    assert keyboard2 is not None
    assert len(keyboard2.inline_keyboard) >= 1

    for row in keyboard2.inline_keyboard:
        for btn in row:
            raw_data = btn.callback_data or ""
            byte_len = len(raw_data.encode("utf-8"))
            assert byte_len <= 64, (
                f"vtx callback_data '{raw_data}' exceeds 64 bytes ({byte_len} bytes)"
            )
            assert raw_data.startswith("vtx:")
            token_part = raw_data.split(":")[1]
            assert len(token_part) == 24
            assert byte_len == 28, f"Expected 28 bytes for 'vtx:<24chars>', got {byte_len}"

    # 3. Test /allocate with full 66-character TXID (alloc:)
    async with session_maker() as session:
        service = PaymentService(session)
        wallet = (await session.execute(select(Wallet))).scalars().first()
        assert wallet is not None
        p, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,  # reuse existing wallet id
                amount_usdt=Decimal("100.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        inv_id = p.id

    tg_session.requests.clear()
    await dispatch_msg(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/allocate {inv_id} {FULL_66_CHAR_TXID} 0",
        update_id=2003,
    )

    send_reqs = [r for r in tg_session.requests if isinstance(r, SendMessage)]
    assert len(send_reqs) >= 1
    alloc_send = [
        r for r in send_reqs if r.reply_markup and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ][0]
    keyboard3 = alloc_send.reply_markup
    assert isinstance(keyboard3, InlineKeyboardMarkup)
    alloc_btn = keyboard3.inline_keyboard[0][0]
    raw_data = alloc_btn.callback_data or ""
    byte_len = len(raw_data.encode("utf-8"))
    assert byte_len <= 64, f"alloc callback_data '{raw_data}' exceeds 64 bytes ({byte_len} bytes)"
    assert raw_data.startswith("alloc:")
    token_part = raw_data.split(":")[1]
    assert len(token_part) == 24
    assert byte_len == 30, f"Expected 30 bytes for 'alloc:<24chars>', got {byte_len}"


@pytest.mark.asyncio
async def test_multiple_transfers_selection_via_token(seeded_env):
    """Test disambiguating multiple transfers by clicking an opaque token button."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    mock_finality = AsyncMock()
    mock_finality.verify_and_finalize.return_value = build_mock_multi_transfer_result(
        FULL_66_CHAR_TXID
    )

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    # Step 1: Run /verify
    await dispatch_msg(
        bot, dp, user_id=OPERATOR_ID, text=f"/verify {FULL_66_CHAR_TXID}", update_id=3001
    )

    # Extract button for log 1
    edit_reqs = [
        r
        for r in tg_session.requests
        if isinstance(r, EditMessageText) and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ]
    assert len(edit_reqs) >= 1
    assert isinstance(edit_reqs[0].reply_markup, InlineKeyboardMarkup)
    btn_log1 = edit_reqs[0].reply_markup.inline_keyboard[1][0]
    cb_data_log1 = btn_log1.callback_data or ""
    assert cb_data_log1

    # Step 2: Configure mock to return specific result when log_index=1 is verified
    single_res = build_mock_single_transfer_result(
        FULL_66_CHAR_TXID, amount_usdt=Decimal("50.00"), log_index=1
    )
    mock_finality.verify_and_finalize.return_value = single_res

    # Dispatch callback query
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=cb_data_log1, update_id=3002)

    # Verify finality engine was invoked with expected_log_index=1
    mock_finality.verify_and_finalize.assert_called_with(
        tx_hash=FULL_66_CHAR_TXID,
        expected_log_index=1,
    )

    # Verify the message was updated with verification result
    updated_edits = [r for r in tg_session.requests if isinstance(r, EditMessageText)]
    assert any(
        "50.0 USDT" in (r.text or "") or "50.00 USDT" in (r.text or "") for r in updated_edits
    )


@pytest.mark.asyncio
async def test_expired_callback_rejection(seeded_env):
    """Test that clicking an expired callback button is safely rejected with an alert."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    # Manually insert an expired token into database
    async with session_maker() as session:
        expired_token = TelegramCallbackToken(
            token="deadbeefdeadbeefdeadbeef",
            action="vlog",
            user_id=OPERATOR_ID,
            payload={"tx_hash": FULL_66_CHAR_TXID, "log_index": 0},
            created_at=datetime.now(UTC) - timedelta(minutes=20),
            expires_at=datetime.now(UTC) - timedelta(minutes=5),  # expired 5 min ago
            is_used=False,
        )
        session.add(expired_token)
        await session.commit()

    # Click the expired button
    await dispatch_cb(
        bot, dp, user_id=OPERATOR_ID, data="vlog:deadbeefdeadbeefdeadbeef", update_id=4001
    )

    answers = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers) >= 1
    alert = answers[0]
    assert alert.show_alert
    assert "expired" in (alert.text or "").lower()


@pytest.mark.asyncio
async def test_unauthorized_callback_click_rejection(seeded_env):
    """Test that a user cannot click a callback initiated by another user."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    # Operator creates a callback token
    async with session_maker() as session:
        service = CallbackTokenService(session)
        token = await service.create_token(
            action="alloc",
            user_id=OPERATOR_ID,
            payload={
                "invoice_id": str(uuid.uuid4()),
                "tx_hash": FULL_66_CHAR_TXID,
                "log_index": 0,
            },
        )

    # 1. Viewer tries to click Operator's callback
    await dispatch_cb(bot, dp, user_id=VIEWER_ID, data=f"alloc:{token}", update_id=5001)

    answers = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers) >= 1
    assert answers[0].show_alert
    # Viewer lacks role permission
    assert "permission denied" in (answers[0].text or "").lower()

    # 2. Admin (who has role permission to allocate) tries to click Operator's prompt
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=ADMIN_ID, data=f"alloc:{token}", update_id=5002)

    answers2 = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers2) >= 1
    assert answers2[0].show_alert
    # Admin lacks ownership of this specific callback token
    assert "unauthorized" in (answers2[0].text or "").lower()

    # 3. Unregistered stranger tries to click
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=UNAUTHORIZED_ID, data=f"alloc:{token}", update_id=5003)

    answers3 = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers3) >= 1
    assert ACCESS_DENIED_MESSAGE in (answers3[0].text or "")


@pytest.mark.asyncio
async def test_bot_restart_persistence(seeded_env):
    """Test that callback tokens in PostgreSQL resolve successfully after bot restart."""

    session_maker, settings = seeded_env
    tg_session_1 = RecordingTelegramSession()

    # 1. Create invoice in DB
    async with session_maker() as session:
        service = PaymentService(session)
        wallet = (await session.execute(select(Wallet))).scalars().first()
        assert wallet is not None
        p, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("75.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = p.id

    # 2. Start Bot Instance #1 and run /allocate
    bot_1, dp_1 = build_bot(settings=settings, session_maker=session_maker)
    bot_1.session = tg_session_1

    await dispatch_msg(
        bot_1,
        dp_1,
        user_id=OPERATOR_ID,
        text=f"/allocate {invoice_id} {FULL_66_CHAR_TXID} 0",
        update_id=6001,
    )

    send_reqs = [
        r
        for r in tg_session_1.requests
        if isinstance(r, SendMessage) and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ]
    assert len(send_reqs) >= 1
    assert isinstance(send_reqs[0].reply_markup, InlineKeyboardMarkup)
    alloc_btn = send_reqs[0].reply_markup.inline_keyboard[0][0]
    cb_data = alloc_btn.callback_data or ""
    assert cb_data
    token = cb_data.split(":")[1]

    # Verify token is recorded in PostgreSQL
    async with session_maker() as session:
        record = (
            await session.execute(
                select(TelegramCallbackToken).where(TelegramCallbackToken.token == token)
            )
        ).scalar_one_or_none()
        assert record is not None
        assert not record.is_used

    # 3. SIMULATE BOT RESTART:
    # Completely destroy bot_1 and dp_1, instantiate bot_2 and dp_2 from scratch
    tg_session_2 = RecordingTelegramSession()
    mock_finality = AsyncMock()
    # Mock successful finalized verification
    res = build_mock_single_transfer_result(
        FULL_66_CHAR_TXID, amount_usdt=Decimal("75.00"), log_index=0
    )
    mock_finality.verify_and_finalize.return_value = res

    bot_2, dp_2 = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot_2.session = tg_session_2

    # 4. Operator clicks confirmation button on the NEW restarted bot instance
    await dispatch_cb(bot_2, dp_2, user_id=OPERATOR_ID, data=cb_data, update_id=6002)

    # Verify allocation was successfully processed by restarted bot
    async with session_maker() as session:
        service = PaymentService(session)
        updated_p = await service.get_payment(invoice_id)
        assert updated_p is not None
        assert updated_p.status == PaymentStatus.PAID

        # Token must now be marked as used in PostgreSQL
        record = (
            await session.execute(
                select(TelegramCallbackToken).where(TelegramCallbackToken.token == token)
            )
        ).scalar_one_or_none()
        assert record is not None
        assert record.is_used is True


@pytest.mark.asyncio
async def test_never_trust_client_callback_data_and_replay_prevention(seeded_env):
    """Test tampering rejection and replay/double-click prevention on payment allocation."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    mock_finality = AsyncMock()
    res = build_mock_single_transfer_result(
        FULL_66_CHAR_TXID, amount_usdt=Decimal("50.00"), log_index=0
    )
    mock_finality.verify_and_finalize.return_value = res

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    # 1. Create an invoice
    async with session_maker() as session:
        service = PaymentService(session)
        wallet = (await session.execute(select(Wallet))).scalars().first()
        assert wallet is not None
        p, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("50.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = p.id

    # 2. Run /allocate
    await dispatch_msg(
        bot,
        dp,
        user_id=OPERATOR_ID,
        text=f"/allocate {invoice_id} {FULL_66_CHAR_TXID} 0",
        update_id=7001,
    )

    send_reqs = [
        r
        for r in tg_session.requests
        if isinstance(r, SendMessage) and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ]
    assert len(send_reqs) >= 1
    assert isinstance(send_reqs[0].reply_markup, InlineKeyboardMarkup)
    alloc_btn = send_reqs[0].reply_markup.inline_keyboard[0][0]
    cb_data = alloc_btn.callback_data or ""
    assert cb_data

    # 3. Test tampered / non-existent token
    fake_cb_data = "alloc:000011112222333344445555"
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=fake_cb_data, update_id=7002)

    answers = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers) >= 1
    assert answers[0].show_alert
    assert "not found or expired" in (answers[0].text or "").lower()

    # 4. First valid click: payment is allocated
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=cb_data, update_id=7003)

    async with session_maker() as session:
        service = PaymentService(session)
        p1 = await service.get_payment(invoice_id)
        assert p1 is not None and p1.status == PaymentStatus.PAID

    # 5. REPLAY / DOUBLE-CLICK: Operator clicks same alloc button a second time
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=cb_data, update_id=7004)

    replay_answers = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(replay_answers) >= 1
    assert replay_answers[0].show_alert
    assert "already been executed" in (replay_answers[0].text or "").lower()


@pytest.mark.asyncio
async def test_legacy_callbacks_rejected_in_production_environment(seeded_env):
    """Ensure legacy callbacks with raw hashes or UUIDs are strictly rejected in production."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    prod_settings = settings.model_copy(update={"ENVIRONMENT": "production"})

    bot, dp = build_bot(
        settings=prod_settings,
        session_maker=session_maker,
    )
    bot.session = tg_session

    dummy_uuid = str(uuid.uuid4())

    # 1. Legacy alloc: callback in production
    legacy_alloc = f"alloc:{dummy_uuid}:{FULL_66_CHAR_TXID}:0"
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=legacy_alloc, update_id=8101)

    answers_alloc = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers_alloc) >= 1
    assert answers_alloc[0].show_alert
    assert "rejected in production" in (answers_alloc[0].text or "").lower()

    # 2. Legacy vlog: callback in production
    legacy_vlog = f"vlog:{FULL_66_CHAR_TXID}:0"
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=legacy_vlog, update_id=8102)

    answers_vlog = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers_vlog) >= 1
    assert answers_vlog[0].show_alert
    assert "rejected in production" in (answers_vlog[0].text or "").lower()

    # 3. Legacy vtx: callback with raw 66-character hash in production
    legacy_vtx = f"vtx:{FULL_66_CHAR_TXID}"
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=legacy_vtx, update_id=8103)

    answers_vtx = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers_vtx) >= 1
    assert answers_vtx[0].show_alert
    assert "rejected in production" in (answers_vtx[0].text or "").lower()


@pytest.mark.asyncio
async def test_allocation_failure_does_not_consume_token_and_allows_safe_recovery(seeded_env):
    """Verify that a verification or finality failure does NOT consume the token."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    mock_finality = AsyncMock()

    # Create unfinalized result (awaiting finality, 3/15 confirmations)
    t = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=usdt_to_base_units(Decimal("75.00")),
        amount_usdt=Decimal("75.00"),
        log_index=0,
        transaction_hash=FULL_66_CHAR_TXID,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    v_res_pending = VerificationResult(
        transaction_hash=FULL_66_CHAR_TXID,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
        rpc_agreement=True,
        evidence={"primary": "mock-p1", "secondary": "mock-p2"},
        matching_transfers=[t],
        all_transfers=[t],
    )
    evidence_pending = FinalizedEvidence(
        verification_status=FinalityStatus.AWAITING_FINALITY,
        finalized_block_number=35_000_000,
        finalized_block_hash=SAMPLE_BLOCK_HASH,
        confirmations=3,
        required_confirmations=15,
        block_timestamp=datetime.now(UTC),
        provider_evidence={"tx_hash": FULL_66_CHAR_TXID},
        evidence_digest=generate_evidence_digest({"tx_hash": FULL_66_CHAR_TXID}),
    )
    unfinalized_result = FinalizedVerificationResult(
        verification_result=v_res_pending, finality_evidence=evidence_pending
    )

    # Finalized result (15/15 confirmations)
    finalized_result = build_mock_single_transfer_result(
        FULL_66_CHAR_TXID, amount_usdt=Decimal("75.00"), log_index=0
    )

    # 1. Configure mock to return unfinalized first
    mock_finality.verify_and_finalize.return_value = unfinalized_result

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    # 2. Create invoice for 75 USDT
    async with session_maker() as session:
        service = PaymentService(session)
        wallet = (await session.execute(select(Wallet))).scalars().first()
        assert wallet is not None
        p, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("75.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = p.id

    # 3. Create allocation token
    async with session_maker() as session:
        tok_svc = CallbackTokenService(session)
        token = await tok_svc.create_token(
            action="alloc",
            user_id=OPERATOR_ID,
            payload={
                "invoice_id": str(invoice_id),
                "tx_hash": FULL_66_CHAR_TXID,
                "log_index": 0,
            },
        )

    # 4. First click: Attempt allocation when transfer is only 3/15 confirmations
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=f"alloc:{token}", update_id=8201)

    # Verify message indicates awaiting finality
    edit_reqs = [r for r in tg_session.requests if isinstance(r, EditMessageText)]
    assert len(edit_reqs) >= 1
    assert "awaiting finality" in (edit_reqs[-1].text or "").lower()

    # CRITICAL: Verify payment is NOT paid, and token is NOT consumed
    async with session_maker() as session:
        service = PaymentService(session)
        p_check = await service.get_payment(invoice_id)
        assert p_check is not None
        assert p_check.status == PaymentStatus.OPEN

        tok_rec = await session.get(TelegramCallbackToken, token)
        assert tok_rec is not None
        assert tok_rec.is_used is False, "Token must NOT be consumed if finality failed!"

    # 5. SAFE RECOVERY: Transaction reaches 15 confirmations
    mock_finality.verify_and_finalize.return_value = finalized_result
    tg_session.requests.clear()

    # Operator clicks the EXACT SAME button again
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=f"alloc:{token}", update_id=8202)

    # Verify allocation succeeds now
    edit_reqs2 = [r for r in tg_session.requests if isinstance(r, EditMessageText)]
    assert len(edit_reqs2) >= 1
    txt = (edit_reqs2[-1].text or "").lower()
    assert "successful" in txt or "paid" in txt

    # CRITICAL: Verify payment is now PAID, and token is now atomically consumed
    async with session_maker() as session:
        service = PaymentService(session)
        p_check2 = await service.get_payment(invoice_id)
        assert p_check2 is not None
        assert p_check2.status == PaymentStatus.PAID

        tok_rec2 = await session.get(TelegramCallbackToken, token)
        assert tok_rec2 is not None
        assert tok_rec2.is_used is True, "Token must be consumed only upon successful allocation!"


@pytest.mark.asyncio
async def test_database_failure_rollback_preserves_token(seeded_env):
    """Verify that a database transaction failure rolls back cleanly and leaves the token usable."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    mock_finality = AsyncMock()
    mock_finality.verify_and_finalize.return_value = build_mock_single_transfer_result(
        FULL_66_CHAR_TXID, amount_usdt=Decimal("60.00"), log_index=0
    )

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    async with session_maker() as session:
        service = PaymentService(session)
        wallet = (await session.execute(select(Wallet))).scalars().first()
        assert wallet is not None
        p, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("60.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = p.id

    async with session_maker() as session:
        tok_svc = CallbackTokenService(session)
        token = await tok_svc.create_token(
            action="alloc",
            user_id=OPERATOR_ID,
            payload={
                "invoice_id": str(invoice_id),
                "tx_hash": FULL_66_CHAR_TXID,
                "log_index": 0,
            },
        )

    # Monkeypatch allocate_verified_transfer to simulate a crash/rollback
    original_alloc = PaymentService.allocate_verified_transfer

    async def broken_alloc(*args, **kwargs):
        raise RuntimeError("Simulated transient database connection abort")

    PaymentService.allocate_verified_transfer = broken_alloc  # type: ignore
    try:
        tg_session.requests.clear()
        await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=f"alloc:{token}", update_id=8301)

        # Check that error was displayed gracefully
        edit_reqs = [r for r in tg_session.requests if isinstance(r, EditMessageText)]
        assert len(edit_reqs) >= 1
        assert "allocation error" in (edit_reqs[-1].text or "").lower()

        # Token must remain UNCONSUMED in database
        async with session_maker() as session:
            tok_rec = await session.get(TelegramCallbackToken, token)
            assert tok_rec is not None
            assert tok_rec.is_used is False, "Failed DB transaction must not burn token!"

            # Payment remains open
            service = PaymentService(session)
            p_obj = await service.get_payment(invoice_id)
            assert p_obj is not None and p_obj.status == PaymentStatus.OPEN
    finally:
        PaymentService.allocate_verified_transfer = original_alloc

    # Safe retry after recovery
    tg_session.requests.clear()
    await dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=f"alloc:{token}", update_id=8302)

    async with session_maker() as session:
        service = PaymentService(session)
        p_recovered = await service.get_payment(invoice_id)
        assert p_recovered is not None and p_recovered.status == PaymentStatus.PAID

        tok_recovered = await session.get(TelegramCallbackToken, token)
        assert tok_recovered is not None and tok_recovered.is_used is True


@pytest.mark.asyncio
async def test_concurrent_clicks_serialization_and_single_allocation(seeded_env):
    """Test rapid concurrent clicks: allocation executes once and duplicate click is safe."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    mock_finality = AsyncMock()
    mock_finality.verify_and_finalize.return_value = build_mock_single_transfer_result(
        FULL_66_CHAR_TXID, amount_usdt=Decimal("80.00"), log_index=0
    )

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
    )
    bot.session = tg_session

    async with session_maker() as session:
        service = PaymentService(session)
        wallet = (await session.execute(select(Wallet))).scalars().first()
        assert wallet is not None
        p, _ = await service.create_payment(
            CreatePaymentRequest(
                wallet_id=wallet.id,
                amount_usdt=Decimal("80.00"),
                idempotency_key=str(uuid.uuid4()),
            )
        )
        invoice_id = p.id

    async with session_maker() as session:
        tok_svc = CallbackTokenService(session)
        token = await tok_svc.create_token(
            action="alloc",
            user_id=OPERATOR_ID,
            payload={
                "invoice_id": str(invoice_id),
                "tx_hash": FULL_66_CHAR_TXID,
                "log_index": 0,
            },
        )

    # Dispatch two concurrent clicks simultaneously
    cb_data = f"alloc:{token}"
    results = await asyncio.gather(
        dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=cb_data, update_id=8401),
        dispatch_cb(bot, dp, user_id=OPERATOR_ID, data=cb_data, update_id=8402),
        return_exceptions=True,
    )

    for res in results:
        assert not isinstance(res, Exception), f"Concurrent dispatch failed: {res}"

    # Verify database state: Exactly ONE payment allocation, payment status is PAID
    async with session_maker() as session:
        service = PaymentService(session)
        p_final = await service.get_payment(invoice_id)
        assert p_final is not None and p_final.status == PaymentStatus.PAID

        tok_final = await session.get(TelegramCallbackToken, token)
        assert tok_final is not None and tok_final.is_used is True

        from guardian.storage.models import PaymentAllocation

        stmt = select(PaymentAllocation).where(PaymentAllocation.payment_id == invoice_id)
        alloc_records = (await session.execute(stmt)).scalars().all()
        assert len(alloc_records) == 1, f"Expected 1 record, got {len(alloc_records)}"


@pytest.mark.asyncio
async def test_unauthorized_token_reuse_fails_and_does_not_consume_token(seeded_env):
    """Verify that unauthorized user clicks fail and do not burn the initiator's token."""
    session_maker, settings = seeded_env
    tg_session = RecordingTelegramSession()

    bot, dp = build_bot(settings=settings, session_maker=session_maker)
    bot.session = tg_session

    async with session_maker() as session:
        tok_svc = CallbackTokenService(session)
        token = await tok_svc.create_token(
            action="alloc",
            user_id=OPERATOR_ID,
            payload={
                "invoice_id": str(uuid.uuid4()),
                "tx_hash": FULL_66_CHAR_TXID,
                "log_index": 0,
            },
        )

    # Admin (authorized to allocate, but NOT the initiator of this token) attempts click
    await dispatch_cb(bot, dp, user_id=ADMIN_ID, data=f"alloc:{token}", update_id=8501)

    answers = [r for r in tg_session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers) >= 1
    assert answers[0].show_alert
    assert "unauthorized" in (answers[0].text or "").lower()

    # Verify token remains unconsumed
    async with session_maker() as session:
        tok_rec = await session.get(TelegramCallbackToken, token)
        assert tok_rec is not None
        assert tok_rec.is_used is False
