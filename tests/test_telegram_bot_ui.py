"""Comprehensive unit and integration test suite for Telegram Bot UI, keyboards, and formatters."""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram.methods import AnswerCallbackQuery, SendMessage
from aiogram.types import (
    CallbackQuery,
    Chat,
    InlineKeyboardMarkup,
    Message,
    ReplyKeyboardMarkup,
    Update,
    User,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.formatters.message_formatter import (
    DIVIDER,
    format_balance_message,
    format_help_message,
    format_multiple_transfers_message,
    format_public_verification_result,
    format_start_message,
    format_verification_result,
)
from apps.telegram_bot.keyboards import (
    CB_ACT_MENU,
    CB_MENU_BALANCE,
    CB_MENU_HELP,
    CB_MENU_HISTORY,
    CB_MENU_VERIFY_ADDRESS,
    CB_MENU_VERIFY_TXID,
    INLINE_CHECK_BALANCE,
    INLINE_HELP,
    INLINE_VERIFY_TXID,
    MENU_CHECK_BALANCE,
    MENU_HELP,
    MENU_VERIFY_ADDRESS,
    MENU_VERIFY_TXID,
    build_verification_action_keyboard,
    get_back_to_menu_keyboard,
    get_main_menu_keyboard,
    get_reply_keyboard_remove,
    get_welcome_inline_keyboard,
)
from apps.telegram_bot.main import build_bot
from guardian.blockchain.balance import BalanceResult
from guardian.core.config import Settings
from guardian.security.callback_service import CallbackTokenService
from guardian.storage.models import Base, TelegramUserRole
from guardian.verification.finality import (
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
from tests.security.test_adversarial_telegram import RecordingTelegramSession

OWNER_ID = 999999999
SAMPLE_TX = "0xf09da9b69d565122a9e2b5ede07d00dacbb837f6fddb5fc6e01e70c2765f9a4b"
SENDER_WALLET = "0x7e59e1fb5cb8C809227C65D546ec0881E3e2d2B5"
RECEIVER_WALLET = "0xeAA6C7292eD954CA9Dd72E769568D057B0525c9A"
TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"


@pytest_asyncio.fixture
async def db_engine() -> AsyncGenerator[Any, None]:
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


# =============================================================================
# 1. Keyboard Structure & Callback Byte Safety Tests
# =============================================================================
def test_main_menu_keyboard_layout():
    """Verify reply keyboard contains core buttons and correct layout."""
    kb = get_main_menu_keyboard()
    assert isinstance(kb, ReplyKeyboardMarkup)
    assert kb.resize_keyboard is True
    assert kb.is_persistent is True

    # Flatten button labels
    buttons = [btn.text for row in kb.keyboard for btn in row]
    assert MENU_VERIFY_TXID in buttons
    assert MENU_CHECK_BALANCE in buttons
    assert MENU_HELP in buttons


def test_welcome_inline_keyboard_layout_and_styles():
    """Verify welcome inline keyboard has Bot API 9.4+ button styles and correct rows."""
    kb = get_welcome_inline_keyboard()
    assert isinstance(kb, InlineKeyboardMarkup)
    assert len(kb.inline_keyboard) == 2

    # Row 1: Verify USDT (full-width, primary)
    row1 = kb.inline_keyboard[0]
    assert len(row1) == 1
    assert row1[0].text == INLINE_VERIFY_TXID
    assert row1[0].style == "primary"
    assert row1[0].callback_data == CB_MENU_VERIFY_TXID
    assert len(row1[0].callback_data.encode("utf-8")) <= 64

    # Row 2: Check Balance (success) & Help & Support
    row2 = kb.inline_keyboard[1]
    assert len(row2) == 2
    assert row2[0].text == INLINE_CHECK_BALANCE
    assert row2[0].style == "success"
    assert row2[0].callback_data == CB_MENU_BALANCE
    assert len(row2[0].callback_data.encode("utf-8")) <= 64

    assert row2[1].text == INLINE_HELP
    assert row2[1].callback_data == CB_MENU_HELP
    assert len(row2[1].callback_data.encode("utf-8")) <= 64


def test_get_back_to_menu_keyboard():
    """Verify back to menu keyboard contains single Main Menu action."""
    kb = get_back_to_menu_keyboard()
    assert isinstance(kb, InlineKeyboardMarkup)
    assert len(kb.inline_keyboard) == 1
    assert kb.inline_keyboard[0][0].text == "🏠 Main Menu"
    assert kb.inline_keyboard[0][0].callback_data == CB_ACT_MENU


def test_get_reply_keyboard_remove():
    """Verify get_reply_keyboard_remove returns correct removal directive."""
    rm = get_reply_keyboard_remove()
    assert rm.remove_keyboard is True


@pytest.mark.asyncio
async def test_verification_action_keyboard_byte_safety(db_engine):
    """Verify inline action keyboard byte limits and that NO external URLs exist."""
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as session:
        token_service = CallbackTokenService(session)
        kb = await build_verification_action_keyboard(
            tx_hash=SAMPLE_TX,
            sender=SENDER_WALLET,
            receiver=RECEIVER_WALLET,
            user_id=OWNER_ID,
            token_service=token_service,
        )

        assert isinstance(kb, InlineKeyboardMarkup)
        assert len(kb.inline_keyboard) == 3

        # Row 1: Verify Another (primary) & Check Balance (success)
        row1 = kb.inline_keyboard[0]
        assert len(row1) == 2
        assert "Verify Another" in row1[0].text
        assert row1[0].style == "primary"
        assert "Check Balance" in row1[1].text
        assert row1[1].style == "success"
        assert row1[0].callback_data == "act:new_tx"
        assert row1[1].callback_data == "act:balance"

        # Verify NO button in entire keyboard has an external URL (Explorer removed)
        for r in kb.inline_keyboard:
            for b in r:
                assert b.url is None, f"Found unexpected URL on button: {b.text}"

        # Row 2: Check Sender (primary) & Check Receiver (primary)
        row2 = kb.inline_keyboard[1]
        assert len(row2) == 2
        assert "Check Sender" in row2[0].text
        assert row2[0].style == "primary"
        assert "Check Receiver" in row2[1].text
        assert row2[1].style == "primary"
        for btn in row2:
            assert btn.callback_data is not None
            assert len(btn.callback_data.encode("utf-8")) <= 64
            assert btn.callback_data.startswith("chk_addr:")

        # Row 3: Main Menu
        row3 = kb.inline_keyboard[2]
        assert len(row3) == 1
        assert "Main Menu" in row3[0].text
        assert len(row3[0].callback_data.encode("utf-8")) <= 64


# =============================================================================
# 2. Message Formatter Professional Aesthetics Tests
# =============================================================================
def test_format_start_message_badges():
    """Verify /start message contains professional badges, role formatting, and divider."""
    msg = format_start_message(user_id=OWNER_ID, role=TelegramUserRole.OWNER)
    assert "USDT GUARDIAN PRO" in msg
    assert DIVIDER in msg
    assert str(OWNER_ID) in msg
    assert "OWNER" in msg
    assert "Watch-Only" in msg


def test_format_help_message_sections():
    """Verify /help contains categorized sections and clear command explanations."""
    msg = format_help_message(role=TelegramUserRole.OWNER)
    assert "COMMANDS & NAVIGATION" in msg
    assert "Verification & Queries:" in msg
    assert "Invoices & Settlement:" in msg
    assert "System Administration:" in msg
    assert DIVIDER in msg


def test_format_verification_result_status_emojis():
    """Verify consistent status emojis across all verification outcomes."""
    # 1. Finalized Success
    t_match = DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address="0x55d398326f99059fF775485246999027B3197955",
        log_index=1,
        from_address=SENDER_WALLET,
        to_address=RECEIVER_WALLET,
        amount_usdt=Decimal("150.00"),
        raw_amount="150000000000000000000",
        block_number=127600000,
        block_hash="0xb8b0f4d041cb01246c5510c39a95dcf46e0f7cf7fb052638fb5ffec9e4d7a90f",
        token_contract="0x55d398326f99059fF775485246999027B3197955",
    )
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=True,
        matching_transfers=[t_match],
        all_transfers=[t_match],
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=7500,
        required_confirmations=15,
        evidence_digest="test-digest",
    )
    res_finalized = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)
    out_finalized = format_verification_result(res_finalized)
    assert "✅ GENUINE USDT VERIFIED — Not a Fake/Flash Token" in out_finalized
    assert "VERIFIED ON-CHAIN" in out_finalized
    assert "150.00 USDT" in out_finalized
    assert "✅ MATCHED" in out_finalized
    assert "✅ SUCCESS" in out_finalized
    assert "✅ FINALIZED" in out_finalized
    assert DIVIDER in out_finalized
    assert "https://bscscan.com" not in out_finalized

    # 2. Awaiting Finality
    f_evi_pending = FinalizedEvidence(
        verification_status=FinalityStatus.AWAITING_FINALITY,
        confirmations=5,
        required_confirmations=15,
        evidence_digest="test-digest",
    )
    res_pending = FinalizedVerificationResult(
        verification_result=v_res, finality_evidence=f_evi_pending
    )
    out_pending = format_verification_result(res_pending)
    assert "⚠️ AWAITING FINALITY" in out_pending
    assert "FAKE" not in out_pending
    assert "https://bscscan.com" not in out_pending

    # 3. Wrong Token / Counterfeit
    v_res_wrong_token = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.NO_MATCH,
        reason_code=ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=True,
    )
    res_wrong_token = FinalizedVerificationResult(
        verification_result=v_res_wrong_token, finality_evidence=f_evi
    )
    out_wrong_token = format_verification_result(res_wrong_token)
    assert "❌ FAKE TOKEN DETECTED" in out_wrong_token
    assert "WRONG TOKEN" in out_wrong_token
    assert "https://bscscan.com" not in out_wrong_token


def test_format_public_verification_result_minimal_and_real_vs_fake():
    """Verify public verification result emphasizes REAL vs FAKE with zero leaked infrastructure."""
    t_match = DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address="0x55d398326f99059fF775485246999027B3197955",
        log_index=1,
        from_address=SENDER_WALLET,
        to_address=RECEIVER_WALLET,
        amount_usdt=Decimal("250.00"),
        raw_amount="250000000000000000000",
        block_number=127600000,
        block_hash="0xb8b0f4d041cb01246c5510c39a95dcf46e0f7cf7fb052638fb5ffec9e4d7a90f",
        token_contract="0x55d398326f99059fF775485246999027B3197955",
    )
    v_res_verified = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=True,
        matching_transfers=[t_match],
        all_transfers=[t_match],
    )
    f_evi_finalized = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=20,
        required_confirmations=15,
        evidence_digest="test-digest",
    )
    res_verified = FinalizedVerificationResult(
        verification_result=v_res_verified, finality_evidence=f_evi_finalized
    )
    pub_verified = format_public_verification_result(res_verified)

    # 1. Primary REAL USDT Banner
    assert "Verdict:</b> <b>✅ GENUINE USDT" in pub_verified
    assert "250.00 USDT" in pub_verified
    assert "BNB Smart Chain (BSC)" in pub_verified
    # Lengthy Payment Notice and Risk Notice paragraphs removed
    assert "Payment Notice" not in pub_verified
    assert "Risk Notice" not in pub_verified

    # 2. Strict Privacy: Zero Leaked Infrastructure, Diagnostics, or External Links
    assert "https://bscscan.com" not in pub_verified
    assert "Dual-RPC" not in pub_verified
    assert "0x55d398326f99059fF775485246999027B3197955" not in pub_verified
    assert "NOT ALLOCATED" not in pub_verified
    assert "Invoice:" not in pub_verified

    # 3. Counterfeit Token Transfer
    v_res_fake = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.COUNTERFEIT_TOKEN_DETECTED,
        reason_code=ReasonCode.COUNTERFEIT_TOKEN_DETECTED,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=True,
        unapproved_transfers_count=1,
    )
    res_fake = FinalizedVerificationResult(
        verification_result=v_res_fake, finality_evidence=f_evi_finalized
    )
    pub_fake = format_public_verification_result(res_fake)
    assert "Verdict:</b> <b>❌ CONFIRMED COUNTERFEIT TOKEN" in pub_fake

    # 4. Awaiting Finality — MUST NOT be labeled counterfeit
    f_evi_awaiting = FinalizedEvidence(
        verification_status=FinalityStatus.AWAITING_FINALITY,
        confirmations=4,
        required_confirmations=15,
        evidence_digest="test-digest",
    )
    res_awaiting = FinalizedVerificationResult(
        verification_result=v_res_verified, finality_evidence=f_evi_awaiting
    )
    pub_awaiting = format_public_verification_result(res_awaiting)
    assert "Verdict:</b> <b>⏳ PENDING" in pub_awaiting
    assert "CONFIRMED COUNTERFEIT TOKEN" not in pub_awaiting

    # 5. Wrong Receiver — MUST NOT be labeled counterfeit
    v_res_wrong_recv = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.NO_MATCH,
        reason_code=ReasonCode.WRONG_RECEIVER,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=True,
    )
    res_wrong_recv = FinalizedVerificationResult(
        verification_result=v_res_wrong_recv, finality_evidence=f_evi_finalized
    )
    pub_wrong_recv = format_public_verification_result(res_wrong_recv)
    assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_wrong_recv
    assert "CONFIRMED COUNTERFEIT TOKEN" not in pub_wrong_recv


def test_format_balance_message_styling():
    """Verify balance output has clear emoji formatting and dual-RPC evidence."""
    bal = BalanceResult(
        wallet_address=SENDER_WALLET,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("5000.50"),
        raw_amount="5000500000000000000000",
        block_number=127675000,
        status="CONSISTENT",
        observed_at=datetime.now(UTC),
    )
    out = format_balance_message(SENDER_WALLET, bal)
    assert "USDT BALANCE" in out
    assert "5,000.50 USDT" in out
    assert "BNB Smart Chain" in out
    assert "Verified" in out


def test_format_multiple_transfers_message_styling():
    """Verify multiple transfers warning layout with clear log details."""
    t1 = DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address="0x55",
        log_index=1,
        from_address=SENDER_WALLET,
        to_address=RECEIVER_WALLET,
        amount_usdt=Decimal("100"),
        raw_amount="100",
        block_number=127600000,
        block_hash="0xaa",
        token_contract="0x55",
    )
    t2 = DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address="0x55",
        log_index=2,
        from_address=SENDER_WALLET,
        to_address=RECEIVER_WALLET,
        amount_usdt=Decimal("200"),
        raw_amount="200",
        block_number=127600000,
        block_hash="0xaa",
        token_contract="0x55",
    )
    out = format_multiple_transfers_message([t1, t2], SAMPLE_TX)
    assert "⚠️ <b>MULTIPLE TRANSFER EVENTS DETECTED</b>" in out
    assert "Log Index:" in out or "Log #" in out
    assert "100 USDT" in out
    assert "200 USDT" in out


# =============================================================================
# 3. Integration Tests for Menu Buttons and Inline Callbacks
# =============================================================================
def _create_message_update(update_id: int, user_id: int, text: str) -> Update:
    msg = Message(
        message_id=update_id,
        date=datetime.now(UTC),
        chat=Chat(id=user_id, type="private"),
        from_user=User(id=user_id, is_bot=False, first_name="Owner", username="testowner"),
        text=text,
    )
    return Update(update_id=update_id, message=msg)


def _create_callback_update(update_id: int, user_id: int, data: str) -> Update:
    msg = Message(
        message_id=update_id + 1000,
        date=datetime.now(UTC),
        chat=Chat(id=user_id, type="private"),
        from_user=User(id=user_id, is_bot=False, first_name="Owner", username="testowner"),
        text="Previous message",
    )
    cb = CallbackQuery(
        id=f"cb_{update_id}",
        from_user=User(id=user_id, is_bot=False, first_name="Owner", username="testowner"),
        message=msg,
        data=data,
        chat_instance=f"ci_{update_id}",
    )
    return Update(update_id=update_id, callback_query=cb)


@pytest.mark.asyncio
async def test_menu_buttons_interaction(db_engine):
    """Verify clicking main menu reply buttons produces prompt responses with dividers."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=OWNER_ID,
    )

    mock_balance = AsyncMock()
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # 1. Click Verify TXID button
    u1 = _create_message_update(update_id=1, user_id=OWNER_ID, text=MENU_VERIFY_TXID)
    await dp.feed_update(bot, u1)
    assert len(session.requests) == 1
    resp1 = session.requests[0]
    assert isinstance(resp1, SendMessage)
    assert "VERIFY USDT" in resp1.text

    # 2. Click Verify Address button (redirects to Check Balance prompt)
    u2 = _create_message_update(update_id=2, user_id=OWNER_ID, text=MENU_VERIFY_ADDRESS)
    await dp.feed_update(bot, u2)
    assert len(session.requests) == 2
    resp2 = session.requests[1]
    assert isinstance(resp2, SendMessage)
    assert "CHECK USDT BALANCE" in resp2.text

    # 3. Click Help button
    u3 = _create_message_update(update_id=3, user_id=OWNER_ID, text=MENU_HELP)
    await dp.feed_update(bot, u3)
    assert len(session.requests) == 3
    resp3 = session.requests[2]
    assert isinstance(resp3, SendMessage)
    assert "COMMANDS & NAVIGATION" in resp3.text or "HELP & SUPPORT" in resp3.text


@pytest.mark.asyncio
async def test_inline_action_callbacks_interaction(db_engine):
    """Verify inline action callbacks (act:new_tx, act:menu, chk_addr) execute cleanly."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=OWNER_ID,
    )

    mock_balance = AsyncMock()
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        wallet_address=SENDER_WALLET,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("123.45"),
        raw_amount="123450000000000000000",
        block_number=127600000,
        status="CONSISTENT",
        observed_at=datetime.now(UTC),
    )
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # 1. Click 'Verify Another TX' inline button
    u1 = _create_callback_update(update_id=10, user_id=OWNER_ID, data="act:new_tx")
    await dp.feed_update(bot, u1)
    answers = [r for r in session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers) >= 1
    all_texts1 = [getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)]
    assert any("VERIFY USDT" in t for t in all_texts1)

    # 2. Click 'Back to Menu' inline button
    u2 = _create_callback_update(update_id=11, user_id=OWNER_ID, data="act:menu")
    await dp.feed_update(bot, u2)
    all_texts2 = [getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)]
    assert any("USDT GUARDIAN PRO" in t for t in all_texts2)

    # 3. Create a token for chk_addr and click 'Check Sender'
    async with session_maker() as db_sess:
        token_service = CallbackTokenService(db_sess)
        tok = await token_service.create_token(
            action="chk_addr",
            user_id=OWNER_ID,
            payload={"address": SENDER_WALLET, "type": "sender"},
        )

    u3 = _create_callback_update(update_id=12, user_id=OWNER_ID, data=f"chk_addr:{tok}")
    await dp.feed_update(bot, u3)
    # Verifies that address check was triggered and balance service was consulted
    mock_balance.get_wallet_usdt_balance.assert_awaited()

    # 4. Click 'Check Balance' inline button (act:balance): input-first prompt
    mock_balance.get_wallet_usdt_balance.reset_mock()
    u4 = _create_callback_update(update_id=13, user_id=OWNER_ID, data="act:balance")
    await dp.feed_update(bot, u4)
    # In input-first UX, no balance query occurs until address is provided
    mock_balance.get_wallet_usdt_balance.assert_not_awaited()
    all_texts = [getattr(r, "text", "") for r in session.requests if hasattr(r, "text")]
    assert any(t and "CHECK USDT BALANCE" in t for t in all_texts)


@pytest.mark.asyncio
async def test_welcome_inline_menu_callbacks_and_start(db_engine):
    """Verify /start removes old reply keyboard, attaches welcome inline menu, and navigates."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=OWNER_ID,
    )

    mock_balance = AsyncMock()
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        wallet_address=SENDER_WALLET,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("500.00"),
        raw_amount="500000000000000000000",
        block_number=127650000,
        status="CONSISTENT",
        observed_at=datetime.now(UTC),
    )
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # 1. Test /start command: sends ReplyKeyboardRemove and InlineKeyboardMarkup
    u_start = _create_message_update(update_id=20, user_id=OWNER_ID, text="/start")
    await dp.feed_update(bot, u_start)

    # Verify ReplyKeyboardRemove was sent to remove any old bottom keyboard
    remove_requests = [
        r
        for r in session.requests
        if isinstance(r, SendMessage) and getattr(r.reply_markup, "remove_keyboard", False) is True
    ]
    assert len(remove_requests) >= 1

    # Verify welcome message with InlineKeyboardMarkup
    welcome_requests = [
        r
        for r in session.requests
        if isinstance(r, SendMessage) and isinstance(r.reply_markup, InlineKeyboardMarkup)
    ]
    assert len(welcome_requests) >= 1
    welcome_msg = welcome_requests[-1]
    assert "USDT GUARDIAN PRO" in welcome_msg.text
    inline_kb = welcome_msg.reply_markup
    assert isinstance(inline_kb, InlineKeyboardMarkup)
    assert len(inline_kb.inline_keyboard) == 2

    # Check button styles in the welcome inline keyboard
    assert inline_kb.inline_keyboard[0][0].style == "primary"
    assert inline_kb.inline_keyboard[1][0].style == "success"

    # 2. Test 'menu:verify_txid' inline callback
    u_txid = _create_callback_update(update_id=21, user_id=OWNER_ID, data=CB_MENU_VERIFY_TXID)
    await dp.feed_update(bot, u_txid)
    all_texts_txid = [
        getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)
    ]
    assert any("VERIFY USDT" in t for t in all_texts_txid)

    # 3. Test 'menu:verify_address' inline callback (redirected to check balance)
    u_addr = _create_callback_update(update_id=22, user_id=OWNER_ID, data=CB_MENU_VERIFY_ADDRESS)
    await dp.feed_update(bot, u_addr)
    all_texts_addr = [
        getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)
    ]
    assert any("CHECK USDT BALANCE" in t for t in all_texts_addr)

    # 4. Test 'menu:balance' inline callback (input-first prompt)
    mock_balance.get_wallet_usdt_balance.reset_mock()
    u_bal = _create_callback_update(update_id=23, user_id=OWNER_ID, data=CB_MENU_BALANCE)
    await dp.feed_update(bot, u_bal)
    mock_balance.get_wallet_usdt_balance.assert_not_awaited()
    all_texts_bal = [getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)]
    assert any("CHECK USDT BALANCE" in t for t in all_texts_bal)

    # 5. Test 'menu:history' inline callback
    u_hist = _create_callback_update(update_id=24, user_id=OWNER_ID, data=CB_MENU_HISTORY)
    await dp.feed_update(bot, u_hist)
    all_texts_hist = [
        getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)
    ]
    assert any("PAYMENT HISTORY" in t for t in all_texts_hist)

    # 6. Test 'menu:help' inline callback
    u_help = _create_callback_update(update_id=25, user_id=OWNER_ID, data=CB_MENU_HELP)
    await dp.feed_update(bot, u_help)
    all_texts_help = [
        getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)
    ]
    assert any("COMMANDS & NAVIGATION" in t for t in all_texts_help)

    # 7. Test 'act:menu' (Back to Menu) callback
    u_menu = _create_callback_update(update_id=26, user_id=OWNER_ID, data=CB_ACT_MENU)
    await dp.feed_update(bot, u_menu)
    all_texts_menu = [
        getattr(r, "text", None) for r in session.requests if getattr(r, "text", None)
    ]
    assert any("USDT GUARDIAN PRO" in t for t in all_texts_menu)
