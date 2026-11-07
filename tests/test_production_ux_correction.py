"""Comprehensive Acceptance Test Suite for USDT Guardian Pro Production UX,
Privacy, Input-First Balance Workflow, and Daily Quota System.

Validates all 14 Acceptance Criteria specified in Section 9 of the Production Directive:
1. Public users never receive hardcoded owner wallet addresses.
2. Check Balance requests an address before displaying any balance.
3. Each balance result corresponds to the submitted address.
4. Invalid inputs trigger zero RPC calls.
5. Balance lookups are capped at 10 successful checks/user/UTC day.
6. Failed checks do not consume successful-check quota.
7. Concurrent requests cannot bypass quota.
8. Quota survives application restarts and resets correctly at UTC midnight.
9. TXID verification remains functional and independent.
10. All inline keyboard callbacks work without exceeding Telegram's 64-byte callback_data limit.
11. Public users cannot access private payment history or admin operations.
12. All Telegram HTML messages escape user-controlled content correctly.
13. RPC failures never produce false VERIFIED balances.
14. Previous successful blockchain-verification regressions remain passing.
"""

import asyncio
import html
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram.methods import AnswerCallbackQuery
from aiogram.types import (
    CallbackQuery,
    Chat,
    Message,
    Update,
    User,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.formatters.message_formatter import (
    format_balance_message,
    format_check_balance_prompt,
    format_help_message,
    format_invalid_txid_message,
    format_invalid_wallet_message,
    format_public_verification_result,
    format_start_message,
    format_verification_result,
    format_verify_prompt,
)
from apps.telegram_bot.keyboards import (
    CB_MENU_BALANCE,
    CB_MENU_HISTORY,
    CB_MENU_VERIFY_TXID,
    build_public_verification_keyboard,
    build_verification_action_keyboard,
    get_back_to_menu_keyboard,
    get_balance_result_keyboard,
    get_check_balance_prompt_keyboard,
    get_invalid_input_keyboard,
    get_more_info_keyboard,
    get_verify_prompt_keyboard,
    get_welcome_inline_keyboard,
)
from apps.telegram_bot.main import build_bot
from guardian.blockchain.balance import BalanceResult
from guardian.core.config import Settings
from guardian.domain.constants import WATCH_RECEIVING_WALLET
from guardian.security.balance_quota import DailyBalanceQuotaService
from guardian.security.callback_service import CallbackTokenService
from guardian.storage.models import (
    Base,
    DailyBalanceQuota,
    TelegramUserRole,
)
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
PUBLIC_USER_ID = 987654321
SAMPLE_TX = "0xf09da9b69d565122a9e2b5ede07d00dacbb837f6fddb5fc6e01e70c2765f9a4b"
VALID_ADDRESS_A = "0x7e59e1fb5cb8C809227C65D546ec0881E3e2d2B5"
VALID_ADDRESS_B = "0xeAA6C7292eD954CA9Dd72E769568D057B0525c9A"
HARDCODED_LEAK_ADDRESS = "0x2222222222222222222222222222222222222222"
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


def _get_test_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=OWNER_ID,
        PUBLIC_ACCESS_ENABLED=True,
        PUBLIC_RATE_LIMIT_COUNT=100,
    )


def _create_message_update(update_id: int, user_id: int, text: str) -> Update:
    msg = Message(
        message_id=update_id,
        date=datetime.now(UTC),
        chat=Chat(id=user_id, type="private"),
        from_user=User(id=user_id, is_bot=False, first_name="Tester", username="tester"),
        text=text,
    )
    return Update(update_id=update_id, message=msg)


def _create_callback_update(update_id: int, user_id: int, data: str) -> Update:
    msg = Message(
        message_id=update_id + 5000,
        date=datetime.now(UTC),
        chat=Chat(id=user_id, type="private"),
        from_user=User(id=user_id, is_bot=False, first_name="Tester", username="tester"),
        text="Previous message context",
    )
    cb = CallbackQuery(
        id=f"cb_{update_id}",
        from_user=User(id=user_id, is_bot=False, first_name="Tester", username="tester"),
        message=msg,
        data=data,
        chat_instance=f"ci_{update_id}",
    )
    return Update(update_id=update_id, callback_query=cb)


# =============================================================================
# CRITERION 1: Public users never receive hardcoded owner wallet addresses
# =============================================================================
def test_criterion_1_no_hardcoded_wallet_exposure_in_public_ui():
    """Verify that the previously leaked wallet or any real wallet address
    never appears in public messages.
    """
    # 1. Start message for public user
    start_msg = format_start_message(user_id=PUBLIC_USER_ID, role=TelegramUserRole.PUBLIC)
    assert HARDCODED_LEAK_ADDRESS.lower() not in start_msg.lower()
    assert "Watch-Only" not in start_msg
    assert "OWNER" not in start_msg

    # 2. Check balance prompt
    bal_prompt = format_check_balance_prompt()
    assert HARDCODED_LEAK_ADDRESS.lower() not in bal_prompt.lower()
    assert "0x" in bal_prompt or "BSC wallet address" in bal_prompt

    # 3. Verify prompt
    v_prompt = format_verify_prompt()
    assert HARDCODED_LEAK_ADDRESS.lower() not in v_prompt.lower()

    # 4. Help message for public user
    help_msg = format_help_message(role=TelegramUserRole.PUBLIC)
    assert HARDCODED_LEAK_ADDRESS.lower() not in help_msg.lower()
    assert "System Administration:" not in help_msg
    assert "Invoices & Settlement:" not in help_msg

    # 5. Invalid input messages
    inv_w = format_invalid_wallet_message()
    inv_tx = format_invalid_txid_message()
    assert HARDCODED_LEAK_ADDRESS.lower() not in inv_w.lower()
    assert HARDCODED_LEAK_ADDRESS.lower() not in inv_tx.lower()

    # 6. Global constant default is non-real zero placeholder
    assert WATCH_RECEIVING_WALLET == "0x0000000000000000000000000000000000000000"


# =============================================================================
# CRITERION 2: Check Balance requests an address before displaying any balance
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_2_check_balance_is_input_first(db_engine):
    """When Check Balance is tapped, bot prompts for address and queries zero RPCs."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    mock_balance = AsyncMock()
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # Tap Check Balance callback
    u = _create_callback_update(update_id=101, user_id=PUBLIC_USER_ID, data=CB_MENU_BALANCE)
    await dp.feed_update(bot, u)

    # 0 RPC balance calls should have been made
    mock_balance.get_wallet_usdt_balance.assert_not_awaited()

    # Response must prompt for address with Cancel button
    all_texts = [getattr(r, "text", "") for r in session.requests if getattr(r, "text", None)]
    assert any("CHECK USDT BALANCE" in t for t in all_texts)
    assert any("Send a BSC wallet address" in t for t in all_texts)


# =============================================================================
# CRITERION 3: Each balance result corresponds to the submitted address
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_3_balance_corresponds_to_submitted_address(db_engine):
    """Submitting address X returns balance for address X, not owner or default."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    mock_balance = AsyncMock()
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        wallet_address=VALID_ADDRESS_A,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("88.50"),
        raw_amount="88500000000000000000",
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

    # 1. Enter waiting_for_address state
    u1 = _create_callback_update(update_id=201, user_id=PUBLIC_USER_ID, data=CB_MENU_BALANCE)
    await dp.feed_update(bot, u1)

    # 2. Submit VALID_ADDRESS_A
    u2 = _create_message_update(update_id=202, user_id=PUBLIC_USER_ID, text=VALID_ADDRESS_A)
    await dp.feed_update(bot, u2)

    # Balance service must be called with submitted address
    mock_balance.get_wallet_usdt_balance.assert_awaited_with(VALID_ADDRESS_A)

    # Output text must contain submitted address and accurate balance
    all_texts = [getattr(r, "text", "") for r in session.requests if getattr(r, "text", None)]
    match = [t for t in all_texts if "88.50 USDT" in t]
    assert len(match) >= 1
    assert VALID_ADDRESS_A[:6] in match[0]
    assert VALID_ADDRESS_A[-4:] in match[0]
    assert HARDCODED_LEAK_ADDRESS not in match[0]


# =============================================================================
# CRITERION 4: Invalid inputs trigger zero RPC calls
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_4_invalid_inputs_trigger_zero_rpc_calls(db_engine):
    """Submitting garbage text to balance or verify states triggers 0 RPC calls."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    mock_balance = AsyncMock()
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # A. Check balance with invalid address
    await dp.feed_update(
        bot,
        _create_callback_update(update_id=301, user_id=PUBLIC_USER_ID, data=CB_MENU_BALANCE),
    )
    await dp.feed_update(
        bot,
        _create_message_update(
            update_id=302, user_id=PUBLIC_USER_ID, text="not_a_valid_eth_address"
        ),
    )
    mock_balance.get_wallet_usdt_balance.assert_not_awaited()

    # B. Verify TXID with invalid hash
    await dp.feed_update(
        bot,
        _create_callback_update(update_id=303, user_id=PUBLIC_USER_ID, data=CB_MENU_VERIFY_TXID),
    )
    await dp.feed_update(
        bot,
        _create_message_update(update_id=304, user_id=PUBLIC_USER_ID, text="short_invalid_hash"),
    )
    mock_finality.verify_finality.assert_not_awaited()


# =============================================================================
# CRITERION 5: Balance lookups are capped at 10 successful checks/user/UTC day
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_5_daily_balance_quota_capped_at_10(db_engine):
    """User can perform 10 successful balance lookups; 11th is rejected with quota message."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    mock_balance = AsyncMock()
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        wallet_address=VALID_ADDRESS_A,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("10.00"),
        raw_amount="10000000000000000000",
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

    # Run 10 successful balance queries
    for i in range(1, 11):
        # Trigger prompt
        await dp.feed_update(
            bot,
            _create_callback_update(
                update_id=400 + (i * 2), user_id=PUBLIC_USER_ID, data=CB_MENU_BALANCE
            ),
        )
        # Send valid address
        await dp.feed_update(
            bot,
            _create_message_update(
                update_id=401 + (i * 2), user_id=PUBLIC_USER_ID, text=VALID_ADDRESS_A
            ),
        )

    assert mock_balance.get_wallet_usdt_balance.await_count == 10

    # 11th attempt
    session.requests.clear()
    await dp.feed_update(
        bot,
        _create_callback_update(update_id=450, user_id=PUBLIC_USER_ID, data=CB_MENU_BALANCE),
    )
    await dp.feed_update(
        bot,
        _create_message_update(update_id=451, user_id=PUBLIC_USER_ID, text=VALID_ADDRESS_A),
    )

    # 11th lookup should NOT execute RPC
    assert mock_balance.get_wallet_usdt_balance.await_count == 10

    # Must display daily limit reached
    all_texts = [getattr(r, "text", "") for r in session.requests if getattr(r, "text", None)]
    assert any("Daily balance limit reached (10/10)" in t for t in all_texts)
    assert any("00:00 UTC" in t for t in all_texts)


# =============================================================================
# CRITERION 6: Failed checks do not consume successful-check quota
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_6_failed_checks_do_not_consume_quota(db_engine):
    """If RPC fails or balance is INCONSISTENT, the quota reservation is safely released."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    mock_balance = AsyncMock()
    # Simulate RPC failure/inconsistency
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        wallet_address=VALID_ADDRESS_A,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("0.00"),
        raw_amount="0",
        block_number=0,
        status="INCONSISTENT",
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

    # Perform failed balance check
    await dp.feed_update(
        bot,
        _create_callback_update(update_id=501, user_id=PUBLIC_USER_ID, data=CB_MENU_BALANCE),
    )
    await dp.feed_update(
        bot,
        _create_message_update(update_id=502, user_id=PUBLIC_USER_ID, text=VALID_ADDRESS_A),
    )

    # Check database: successful count must remain 0
    async with session_maker() as db_sess:
        today = datetime.now(UTC).date()
        quota = await db_sess.scalar(
            select(DailyBalanceQuota).where(
                DailyBalanceQuota.user_id == PUBLIC_USER_ID,
                DailyBalanceQuota.lookup_date == today,
            )
        )
        assert quota is None or quota.successful_lookups == 0


# =============================================================================
# CRITERION 7: Concurrent requests cannot bypass quota
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_7_concurrency_lock_prevents_quota_bypass(db_engine):
    """Atomic reservations under high concurrency prevent exceeding the 10 daily limit."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async def _try_lookup(worker_id: int) -> bool:
        async with session_maker() as sess:
            service = DailyBalanceQuotaService(sess)
            allowed, resid, rem, err = await service.check_and_reserve(PUBLIC_USER_ID)
            if not allowed or resid is None:
                return False
            # Simulate processing delay
            await asyncio.sleep(0.01)
            # Finalize consumption
            await service.finalize_consumption(resid)
            return True

    # Launch 20 concurrent requests
    results = await asyncio.gather(*[_try_lookup(i) for i in range(20)])
    successful_count = sum(1 for r in results if r is True)
    assert successful_count == 10, f"Expected exactly 10 successes, got {successful_count}"

    # Verify database state
    async with session_maker() as sess:
        today = datetime.now(UTC).date()
        quota = await sess.scalar(
            select(DailyBalanceQuota).where(
                DailyBalanceQuota.user_id == PUBLIC_USER_ID,
                DailyBalanceQuota.lookup_date == today,
            )
        )
        assert quota is not None
        assert quota.successful_lookups == 10


# =============================================================================
# CRITERION 8: Quota survives application restarts and resets correctly at UTC midnight
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_8_quota_persistence_and_utc_midnight_reset(db_engine):
    """Quota stored in DB survives new service instances and resets cleanly on next UTC day."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    today = datetime.now(UTC).date()
    yesterday = today - timedelta(days=1)

    # 1. Simulate quota used yesterday
    async with session_maker() as sess:
        quota_yesterday = DailyBalanceQuota(
            user_id=PUBLIC_USER_ID,
            lookup_date=yesterday,
            successful_lookups=10,
        )
        sess.add(quota_yesterday)
        await sess.commit()

    # 2. Simulate fresh service instance today (application restart)
    async with session_maker() as sess:
        service = DailyBalanceQuotaService(sess)
        remaining = await service.get_remaining_allowance(PUBLIC_USER_ID)
        # Should have full 10 checks available for today!
        assert remaining == 10

        allowed, resid, rem, err = await service.check_and_reserve(PUBLIC_USER_ID)
        assert allowed is True
        assert resid is not None
        await service.finalize_consumption(resid)

        # Remaining is now 9
        rem_after = await service.get_remaining_allowance(PUBLIC_USER_ID)
        assert rem_after == 9


# =============================================================================
# CRITERION 9: TXID verification remains functional and independent
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_9_txid_verification_independent_and_functional(db_engine):
    """TXID verification runs full finality check and does NOT consume balance quota."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    t_match = DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address="0x55d398326f99059fF775485246999027B3197955",
        log_index=1,
        from_address=VALID_ADDRESS_A,
        to_address=VALID_ADDRESS_B,
        amount_usdt=Decimal("500.00"),
        raw_amount="500000000000000000000",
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
        unapproved_transfers_count=0,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=20,
        required_confirmations=15,
        evidence_digest="test-digest",
    )
    mock_finality = AsyncMock()
    mock_finality.verify_and_finalize.return_value = FinalizedVerificationResult(
        verification_result=v_res, finality_evidence=f_evi
    )
    mock_balance = AsyncMock()

    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # 1. Tap Verify USDT
    await dp.feed_update(
        bot,
        _create_callback_update(update_id=601, user_id=PUBLIC_USER_ID, data=CB_MENU_VERIFY_TXID),
    )
    # 2. Send TXID
    await dp.feed_update(
        bot,
        _create_message_update(update_id=602, user_id=PUBLIC_USER_ID, text=SAMPLE_TX),
    )

    mock_finality.verify_and_finalize.assert_awaited()
    all_texts = [getattr(r, "text", "") for r in session.requests if getattr(r, "text", None)]
    assert any("GENUINE USDT" in t for t in all_texts)
    assert any("500.00 USDT" in t for t in all_texts)

    # Balance quota remains 0 used
    async with session_maker() as sess:
        service = DailyBalanceQuotaService(sess)
        remaining = await service.get_remaining_allowance(PUBLIC_USER_ID)
        assert remaining == 10


# =============================================================================
# CRITERION 10: Inline keyboard callbacks <= 64 bytes
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_10_all_callback_data_within_64_bytes(db_engine):
    """Every button callback across all keyboards is <= 64 bytes in UTF-8."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    async with session_maker() as sess:
        token_service = CallbackTokenService(sess)

        keyboards = [
            get_welcome_inline_keyboard(),
            get_back_to_menu_keyboard(),
            get_verify_prompt_keyboard(),
            get_check_balance_prompt_keyboard(),
            get_balance_result_keyboard(),
            get_invalid_input_keyboard(),
            build_public_verification_keyboard("test_token_123"),
            get_more_info_keyboard("test_token_123"),
            await build_verification_action_keyboard(
                tx_hash=SAMPLE_TX,
                sender=VALID_ADDRESS_A,
                receiver=VALID_ADDRESS_B,
                user_id=PUBLIC_USER_ID,
                token_service=token_service,
            ),
        ]

        for kb in keyboards:
            for row in kb.inline_keyboard:
                for btn in row:
                    if btn.callback_data is not None:
                        encoded = btn.callback_data.encode("utf-8")
                        assert len(encoded) <= 64, (
                            f"Button '{btn.text}' callback_data '{btn.callback_data}' "
                            f"exceeds 64 bytes: {len(encoded)} bytes"
                        )


# =============================================================================
# CRITERION 11: Public users cannot access private payment history or admin ops
# =============================================================================
@pytest.mark.asyncio
async def test_criterion_11_public_users_cannot_access_private_features(db_engine):
    """Commands /history, /pending, /report, /invoice, /allocate, /health are blocked
    for public users.
    """
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = _get_test_settings()

    mock_balance = AsyncMock()
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    restricted_commands = [
        "/history",
        "/pending",
        "/report",
        "/invoice 100",
        "/allocate test",
        "/health",
    ]

    for i, cmd in enumerate(restricted_commands):
        session.requests.clear()
        u = _create_message_update(update_id=700 + i, user_id=PUBLIC_USER_ID, text=cmd)
        await dp.feed_update(bot, u)
        all_texts = [getattr(r, "text", "") for r in session.requests if hasattr(r, "text")]
        # Must return Permission Denied or Access Denied
        assert any("Permission Denied" in t or "Access Denied" in t for t in all_texts), (
            f"Command {cmd} was not blocked for public user"
        )

    # Also test callback CB_MENU_HISTORY
    session.requests.clear()
    u_cb = _create_callback_update(update_id=750, user_id=PUBLIC_USER_ID, data=CB_MENU_HISTORY)
    await dp.feed_update(bot, u_cb)
    answers = [r for r in session.requests if isinstance(r, AnswerCallbackQuery)]
    assert any("Access Denied" in (getattr(a, "text", "") or "") for a in answers)


# =============================================================================
# CRITERION 12: Telegram HTML messages escape user-controlled content correctly
# =============================================================================
def test_criterion_12_html_escaping_on_all_user_inputs():
    """Malicious HTML injection payloads in inputs or addresses are strictly escaped."""
    xss_payload = "<script>alert('xss')</script><b>injection</b>&\"'"

    # 1. Invalid wallet message with xss
    inv_w = format_invalid_wallet_message(xss_payload)
    assert "<script>" not in inv_w
    assert html.escape(xss_payload) in inv_w or html.escape(xss_payload[:30]) in inv_w

    # 2. Invalid txid message with xss
    inv_tx = format_invalid_txid_message(xss_payload)
    assert "<script>" not in inv_tx
    assert html.escape(xss_payload) in inv_tx or html.escape(xss_payload[:30]) in inv_tx

    # 3. Balance message with malicious wallet string
    bal = BalanceResult(
        wallet_address=xss_payload,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("50.00"),
        raw_amount="50000000000000000000",
        block_number=127600000,
        status="CONSISTENT",
        observed_at=datetime.now(UTC),
    )
    bal_msg = format_balance_message(xss_payload, bal)
    assert "<script>" not in bal_msg
    assert "alert" not in bal_msg or html.escape(xss_payload) in bal_msg


# =============================================================================
# CRITERION 13: RPC failures never produce false VERIFIED balances
# =============================================================================
def test_criterion_13_rpc_failures_never_produce_verified_balances():
    """When RPC status is INCONSISTENT or unavailable, output must never display Verified."""
    # INCONSISTENT status
    bal_inconsistent = BalanceResult(
        wallet_address=VALID_ADDRESS_A,
        token_contract="0x55d398326f99059fF775485246999027B3197955",
        balance_usdt=Decimal("0.00"),
        raw_amount="0",
        block_number=0,
        status="INCONSISTENT",
        observed_at=datetime.now(UTC),
    )
    msg1 = format_balance_message(VALID_ADDRESS_A, bal_inconsistent)
    assert "Status:</b> <b>Verified" not in msg1
    assert "Unverifiable" in msg1 or "could not be verified" in msg1

    # Empty balance (e.g. timeout / RPC down)
    msg2 = format_balance_message(VALID_ADDRESS_A, None)
    assert "Status:</b> <b>Verified" not in msg2
    assert "Unverifiable" in msg2 or "could not be verified" in msg2


# =============================================================================
# CRITERION 14: Previous successful blockchain-verification regressions remain passing
# =============================================================================
def test_criterion_14_blockchain_verification_model_integrity():
    """Verify BEP-126 finality and dual-RPC evidence structure remain unweakened."""
    t_match = DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address="0x55d398326f99059fF775485246999027B3197955",
        log_index=1,
        from_address=VALID_ADDRESS_A,
        to_address=VALID_ADDRESS_B,
        amount_usdt=Decimal("100.00"),
        raw_amount="100000000000000000000",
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
        confirmations=20,
        required_confirmations=15,
        evidence_digest="test-digest-sha256",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    # Detailed formatter (owner/admin view)
    owner_fmt = format_verification_result(res)
    assert "FINALIZED" in owner_fmt
    assert "100.00 USDT" in owner_fmt
    assert "Dual-RPC Consensus" in owner_fmt
    assert "v2.0.0-bep126" in owner_fmt

    # Public formatter (minimal view)
    pub_fmt = format_public_verification_result(res)
    assert "GENUINE USDT" in pub_fmt
    assert "100.00 USDT" in pub_fmt
    assert "Finalized" in pub_fmt
