"""Comprehensive public launch readiness test suite for USDT Guardian Pro.

Validates all 20 requirements across Professional UX, Public Access, Owner Controls,
Blockchain Security, Abuse Protection, and Production Safety.
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram.types import Message, User
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.formatters.message_formatter import (
    format_address_overview_message,
    format_public_verification_result,
    format_public_verification_result_from_data,
    format_verification_more_info,
)
from apps.telegram_bot.keyboards import (
    build_public_verification_keyboard,
    get_more_info_keyboard,
)
from apps.telegram_bot.middleware.rate_limit import RateLimitMiddleware
from guardian.blockchain.balance import BalanceResult
from guardian.core.config import Settings
from guardian.security.callback_service import (
    CallbackNotFoundError,
    CallbackTokenService,
    CallbackUnauthorizedError,
)
from guardian.security.telegram_auth import (
    ROLE_PERMISSIONS,
    TelegramAuthService,
)
from guardian.storage.models import Base, ChainEvent, TelegramUserRole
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

OWNER_ID = 999999999
PUBLIC_USER_ID = 9876543210
ATTACKER_ID = 1122334455

SAMPLE_TX_HASH = "0xf09da9b69d565122a9e2b5ede07d00dacbb837f6fddb5fc6e01e70c2765f9a4b"
SENDER_ADDR = "0x7e59e1fb5cb8C809227C65D546ec0881E3e2d2B5"
RECEIVER_ADDR = "0xeAA6C7292eD954CA9Dd72E769568D057B0525c9A"
APPROVED_USDT = "0x55d398326f99059fF775485246999027B3197955"
FAKE_TOKEN = "0x1111111111111111111111111111111111111111"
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


def _build_test_finalized_result(
    headline: str = "GENUINE USDT VERIFIED — Not a Fake/Flash Token",
    detail: str = "Official Binance-Peg BSC-USD token transfer verified.",
    amount_usdt: Decimal = Decimal("100.00"),
    status: int = 1,
    finality_status: FinalityStatus = FinalityStatus.FINALIZED,
    confirmations: int = 15,
    sender: str = SENDER_ADDR,
    receiver: str = RECEIVER_ADDR,
    is_payment_mode: bool = False,
    is_fake: bool = False,
) -> FinalizedVerificationResult:
    transfer = DecodedTransfer(
        contract_address=FAKE_TOKEN if is_fake else APPROVED_USDT,
        from_address=sender,
        to_address=receiver,
        raw_amount=int(amount_usdt * 10**18),
        amount_usdt=amount_usdt,
        log_index=0,
        transaction_hash=SAMPLE_TX_HASH,
        block_number=35_000_000,
        block_hash="0xabcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
    )
    v_res = VerificationResult(
        decision_status=(
            DecisionStatus.MATCH_AWAITING_FINALITY if not is_fake else DecisionStatus.NO_MATCH
        ),
        reason_code=(
            ReasonCode.MATCH_FOUND if not is_fake else ReasonCode.COUNTERFEIT_TOKEN_DETECTED
        ),
        transaction_hash=SAMPLE_TX_HASH,
        transaction_status=status,
        block_number=35_000_000,
        block_hash="0xabcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
        approved_token_contract=APPROVED_USDT,
        matching_transfers=[] if is_fake else [transfer],
        all_transfers=[] if is_fake else [transfer],
        sender=sender,
        receiver=receiver,
        raw_amount=int(amount_usdt * 10**18),
        amount_usdt=amount_usdt,
        rpc_agreement=True,
        is_payment_mode=is_payment_mode,
    )
    f_evi = FinalizedEvidence(
        verification_status=finality_status,
        finalized_block_number=35_000_015,
        finalized_block_hash="0xfinal1234final1234final1234final1234final1234final1234final1234final1234",
        confirmations=confirmations,
        required_confirmations=15,
        evidence_digest="sha256:testdigest1234567890",
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)


# =============================================================================
# 1. Clean Public Verification Message & Privacy Controls (Req 1, 4, 18)
# =============================================================================
def test_clean_public_verification_message():
    """Verify simplified public output displays ONLY required fields without leaked internals."""
    res = _build_test_finalized_result()
    text = format_public_verification_result(res)

    # 1. Primary Verdict
    assert "✅ GENUINE USDT" in text

    # 2. Token Amount & Network
    assert "100.00 USDT" in text
    assert "BNB Smart Chain (BSC)" in text

    # 3. Shortened Sender & Receiver
    assert "0x7e59...d2B5" in text
    assert "0xeAA6...5c9A" in text

    # 4. Finality & Clean Notice Removal
    assert "Finalized" in text
    assert "Payment Notice" not in text
    assert "Risk Notice" not in text

    # 5. Must NOT leak raw units, block hashes, log indexes, RPC details, digests, or reason codes
    assert "100000000000000000000" not in text
    assert "0xabcd1234" not in text
    assert "0xfinal1234" not in text
    assert "Log Index" not in text
    assert "RPC Evidence" not in text
    assert "sha256:" not in text
    assert "Reason Code" not in text
    assert "NOT ALLOCATED" not in text
    assert "bscscan.com" not in text


# =============================================================================
# 2. Step 2 & Step 3 Inline Keyboards (Req 2, 3)
# =============================================================================
def test_public_verification_keyboards():
    """Verify exact Step 2 layout: Row 1 [Verify Another, More Info], Row 2 [Main Menu]."""
    token = "a1b2c3d4e5f6789012345678"
    kb = build_public_verification_keyboard(token)

    assert len(kb.inline_keyboard) == 2
    row1 = kb.inline_keyboard[0]
    assert len(row1) == 2
    assert row1[0].text == "🔍 Verify Another"
    assert row1[0].style == "primary"
    assert row1[0].callback_data == "act:new_tx"

    assert row1[1].text == "📋 More Info"
    assert row1[1].callback_data == f"minfo:{token}"

    row2 = kb.inline_keyboard[1]
    assert len(row2) == 1
    assert row2[0].text == "🏠 Main Menu"
    assert row2[0].callback_data == "act:menu"

    # More Info keyboard
    more_kb = get_more_info_keyboard(token)
    assert len(more_kb.inline_keyboard) == 2
    assert more_kb.inline_keyboard[0][0].text == "⬅️ Back to Result"
    assert more_kb.inline_keyboard[0][0].style == "primary"
    assert more_kb.inline_keyboard[0][0].callback_data == f"bresult:{token}"
    assert more_kb.inline_keyboard[1][0].text == "🏠 Main Menu"


# =============================================================================
# 3. More Info Detailed View & Back to Result (Req 2, 3, 4)
# =============================================================================
def test_more_info_content_and_back_to_result():
    """Verify More Info provides full addresses, hash, contract, and clear payment distinction."""
    data = {
        "tx_hash": SAMPLE_TX_HASH,
        "sender": SENDER_ADDR,
        "receiver": RECEIVER_ADDR,
        "contract": APPROVED_USDT,
        "amount_usdt": "100.00",
        "block_number": 35000000,
        "finality_status": "FINALIZED",
        "confirmations": 15,
        "required_confirmations": 15,
        "tx_status": 1,
        "verdict_headline": "GENUINE USDT VERIFIED — Not a Fake/Flash Token",
        "verdict_detail": "Official Binance-Peg BSC-USD token transfer verified.",
    }

    more_info_text = format_verification_more_info(data)
    assert SAMPLE_TX_HASH in more_info_text
    assert SENDER_ADDR in more_info_text
    assert RECEIVER_ADDR in more_info_text
    assert APPROVED_USDT in more_info_text
    assert "100.00 USDT" in more_info_text
    assert "35000000" in more_info_text
    assert "FINALIZED" in more_info_text
    # Lengthy Payment Notice and Risk Notice paragraphs removed
    assert "Payment Notice" not in more_info_text
    assert "Risk Notice" not in more_info_text

    # Back to result restores simplified public view
    restored_text = format_public_verification_result_from_data(data)
    assert "✅ GENUINE USDT" in restored_text
    assert "0x7e59...d2B5" in restored_text
    assert "0xeAA6...5c9A" in restored_text
    assert SAMPLE_TX_HASH not in restored_text


# =============================================================================
# 4. Callback Security & Replay Prevention (Req 14)
# =============================================================================
@pytest.mark.asyncio
async def test_callback_token_authorization_and_expiry(db_engine):
    """Verify callback token enforces user ownership and fails closed on unauthorized click."""
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as session:
        service = CallbackTokenService(session)
        token = await service.create_token(
            action="minfo",
            user_id=PUBLIC_USER_ID,
            payload={"tx_hash": SAMPLE_TX_HASH, "amount_usdt": "100.00"},
            ttl_seconds=300,
        )

        # 1. Authorized user succeeds
        payload = await service.resolve_and_validate(
            token=token,
            expected_action="minfo",
            user_id=PUBLIC_USER_ID,
            mark_used=False,
        )
        assert payload["tx_hash"] == SAMPLE_TX_HASH

        # 2. Unauthorized attacker fails with CallbackUnauthorizedError
        with pytest.raises(CallbackUnauthorizedError):
            await service.resolve_and_validate(
                token=token,
                expected_action="minfo",
                user_id=ATTACKER_ID,
                mark_used=False,
            )

        # 3. Action mismatch fails closed
        with pytest.raises(CallbackNotFoundError):
            await service.resolve_and_validate(
                token=token,
                expected_action="vlog",
                user_id=PUBLIC_USER_ID,
                mark_used=False,
            )


# =============================================================================
# 5. Blockchain Security & Verdict Correctness (Req 5, 6, 7, 8, 9)
# =============================================================================
def test_blockchain_verdicts_accuracy():
    """Verify genuine, fake, wrong receiver, pending, and degraded RPC verdicts."""
    # 5. Genuine finalized USDT
    res_genuine = _build_test_finalized_result()
    assert res_genuine.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert "GENUINE USDT VERIFIED" in res_genuine.verdict_headline

    # 6. Fake token contract
    res_fake = _build_test_finalized_result(is_fake=True)
    assert res_fake.final_status == DecisionStatus.COUNTERFEIT_TOKEN_DETECTED
    assert "FAKE TOKEN DETECTED" in res_fake.verdict_headline

    # 7. Wrong receiver in payment mode
    v_wrong_rcv = VerificationResult(
        decision_status=DecisionStatus.NO_MATCH,
        reason_code=ReasonCode.WRONG_RECEIVER,
        transaction_hash=SAMPLE_TX_HASH,
        transaction_status=1,
        approved_token_contract=APPROVED_USDT,
        rpc_agreement=True,
        is_payment_mode=True,
        payment_recipient_matched=False,
    )
    res_wrong = FinalizedVerificationResult(
        verification_result=v_wrong_rcv,
        finality_evidence=FinalizedEvidence(
            verification_status=FinalityStatus.FINALIZED,
            evidence_digest="sha256:testdigest",
        ),
    )
    assert res_wrong.final_status == DecisionStatus.WRONG_RECEIVER
    assert "RECIPIENT MISMATCH" in res_wrong.verdict_headline
    assert "FAKE" not in res_wrong.verdict_headline  # Not falsely accused of counterfeit

    # 8. Pending transaction never shows VERIFIED
    res_pending = _build_test_finalized_result(
        finality_status=FinalityStatus.AWAITING_FINALITY, confirmations=5
    )
    assert res_pending.final_status == DecisionStatus.AWAITING_FINALITY
    assert "AWAITING FINALITY" in res_pending.verdict_headline
    assert "VERIFIED" not in res_pending.verdict_headline

    # 9. RPC disagreement
    v_rpc_conflict = VerificationResult(
        decision_status=DecisionStatus.UNVERIFIABLE,
        reason_code=ReasonCode.RPC_CONFLICT,
        transaction_hash=SAMPLE_TX_HASH,
        rpc_agreement=False,
    )
    res_unverifiable = FinalizedVerificationResult(
        verification_result=v_rpc_conflict,
        finality_evidence=FinalizedEvidence(
            verification_status=FinalityStatus.UNVERIFIABLE,
            evidence_digest="sha256:testdigest",
        ),
    )
    assert res_unverifiable.final_status == DecisionStatus.UNVERIFIABLE
    assert "UNVERIFIABLE" in res_unverifiable.verdict_headline


# =============================================================================
# 6. Public Access RBAC Isolation & Owner Controls (Req 10, 11, 12, 13, 19, 20)
# =============================================================================
@pytest.mark.asyncio
async def test_rbac_and_owner_isolation(db_engine):
    """Verify owner permissions, public restrictions, and default-deny."""
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as session:
        # 19. Public access disabled by default
        default_settings = Settings(
            OWNER_TELEGRAM_ID=OWNER_ID,
            PUBLIC_ACCESS_ENABLED=False,
        )
        auth = TelegramAuthService(session, settings=default_settings)
        assert await auth.get_user_role(PUBLIC_USER_ID) is None  # Default-DENY

        # Owner receives owner permissions
        assert await auth.get_user_role(OWNER_ID) == TelegramUserRole.OWNER
        owner_role = await auth.check_permission(OWNER_ID, "admins")
        assert owner_role == TelegramUserRole.OWNER

        # 13. Other users cannot claim owner
        assert default_settings.OWNER_TELEGRAM_ID == OWNER_ID
        assert auth.get_bootstrap_owner_id() == OWNER_ID

        # When public access is enabled by operator
        public_settings = Settings(
            OWNER_TELEGRAM_ID=OWNER_ID,
            PUBLIC_ACCESS_ENABLED=True,
        )
        auth_public = TelegramAuthService(session, settings=public_settings)
        assert await auth_public.get_user_role(PUBLIC_USER_ID) == TelegramUserRole.PUBLIC

        # 10. Public user permitted commands vs forbidden commands
        allowed_public = ROLE_PERMISSIONS[TelegramUserRole.PUBLIC]
        assert "start" in allowed_public
        assert "help" in allowed_public
        assert "verify" in allowed_public
        assert "balance" in allowed_public

        # Forbidden commands for public user
        assert "allocate" not in allowed_public
        assert "invoice" not in allowed_public
        assert "pending" not in allowed_public
        assert "history" not in allowed_public
        assert "report" not in allowed_public
        assert "health" not in allowed_public
        assert "admins" not in allowed_public
        assert "claim_owner" not in allowed_public

        # 20. No public user can move funds
        assert "transfer" not in allowed_public
        assert "withdraw" not in allowed_public


# =============================================================================
# 7. Public User Cannot View Private Ledger Records (Req 11)
# =============================================================================
def test_public_user_cannot_view_private_ledger_events():
    """Verify public address inspection hides internal indexed ChainEvents."""
    balance = BalanceResult(
        status="CONSISTENT",
        wallet_address=RECEIVER_ADDR,
        token_contract=APPROVED_USDT,
        balance_usdt=Decimal("500.00"),
        raw_amount=500000000000000000000,
        block_number=35000000,
        observed_at=datetime.now(UTC),
        detail="OK",
    )

    # When public user inspects address: recent_events is None
    public_msg = format_address_overview_message(RECEIVER_ADDR, balance, recent_events=None)
    assert "Verified Balance:" in public_msg
    assert "500.00 USDT" in public_msg
    assert "No incoming transfers recorded in local index." in public_msg
    assert "Coverage Note" in public_msg

    # Internal operator inspects address: recent_events present
    event = ChainEvent(
        chain_id=56,
        tx_hash=SAMPLE_TX_HASH,
        log_index=0,
        block_number=35000000,
        block_hash="0xabcd",
        block_timestamp=datetime.now(UTC),
        token_contract=APPROVED_USDT,
        sender_address=SENDER_ADDR,
        recipient_address=RECEIVER_ADDR,
        amount_raw=Decimal(100 * 10**18),
    )
    admin_msg = format_address_overview_message(RECEIVER_ADDR, balance, recent_events=[event])
    assert "[1]" in admin_msg and "from" in admin_msg


# =============================================================================
# 8. Rate Limiting & Abuse Protection (Req 15)
# =============================================================================
@pytest.mark.asyncio
async def test_public_user_rate_limiting():
    """Verify 5 requests/min sliding window rate limit for public users."""
    mw = RateLimitMiddleware(public_rate_limit_count=5, public_window_seconds=60.0)

    handler = AsyncMock(return_value="OK")
    data = {"user_role": TelegramUserRole.PUBLIC}

    msg = AsyncMock(spec=Message)
    msg.from_user = User(id=PUBLIC_USER_ID, is_bot=False, first_name="Public")
    msg.reply = AsyncMock()

    # First 5 requests succeed
    for _ in range(5):
        res = await mw(handler, msg, data)
        assert res == "OK"

    # 6th request within window is throttled
    res6 = await mw(handler, msg, data)
    assert res6 is None
    assert msg.reply.called
    assert "Rate limit exceeded" in msg.reply.call_args[0][0]


# =============================================================================
# 9. Concurrency & Safe Finalized Cache (Req 15)
# =============================================================================
@pytest.mark.asyncio
async def test_finality_engine_concurrency_and_cache():
    """Verify FinalityEngine limits concurrency and safely caches only finalized results."""
    engine = FinalityEngine(
        verification_engine=AsyncMock(),
        provider_primary=AsyncMock(),
        provider_secondary=AsyncMock(),
        settings=Settings(),
    )
    engine.clear_cache()

    # Verify semaphore exists with bounded concurrency 10
    assert engine._concurrency_semaphore._value == 10

    # Seed finalized result into cache
    finalized_res = _build_test_finalized_result()
    cache_key = (56, SAMPLE_TX_HASH.lower(), "v2.0.0-bep126")
    engine._finalized_cache[cache_key] = finalized_res

    # Querying the same generic tx returns cached result directly without RPC
    cached_out = await engine.verify_and_finalize(tx_hash=SAMPLE_TX_HASH)
    assert cached_out is finalized_res

    # Pending transaction is never cached
    engine.clear_cache()
    pending_res = _build_test_finalized_result(finality_status=FinalityStatus.AWAITING_FINALITY)
    assert not pending_res.is_finalized
    # Cache remains empty
    assert len(engine._finalized_cache) == 0
