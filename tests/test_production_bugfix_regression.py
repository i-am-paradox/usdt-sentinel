"""Regression tests for production bugfix: TelegramBadRequest edit conflict & wrong-network handling."""

from decimal import Decimal
from unittest.mock import AsyncMock, patch

import pytest
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import InlineKeyboardMarkup, Message
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.telegram_bot.handlers.verification import _handle_tx_verification, safe_edit_text
from guardian.domain.networks import SupportedNetwork
from guardian.storage.models import Base, TelegramUserRole
from guardian.verification.finality import (
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
)
from guardian.verification.models import DecisionStatus, DecodedTransfer, ReasonCode, VerificationResult
from sqlalchemy.ext.asyncio import create_async_engine

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"


@pytest.fixture
async def db_engine():
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()

SAMPLE_BSC_TX = "0xf190e810e5e038e330bac2a370435a0f44f2f0ecdf1ddf37efeb55e963cb9e42"
FOREIGN_TX = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def build_finalized_genuine_result() -> FinalizedVerificationResult:
    transfer = DecodedTransfer(
        contract_address="0x55d398326f99059fF775485246999027B3197955",
        from_address="0xC36f34a538418fBe44588488c9269c40492703D3",
        to_address="0x934661d6F28EB374B2caF4A11f5D31cD49f01aa8",
        raw_amount=100000000000000000000,
        amount_usdt=Decimal("100"),
        log_index=1,
        transaction_hash=SAMPLE_BSC_TX,
        block_number=116447157,
        block_hash="0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    v_res = VerificationResult(
        decision_status=DecisionStatus.GENUINE_TRANSFER_FINALIZED,
        reason_code=ReasonCode.GENUINE_TRANSFER_FINALIZED,
        chain_id=56,
        transaction_hash=SAMPLE_BSC_TX,
        block_number=116447157,
        amount_usdt=Decimal("100"),
        sender="0xC36f34a538418fBe44588488c9269c40492703D3",
        receiver="0x934661d6F28EB374B2caF4A11f5D31cD49f01aa8",
        matching_transfers=[transfer],
        all_transfers=[transfer],
        transaction_status=1,
        rpc_agreement=True,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=11000000,
        required_confirmations=15,
        provider_evidence={},
        evidence_digest="digest",
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)


@pytest.mark.asyncio
async def test_safe_edit_text_suppresses_message_not_modified():
    mock_msg = AsyncMock(spec=Message)
    # Simulate Telegram throwing 400 Bad Request: message is not modified
    mock_msg.edit_text.side_effect = TelegramBadRequest(
        method="editMessageText",
        message="Bad Request: message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message",
    )

    # Should not raise exception
    res = await safe_edit_text(mock_msg, "identical text")
    assert res is mock_msg


@pytest.mark.asyncio
async def test_handle_tx_verification_succeeds_when_telegram_message_is_not_modified(db_engine):
    """Verify that when Telegram rejects redundant edit_text with message is not modified,

    the verification pipeline DOES NOT abort with provider error and instead returns GENUINE.
    """
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        mock_msg = AsyncMock(spec=Message)
        status_msg = AsyncMock(spec=Message)

        # status_msg.edit_text will raise message is not modified on initial edit
        status_msg.edit_text.side_effect = TelegramBadRequest(
            method="editMessageText",
            message="Bad Request: message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message",
        )

        mock_finality = AsyncMock()
        mock_finality.verify_and_finalize.return_value = build_finalized_genuine_result()

        await _handle_tx_verification(
            message=mock_msg,
            clean_tx=SAMPLE_BSC_TX,
            finality_engine=mock_finality,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            user_id=12345678,
            target_network=SupportedNetwork.BSC,
            status_msg=status_msg,
        )

        # Crucial: Finality engine MUST have been called despite the Telegram edit issue!
        mock_finality.verify_and_finalize.assert_called_once()


@pytest.mark.asyncio
async def test_wrong_network_txid_returns_not_found_with_switch_keyboard(db_engine):
    """When a TXID is verified on a network where receipt is unavailable,

    it should present format_tx_not_found_message and the network switching keyboard.
    """
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with session_maker() as session:
        mock_msg = AsyncMock(spec=Message)
        status_msg = AsyncMock(spec=Message)

        # Setup mock result where both providers returned no receipt
        v_res = VerificationResult(
            decision_status=DecisionStatus.PENDING,
            reason_code=ReasonCode.RECEIPT_UNAVAILABLE,
            chain_id=56,
            transaction_hash=FOREIGN_TX,
            rpc_agreement=True,
            evidence={"receipt_found": False},
        )
        f_evi = FinalizedEvidence(
            verification_status=FinalityStatus.UNVERIFIABLE,
            provider_evidence={},
            evidence_digest="digest",
        )
        mock_final_res = FinalizedVerificationResult(
            verification_result=v_res, finality_evidence=f_evi
        )

        mock_finality = AsyncMock()
        mock_finality.verify_and_finalize.return_value = mock_final_res

        captured_edits = []

        async def capture_edit(*args, **kwargs):
            captured_edits.append((args, kwargs))
            return status_msg

        status_msg.edit_text = AsyncMock(side_effect=capture_edit)

        await _handle_tx_verification(
            message=mock_msg,
            clean_tx=FOREIGN_TX,
            finality_engine=mock_finality,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            user_id=12345678,
            target_network=SupportedNetwork.BSC,
            status_msg=status_msg,
        )

        # Verify that safe_edit_text edited the status message to NOT FOUND
        assert len(captured_edits) >= 1
        last_call_kwargs = captured_edits[-1][1]
        text = last_call_kwargs.get("text", "")
        reply_markup = last_call_kwargs.get("reply_markup")

        assert "TRANSACTION NOT FOUND" in text
        assert "BNB Smart Chain" in text
        assert reply_markup is not None
        assert isinstance(reply_markup, InlineKeyboardMarkup)
