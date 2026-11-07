"""Regression and invariant tests for authoritative verdict consistency.

Verifies that preliminary Phase 3 matching states (MATCH_AWAITING_FINALITY)
are strictly separated from Phase 4 final decisions, preventing contradictory
verdicts, reason codes, finality states, and headline banners.
"""

from decimal import Decimal

from apps.telegram_bot.formatters.message_formatter import (
    format_public_verification_result,
    format_verification_result,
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

SAMPLE_TX = "0xf190e810e5e038e330bac2a370435a0f44f2f0ecdf1ddf37efeb55e963cb9e42"
SENDER = "0xC36f34a538418fBe44588488c9269c40492703D3"
RECEIVER = "0x934661d6F28EB374B2caF4A11f5D31cD49f01aa8"
USDT_CONTRACT = "0x55d398326f99059fF775485246999027B3197955"
BLOCK_HASH = "0xc2c4c93baac54df6ba1e1bcbbf6d0426c5a710fd352fcf4626c36d32bc877663"


def _make_transfer(
    amount_usdt: Decimal = Decimal("100.00"),
    contract: str = USDT_CONTRACT,
    sender: str = SENDER,
    receiver: str = RECEIVER,
    log_index: int = 246,
) -> DecodedTransfer:
    return DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address=contract,
        from_address=sender,
        to_address=receiver,
        raw_amount=int(amount_usdt * Decimal(10**18)),
        amount_usdt=amount_usdt,
        log_index=log_index,
        block_number=116447157,
        block_hash=BLOCK_HASH,
    )


def test_preliminary_match_promoted_to_finalized_general_mode():
    """Preliminary Phase 3 match with confirmed finality promotes to GENUINE_TRANSFER_FINALIZED."""
    transfer = _make_transfer()
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_status=1,
        block_number=116447157,
        block_hash=BLOCK_HASH,
        matching_transfers=[transfer],
        all_transfers=[transfer],
        sender=SENDER,
        receiver=RECEIVER,
        amount_usdt=Decimal("100.00"),
        raw_amount=int(100 * 10**18),
        rpc_agreement=True,
        is_payment_mode=False,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=116447157,
        finalized_block_hash=BLOCK_HASH,
        confirmations=11314800,
        required_confirmations=15,
        evidence_digest="sha256-digest-abc",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    assert res.is_finalized is True
    assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert res.final_reason_code == ReasonCode.GENUINE_TRANSFER_FINALIZED
    assert res.verdict_headline == "✅ GENUINE USDT VERIFIED — Not a Fake/Flash Token"

    admin_msg = format_verification_result(res)
    assert "Verdict:</b> <b>✅ GENUINE USDT VERIFIED — Not a Fake/Flash Token" in admin_msg
    assert "Finality:</b> ✅ FINALIZED" in admin_msg
    assert "Decision:</b> <code>GENUINE_TRANSFER_FINALIZED</code>" in admin_msg
    assert "Reason Code:</b> <code>GENUINE_TRANSFER_FINALIZED</code>" in admin_msg
    assert (
        "Phase 3 Match: <code>MATCH_AWAITING_FINALITY</code> / <code>MATCH_FOUND</code>"
        in admin_msg
    )

    # Verify no contradictory decision displayed as main verdict
    assert "Decision:</b> <code>MATCH_AWAITING_FINALITY</code>" not in admin_msg

    pub_msg = format_public_verification_result(res)
    assert "Verdict:</b> <b>✅ GENUINE USDT" in pub_msg
    assert "Finality:</b> ✅ Finalized" in pub_msg
    assert "Receiver:</b> <code>0x9346...1aa8</code>" in pub_msg
    assert "Amount:</b> <b>100.00 USDT</b>" in pub_msg


def test_preliminary_match_promoted_to_payment_match_confirmed():
    """Preliminary Phase 3 match in payment mode promotes to PAYMENT_MATCH_CONFIRMED."""
    transfer = _make_transfer()
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_status=1,
        block_number=116447157,
        block_hash=BLOCK_HASH,
        matching_transfers=[transfer],
        all_transfers=[transfer],
        sender=SENDER,
        receiver=RECEIVER,
        amount_usdt=Decimal("100.00"),
        raw_amount=int(100 * 10**18),
        rpc_agreement=True,
        is_payment_mode=True,
        payment_recipient_matched=True,
        payment_amount_matched=True,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=50,
        required_confirmations=15,
        evidence_digest="sha256-digest-xyz",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    assert res.is_finalized is True
    assert res.final_status == DecisionStatus.PAYMENT_MATCH_CONFIRMED
    assert res.final_reason_code == ReasonCode.PAYMENT_MATCH_CONFIRMED
    assert res.verdict_headline == "✅ PAYMENT MATCH CONFIRMED"

    admin_msg = format_verification_result(res)
    assert "Decision:</b> <code>PAYMENT_MATCH_CONFIRMED</code>" in admin_msg
    assert "Reason Code:</b> <code>PAYMENT_MATCH_CONFIRMED</code>" in admin_msg

    pub_msg = format_public_verification_result(res)
    assert "Verdict:</b> <b>✅ PAYMENT VERIFIED" in pub_msg
    assert "Payment Recipient:</b> ✅ Matched" in pub_msg
    assert "Payment Amount:</b> ✅ Matched" in pub_msg


def test_preliminary_match_pending_finality_never_claims_verified():
    """Preliminary Phase 3 match awaiting block finality MUST display pending, NEVER verified."""
    transfer = _make_transfer()
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_status=1,
        block_number=116447157,
        block_hash=BLOCK_HASH,
        matching_transfers=[transfer],
        all_transfers=[transfer],
        rpc_agreement=True,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.AWAITING_FINALITY,
        confirmations=6,
        required_confirmations=15,
        evidence_digest="sha256-digest-pending",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    assert res.is_finalized is False
    assert res.final_status == DecisionStatus.AWAITING_FINALITY
    assert res.final_reason_code == ReasonCode.AWAITING_FINALITY
    assert "AWAITING FINALITY" in res.verdict_headline
    assert "VERIFICATION PENDING" in res.verdict_headline

    admin_msg = format_verification_result(res)
    assert "Verdict:</b> <b>⚠️ AWAITING FINALITY (VERIFICATION PENDING)</b>" in admin_msg
    assert "Decision:</b> <code>AWAITING_FINALITY</code>" in admin_msg
    assert "Reason Code:</b> <code>AWAITING_FINALITY</code>" in admin_msg
    assert "GENUINE USDT VERIFIED" not in admin_msg

    pub_msg = format_public_verification_result(res)
    assert "Verdict:</b> <b>⏳ PENDING" in pub_msg
    assert "Finality:</b> ⏳ Awaiting Finality" in pub_msg
    assert "GENUINE USDT" not in pub_msg


def test_rpc_disagreement_yields_unverifiable():
    """Dual-RPC disagreement MUST yield UNVERIFIABLE and NEVER a positive verdict."""
    transfer = _make_transfer()
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.UNVERIFIABLE,
        reason_code=ReasonCode.RPC_CONFLICT,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=False,
        matching_transfers=[transfer],
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.UNVERIFIABLE,
        evidence_digest="sha256-digest-conflict",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    assert res.is_finalized is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_CONFLICT
    assert res.verdict_headline == "❌ UNVERIFIABLE"

    admin_msg = format_verification_result(res)
    assert "Verdict:</b> <b>❌ UNVERIFIABLE</b>" in admin_msg
    assert "Decision:</b> <code>UNVERIFIABLE</code>" in admin_msg
    assert "Reason Code:</b> <code>RPC_CONFLICT</code>" in admin_msg
    assert "GENUINE USDT VERIFIED" not in admin_msg

    pub_msg = format_public_verification_result(res)
    assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg
    assert "Finality:</b> ⚠️ Unverifiable" in pub_msg
    assert "GENUINE USDT" not in pub_msg


def test_reorg_detected_yields_unverifiable():
    """Reorganization detected by hash conflict between providers yields UNVERIFIABLE."""
    transfer = _make_transfer()
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=56,
        transaction_status=1,
        rpc_agreement=True,
        matching_transfers=[transfer],
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.REORG_DETECTED,
        evidence_digest="sha256-digest-reorg",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    assert res.is_finalized is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_CONFLICT

    admin_msg = format_verification_result(res)
    assert "Verdict:</b> <b>❌ UNVERIFIABLE</b>" in admin_msg
    assert "Decision:</b> <code>UNVERIFIABLE</code>" in admin_msg
    assert "GENUINE USDT VERIFIED" not in admin_msg


def test_reverted_tx_yields_failed_transaction():
    """Reverted transaction status (status=0) MUST yield FAILED_TRANSACTION."""
    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=DecisionStatus.FAILED_TRANSACTION,
        reason_code=ReasonCode.TRANSACTION_FAILED_ON_CHAIN,
        chain_id=56,
        transaction_status=0,
        rpc_agreement=True,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=100,
        evidence_digest="sha256-failed",
    )
    res = FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    assert res.is_finalized is False
    assert res.final_status == DecisionStatus.FAILED_TRANSACTION
    assert res.final_reason_code == ReasonCode.TRANSACTION_FAILED_ON_CHAIN

    admin_msg = format_verification_result(res)
    assert "Verdict:</b> <b>❌ FAILED (Reverted)</b>" in admin_msg
    assert "Decision:</b> <code>FAILED_TRANSACTION</code>" in admin_msg
    assert "GENUINE USDT VERIFIED" not in admin_msg


def test_is_finalized_strict_invariants():
    """is_finalized cannot be True without dual RPC agreement, receipt, and matches."""
    transfer = _make_transfer()
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=20,
        required_confirmations=15,
        evidence_digest="digest",
    )

    # Invariant 1: rpc_agreement is False -> is_finalized must be False
    res_no_rpc = FinalizedVerificationResult(
        verification_result=VerificationResult(
            transaction_hash=SAMPLE_TX,
            decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
            reason_code=ReasonCode.MATCH_FOUND,
            chain_id=56,
            transaction_status=1,
            rpc_agreement=False,
            matching_transfers=[transfer],
        ),
        finality_evidence=f_evi,
    )
    assert res_no_rpc.is_finalized is False
    assert res_no_rpc.final_status == DecisionStatus.UNVERIFIABLE

    # Invariant 2: transaction_status is 0 -> is_finalized must be False
    res_reverted = FinalizedVerificationResult(
        verification_result=VerificationResult(
            transaction_hash=SAMPLE_TX,
            decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
            reason_code=ReasonCode.MATCH_FOUND,
            chain_id=56,
            transaction_status=0,
            rpc_agreement=True,
            matching_transfers=[transfer],
        ),
        finality_evidence=f_evi,
    )
    assert res_reverted.is_finalized is False
    assert res_reverted.final_status == DecisionStatus.FAILED_TRANSACTION

    # Invariant 3: empty matching_transfers -> is_finalized must be False
    res_no_transfers = FinalizedVerificationResult(
        verification_result=VerificationResult(
            transaction_hash=SAMPLE_TX,
            decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
            reason_code=ReasonCode.MATCH_FOUND,
            chain_id=56,
            transaction_status=1,
            rpc_agreement=True,
            matching_transfers=[],
        ),
        finality_evidence=f_evi,
    )
    assert res_no_transfers.is_finalized is False
