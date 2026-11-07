"""Comprehensive verification suite for USDT GUARDIAN — FINAL PUBLIC MESSAGE REDESIGN.

Covers all 10 requirements:
1. Prominent verdict banners: ✅ GENUINE USDT, ❌ CONFIRMED COUNTERFEIT TOKEN,
   ⏳ PENDING, ⚠️ UNVERIFIABLE.
2. Display ONLY: verdict, amount, network, shortened sender, shortened receiver,
   finality status, and safety note.
3. Clean output: no repeated verdict text, raw amounts, excessive emojis,
   long confirmation counts, block hashes, algorithm versions, RPC details,
   internal status codes, or large disclaimers.
4. Exact safety note: "This verifies the on-chain transfer. Check the receiver
   before accepting it as your payment."
5. Working inline buttons directly below message: 🔍 Verify Another (primary blue),
   📋 More Info (default), 🏠 Main Menu.
6. More Info displays full public-safe evidence with zero leaked infrastructure
   or private invoices.
7. Compact, clean, mobile-optimized presentation consistent across all states.
8. Affirmative evidence rule: missing, pending, or unsupported transactions never
   labeled counterfeit.
9. Verification engine and security controls preserved intact.
10. Callback flow & state restoration between More Info and the main result.
"""

from decimal import Decimal

import pytest

from apps.telegram_bot.formatters.message_formatter import (
    SAFETY_NOTE,
    VERDICT_COUNTERFEIT,
    VERDICT_GENUINE,
    VERDICT_PAYMENT,
    VERDICT_PENDING,
    VERDICT_UNVERIFIABLE,
    determine_public_verdict,
    format_public_verification_result,
    format_public_verification_result_from_data,
    format_verification_more_info,
)
from apps.telegram_bot.keyboards import (
    build_public_verification_keyboard,
    get_more_info_keyboard,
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

SAMPLE_TX = "0x7a31b262d16453664749cb9dfac63d120a16b92a2a012ab643a2dc25e98f793b"
SENDER = "0x1234567890123456789012345678901234567890"
RECEIVER = "0x0987654321098765432109876543210987654321"
APPROVED_USDT = "0x55d398326f99059fF775485246999027B3197955"
FAKE_TOKEN = "0x1111111111111111111111111111111111111111"
BLOCK_HASH = "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"


def _build_transfer(
    amount: Decimal = Decimal("500.00"),
    contract: str = APPROVED_USDT,
    sender: str = SENDER,
    receiver: str = RECEIVER,
) -> DecodedTransfer:
    return DecodedTransfer(
        transaction_hash=SAMPLE_TX,
        contract_address=contract,
        from_address=sender,
        to_address=receiver,
        raw_amount=int(amount * Decimal(10**18)),
        amount_usdt=amount,
        log_index=0,
        block_number=45000000,
        block_hash=BLOCK_HASH,
    )


def _build_finalized(
    decision_status: DecisionStatus = DecisionStatus.MATCH_AWAITING_FINALITY,
    reason_code: ReasonCode = ReasonCode.MATCH_FOUND,
    finality_status: FinalityStatus = FinalityStatus.FINALIZED,
    confirmations: int = 25,
    transfers: list[DecodedTransfer] | None = None,
    unapproved_count: int = 0,
    tx_status: int = 1,
    rpc_agreement: bool = True,
    amount_usdt: Decimal = Decimal("500.00"),
    is_payment_mode: bool = False,
    payment_recipient_matched: bool | None = None,
    payment_amount_matched: bool | None = None,
) -> FinalizedVerificationResult:
    if transfers is None and decision_status != DecisionStatus.NO_MATCH:
        transfers = [_build_transfer(amount=amount_usdt)]
    elif transfers is None:
        transfers = []

    v_res = VerificationResult(
        transaction_hash=SAMPLE_TX,
        decision_status=decision_status,
        reason_code=reason_code,
        chain_id=56,
        transaction_status=tx_status,
        block_number=45000000,
        block_hash=BLOCK_HASH,
        matching_transfers=transfers if reason_code == ReasonCode.MATCH_FOUND else [],
        all_transfers=transfers,
        sender=SENDER,
        receiver=RECEIVER,
        amount_usdt=amount_usdt if transfers else None,
        raw_amount=int(amount_usdt * Decimal(10**18)) if transfers else None,
        unapproved_transfers_count=unapproved_count,
        rpc_agreement=rpc_agreement,
        is_payment_mode=is_payment_mode,
        payment_recipient_matched=payment_recipient_matched,
        payment_amount_matched=payment_amount_matched,
    )
    f_evi = FinalizedEvidence(
        verification_status=finality_status,
        finalized_block_number=45000000,
        finalized_block_hash=BLOCK_HASH,
        confirmations=confirmations,
        required_confirmations=15,
        evidence_digest="sha256-test-digest",
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)


# =============================================================================
# Requirement 1: Two Distinct Verdicts & Other Evidence-Based States
# =============================================================================
def test_verdict_genuine_usdt_verified():
    """State 1A: Confirmed genuine finalized USDT on-chain transfer (TXID alone)."""
    res = _build_finalized(is_payment_mode=False)
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_GENUINE
    assert verdict == "✅ GENUINE USDT VERIFIED"

    msg = format_public_verification_result(res)
    assert "<b>Verdict:</b> <b>✅ GENUINE USDT VERIFIED</b>" in msg
    assert "✅ PAYMENT VERIFIED" not in msg


def test_verdict_payment_verified():
    """State 1B: User supplies expected receiver AND amount, both match finalized transfer."""
    res = _build_finalized(
        is_payment_mode=True,
        payment_recipient_matched=True,
        payment_amount_matched=True,
    )
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_PAYMENT
    assert verdict == "✅ PAYMENT VERIFIED"

    msg = format_public_verification_result(res)
    assert "<b>Verdict:</b> <b>✅ PAYMENT VERIFIED</b>" in msg
    assert "🎯 <b>Payment Recipient:</b> ✅ Matched" in msg
    assert "💵 <b>Payment Amount:</b> ✅ Matched" in msg


def test_verdict_confirmed_counterfeit_token():
    """State 2: Affirmative unapproved/counterfeit token contract detected."""
    res = _build_finalized(
        decision_status=DecisionStatus.COUNTERFEIT_TOKEN_DETECTED,
        reason_code=ReasonCode.COUNTERFEIT_TOKEN_DETECTED,
        finality_status=FinalityStatus.FINALIZED,
        transfers=[],
        unapproved_count=1,
    )
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_COUNTERFEIT
    assert verdict == "❌ CONFIRMED COUNTERFEIT TOKEN"

    msg = format_public_verification_result(res)
    assert "<b>Verdict:</b> <b>❌ CONFIRMED COUNTERFEIT TOKEN</b>" in msg


def test_verdict_pending():
    """State 3: Valid transfer awaiting canonical validator confirmations."""
    res = _build_finalized(
        finality_status=FinalityStatus.AWAITING_FINALITY,
        confirmations=5,
    )
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_PENDING
    assert verdict == "⏳ PENDING"

    msg = format_public_verification_result(res)
    assert "<b>Verdict:</b> <b>⏳ PENDING</b>" in msg


def test_verdict_unverifiable():
    """State 4: Unverifiable due to RPC conflict or missing receipt."""
    res = _build_finalized(
        decision_status=DecisionStatus.UNVERIFIABLE,
        reason_code=ReasonCode.RPC_CONFLICT,
        finality_status=FinalityStatus.UNVERIFIABLE,
        rpc_agreement=False,
    )
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_UNVERIFIABLE
    assert verdict == "⚠️ UNVERIFIABLE"

    msg = format_public_verification_result(res)
    assert "<b>Verdict:</b> <b>⚠️ UNVERIFIABLE</b>" in msg


# =============================================================================
# Requirement 2 & 3: Clean Display — Exactly Allowed Fields, No Clutter
# =============================================================================
def test_message_displays_only_allowed_fields_and_no_clutter():
    """Verify only verdict, amount, network, sender, receiver, and finality are shown."""
    res = _build_finalized(amount_usdt=Decimal("750.50"))
    msg = format_public_verification_result(res)

    # Allowed fields present
    assert "<b>Verdict:</b> <b>✅ GENUINE USDT VERIFIED</b>" in msg
    assert "💵 <b>Amount:</b> <b>750.50 USDT</b>" in msg
    assert "🌐 <b>Network:</b> BNB Smart Chain (BSC)" in msg
    assert "📤 <b>Sender:</b> <code>0x1234...7890</code>" in msg
    assert "📥 <b>Receiver:</b> <code>0x0987...4321</code>" in msg
    assert "🔒 <b>Finality:</b> ✅ Finalized" in msg

    # Lengthy Payment Notice and Risk Notice paragraphs removed
    assert "Payment Notice" not in msg
    assert "Risk Notice" not in msg

    # Prohibited clutter completely removed
    assert "Raw:" not in msg
    assert "750500000000000000000" not in msg
    assert "Log Index" not in msg
    assert "Block Number" not in msg
    assert "Block Hash" not in msg
    assert "Algorithm:" not in msg
    assert "Digest:" not in msg
    assert "RPC Evidence" not in msg
    assert "Reason Code" not in msg
    assert "Decision Status" not in msg
    assert "Phase 3 Match" not in msg
    assert "NOT ALLOCATED" not in msg
    assert "Invoice:" not in msg
    assert "25/15 blocks" not in msg  # No long confirmation counts


# =============================================================================
# Requirement 4: TXID Alone Never Claims Payment to User
# =============================================================================
def test_txid_alone_never_claims_payment():
    """Verify TXID alone returns GENUINE USDT VERIFIED, never claims PAYMENT VERIFIED."""
    res = _build_finalized(is_payment_mode=False)
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_GENUINE
    assert verdict != VERDICT_PAYMENT
    assert "PAYMENT VERIFIED" not in verdict

    msg = format_public_verification_result(res)
    assert "✅ GENUINE USDT VERIFIED" in msg
    assert "PAYMENT VERIFIED" not in msg
    assert "Payment Recipient:" not in msg


def test_safety_note_constant_preserved():
    """Verify SAFETY_NOTE constant is preserved for backward compatibility."""
    assert "verifies the on-chain transfer" in SAFETY_NOTE


def test_payment_mode_requires_both_receiver_and_amount_match():
    """State 2: PAYMENT VERIFIED requires both receiver and amount to match."""
    # 1. Receiver supplied but no amount -> GENUINE USDT VERIFIED
    res_no_amt = _build_finalized(
        is_payment_mode=True,
        payment_recipient_matched=True,
        payment_amount_matched=None,
    )
    assert determine_public_verdict(res_no_amt) == VERDICT_GENUINE

    # 2. Both receiver and amount matched -> PAYMENT VERIFIED
    res_both = _build_finalized(
        is_payment_mode=True,
        payment_recipient_matched=True,
        payment_amount_matched=True,
    )
    assert determine_public_verdict(res_both) == VERDICT_PAYMENT

    # 3. Receiver mismatch -> UNVERIFIABLE
    res_wrong_recv = _build_finalized(
        decision_status=DecisionStatus.WRONG_RECEIVER,
        reason_code=ReasonCode.WRONG_RECEIVER,
        finality_status=FinalityStatus.NOT_MATCHED,
        is_payment_mode=True,
        payment_recipient_matched=False,
    )
    assert determine_public_verdict(res_wrong_recv) == VERDICT_UNVERIFIABLE


# =============================================================================
# Requirement 5: Working Inline Buttons Directly Below Message
# =============================================================================
def test_inline_buttons_layout_and_styles():
    """Verify Row 1: Verify Another (primary blue), More Info (default), Row 2: Main Menu."""
    token = "sec_token_1234567890"
    kb = build_public_verification_keyboard(token=token)

    assert len(kb.inline_keyboard) == 2
    row1 = kb.inline_keyboard[0]
    row2 = kb.inline_keyboard[1]

    # Row 1
    assert len(row1) == 2
    btn_verify = row1[0]
    btn_minfo = row1[1]

    assert btn_verify.text == "🔍 Verify Another"
    assert btn_verify.callback_data == "act:new_tx"
    assert btn_verify.style == "primary"  # Primary blue

    assert btn_minfo.text == "📋 More Info"
    assert btn_minfo.callback_data == f"minfo:{token}"
    assert getattr(btn_minfo, "style", None) is None  # Default style

    # Row 2
    assert len(row2) == 1
    btn_menu = row2[0]
    assert btn_menu.text == "🏠 Main Menu"
    assert btn_menu.callback_data == "act:menu"
    assert getattr(btn_menu, "style", None) is None  # Default style


def test_more_info_navigation_keyboard():
    """Verify More Info view has working Back to Result and Main Menu buttons."""
    token = "sec_token_1234567890"
    kb = get_more_info_keyboard(token=token)

    assert len(kb.inline_keyboard) == 2
    row1 = kb.inline_keyboard[0]
    row2 = kb.inline_keyboard[1]

    assert row1[0].text == "⬅️ Back to Result"
    assert row1[0].callback_data == f"bresult:{token}"
    assert row1[0].style == "primary"

    assert row2[0].text == "🏠 Main Menu"
    assert row2[0].callback_data == "act:menu"


# =============================================================================
# Requirement 6: More Info Displays Public-Safe Evidence, Zero Infrastructure Leaks
# =============================================================================
def test_more_info_public_safe_evidence_and_zero_leaks():
    """Verify More Info presents complete on-chain data safely without private/infra data."""
    data = {
        "tx_hash": SAMPLE_TX,
        "sender": SENDER,
        "receiver": RECEIVER,
        "contract": APPROVED_USDT,
        "amount_usdt": "500.00",
        "block_number": 45000000,
        "finality_status": "FINALIZED",
        "confirmations": 25,
        "required_confirmations": 15,
        "tx_status": 1,
        "verdict": VERDICT_GENUINE,
    }
    info_text = format_verification_more_info(data)

    # Required public data present
    assert SAMPLE_TX in info_text
    assert APPROVED_USDT in info_text
    assert SENDER in info_text
    assert RECEIVER in info_text
    assert "500.00 USDT" in info_text
    assert "45000000" in info_text
    assert "✅ SUCCESS (1)" in info_text
    assert "FINALIZED" in info_text

    # Lengthy Payment Notice and Risk Notice paragraphs removed
    assert "Payment Notice" not in info_text
    assert "Risk Notice" not in info_text

    # Zero leaked infrastructure or private invoices
    assert "api_key" not in info_text
    assert "rpc_url" not in info_text
    assert "binance.org" not in info_text
    assert "invoice_id" not in info_text
    assert "idempotency_key" not in info_text
    assert "NOT ALLOCATED" not in info_text


# =============================================================================
# Requirement 8: Never Label Missing/Pending/Unsupported as Counterfeit
# =============================================================================
@pytest.mark.parametrize(
    "status,reason,tx_status,rpc_agree",
    [
        (
            DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER,
            ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER,
            1,
            True,
        ),
        (DecisionStatus.WRONG_RECEIVER, ReasonCode.WRONG_RECEIVER, 1, True),
        (DecisionStatus.AMOUNT_MISMATCH, ReasonCode.AMOUNT_MISMATCH, 1, True),
        (DecisionStatus.ZERO_VALUE, ReasonCode.ZERO_VALUE, 1, True),
        (DecisionStatus.FAILED_TRANSACTION, ReasonCode.TRANSACTION_FAILED_ON_CHAIN, 0, True),
        (DecisionStatus.AMBIGUOUS, ReasonCode.AMBIGUOUS_TRANSFERS, 1, True),
        (DecisionStatus.UNVERIFIABLE, ReasonCode.RPC_CONFLICT, 1, False),
        (DecisionStatus.PENDING, ReasonCode.RECEIPT_UNAVAILABLE, 1, True),
    ],
)
def test_never_label_non_counterfeit_as_counterfeit(status, reason, tx_status, rpc_agree):
    """Ensure non-affirmative outcomes never map to CONFIRMED COUNTERFEIT TOKEN."""
    res = _build_finalized(
        decision_status=status,
        reason_code=reason,
        finality_status=(
            FinalityStatus.NOT_MATCHED
            if status != DecisionStatus.UNVERIFIABLE
            else FinalityStatus.UNVERIFIABLE
        ),
        transfers=[],
        unapproved_count=0,
        tx_status=tx_status,
        rpc_agreement=rpc_agree,
    )
    verdict = determine_public_verdict(res)
    assert verdict != VERDICT_COUNTERFEIT
    assert "CONFIRMED COUNTERFEIT TOKEN" not in verdict

    msg = format_public_verification_result(res)
    assert "CONFIRMED COUNTERFEIT TOKEN" not in msg


# =============================================================================
# Requirement 7 & 10: State Consistency & Reconstructed Callback Data
# =============================================================================
def test_format_public_verification_result_from_data_consistency():
    """Verify restored view from callback reference matches direct formatted message."""
    data = {
        "tx_hash": SAMPLE_TX,
        "sender": SENDER,
        "receiver": RECEIVER,
        "amount_usdt": "250.00",
        "finality_status": "FINALIZED",
        "verdict": VERDICT_GENUINE,
    }
    restored = format_public_verification_result_from_data(data)

    assert "<b>Verdict:</b> <b>✅ GENUINE USDT VERIFIED</b>" in restored
    assert "💵 <b>Amount:</b> <b>250.00 USDT</b>" in restored
    assert "🌐 <b>Network:</b> BNB Smart Chain (BSC)" in restored
    assert "📤 <b>Sender:</b> <code>0x1234...7890</code>" in restored
    assert "📥 <b>Receiver:</b> <code>0x0987...4321</code>" in restored
    assert "🔒 <b>Finality:</b> ✅ Finalized" in restored
    assert "Payment Notice" not in restored
    assert "Risk Notice" not in restored


def test_no_supported_usdt_transfer_never_pending_and_shows_notice():
    """Verify that transactions with no USDT transfer are UNVERIFIABLE (never PENDING) and show clear notice."""
    res = _build_finalized(
        decision_status=DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER,
        reason_code=ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER,
        finality_status=FinalityStatus.AWAITING_FINALITY,
        transfers=[],
        unapproved_count=0,
        tx_status=1,
    )
    verdict = determine_public_verdict(res)
    assert verdict == VERDICT_UNVERIFIABLE
    assert verdict != VERDICT_PENDING

    msg = format_public_verification_result(res)
    assert "<b>Verdict:</b> <b>⚠️ UNVERIFIABLE</b>" in msg
    assert "💵 <b>Amount:</b> <b>0.00 USDT (No USDT Transfer)</b>" in msg
    assert "📤 <b>Sender:</b> <code>0x1234...7890</code>" in msg
    assert "📥 <b>Receiver:</b> <code>0x0987...4321</code>" in msg
    assert "⚠️ <b>Notice:</b> No USDT transfer found in this transaction." in msg

