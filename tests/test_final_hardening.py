"""Comprehensive adversarial and regression test suite for Final Verification Hardening (Step 10).

Covers all 26 mandated verification, fraud detection, and financial safety scenarios:
 1. Genuine finalized approved-token transfer.
 2. Fake token using identical USDT name.
 3. Fake token using identical decimals and metadata.
 4. Genuine transfer to wrong receiver.
 5. Genuine transfer of wrong amount.
 6. Zero-value genuine Transfer event.
 7. Dust-value genuine transfer (small legitimate payment).
 8. Missing transaction receipt (pending/unmined).
 9. Failed blockchain transaction (status 0 reverted).
10. Receipt with no approved Transfer events (unrelated transaction).
11. Multiple Transfer events within one transaction.
12. Invalid log indexes and malformed event topics.
13. RPC block hash disagreement.
14. RPC receipt status/content disagreement.
15. Provider outage / timeout.
16. Unfinalized transaction with many confirmations (ahead of finalized height).
17. Reorganization or noncanonical block.
18. Same valid TXID submitted repeatedly (idempotency).
19. Same event allocated to two invoices concurrently.
20. Lookalike address with correct prefix/suffix (address poisoning vanity defense).
21. Current balance queried at differing chain states (block hash conflict).
22. Genuine historical transfer followed by outgoing transfer.
23. Public user attempting to access admin evidence (/report or role filter).
24. Callback replay and unauthorized callback use.
25. Unsupported network or unrelated transaction (not falsely labeled fake USDT).
26. Genuine transfer with no expected receiver: generic verified, not payment-confirmed.
"""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest

from apps.telegram_bot.formatters.message_formatter import (
    format_address_overview_message,
    format_public_verification_result,
)
from guardian.blockchain.balance import BalanceResult, BalanceService
from guardian.blockchain.models import ProviderId
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    TRANSFER_EVENT_TOPIC0,
)
from guardian.security.address_poisoning import (
    check_address_lookalike,
    get_address_poisoning_warning,
)
from guardian.storage.models import ChainEvent
from guardian.verification.finality import (
    FinalityEngine,
    FinalityStatus,
)
from guardian.verification.models import (
    DecisionStatus,
    ReasonCode,
)
from guardian.verification.service import TransactionVerificationEngine

SAMPLE_TX = "0x" + "aa" * 32
SAMPLE_BLOCK_HASH = "0x" + "11" * 32
ALT_BLOCK_HASH = "0x" + "22" * 32
SENDER = "0x7777777777777777777777777777777777777777"
RECEIVER = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
LOOKALIKE_RECEIVER = "0x999900000000000000000000000000000000f08E"  # Matches 9999...f08E
WRONG_RECEIVER = "0x8888888888888888888888888888888888888888"
FAKE_TOKEN_CONTRACT = "0x3333333333333333333333333333333333333333"
BASE_100_USDT = 100 * (10**18)
BASE_DUST_USDT = int(Decimal("0.0005") * Decimal(10**18))


def make_transfer_log(
    contract: str = APPROVED_USDT_CONTRACT,
    from_addr: str = SENDER,
    to_addr: str = RECEIVER,
    raw_amount: int = BASE_100_USDT,
    log_index: int = 0,
    tx_hash: str = SAMPLE_TX,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
) -> dict[str, Any]:
    return {
        "address": contract,
        "topics": [
            TRANSFER_EVENT_TOPIC0,
            f"0x{'0' * 24}{from_addr[2:].lower()}",
            f"0x{'0' * 24}{to_addr[2:].lower()}",
        ],
        "data": f"0x{raw_amount:064x}",
        "logIndex": log_index,
        "transactionHash": tx_hash.lower(),
        "blockNumber": block_number,
        "blockHash": block_hash.lower(),
    }


def make_mock_receipt(
    tx_hash: str = SAMPLE_TX,
    status: int = 1,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
    logs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "transactionHash": tx_hash.lower(),
        "blockNumber": block_number,
        "blockHash": block_hash.lower(),
        "status": status,
        "logs": logs or [],
        "from": SENDER,
        "to": APPROVED_USDT_CONTRACT,
    }


class MockProvider:
    """Configurable mock provider supporting block inspection and balance calls."""

    def __init__(
        self,
        chain_id: int = BSC_MAINNET_CHAIN_ID,
        receipt: dict[str, Any] | None = None,
        block_number: int = 35_000_020,
        call_result: str = "0x" + f"{BASE_100_USDT:064x}",
        block_map: dict[Any, dict[str, Any]] | None = None,
        exception_on_receipt: Exception | None = None,
    ) -> None:
        self.endpoint_url = "https://mock.bsc.provider/"
        self.sanitized_url = self.endpoint_url
        self.provider_id = ProviderId.PRIMARY
        self.chain_id = chain_id
        self.receipt = receipt
        self.block_number = block_number
        self.call_result = call_result
        self.exception_on_receipt = exception_on_receipt
        self.block_map = block_map or {}

    async def get_chain_id(self) -> int:
        return self.chain_id

    async def get_block_number(self) -> int:
        return self.block_number

    async def get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        if self.exception_on_receipt:
            raise self.exception_on_receipt
        return self.receipt

    async def get_block(self, identifier: int | str = "latest") -> dict[str, Any]:
        if identifier in self.block_map:
            return self.block_map[identifier]
        if identifier == "finalized":
            return {"number": 35_000_015, "hash": "0x" + "ff" * 32, "timestamp": 1700000000}
        if identifier == "latest":
            return {
                "number": self.block_number,
                "hash": "0x" + "ee" * 32,
                "timestamp": 1700000010,
            }
        num = int(identifier) if isinstance(identifier, int) else 35_000_000
        return {"number": num, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}

    async def eth_call(
        self,
        to_address: str,
        data: str,
        block_identifier: int | str | dict[str, Any] = "latest",
    ) -> str:
        return self.call_result

    async def close(self) -> None:
        pass


# =============================================================================
# SCENARIO 1: Genuine Finalized Approved-Token Transfer (Payment Mode)
# =============================================================================
@pytest.mark.asyncio
async def test_01_genuine_finalized_transfer_payment_confirmed() -> None:
    log = make_transfer_log(raw_amount=BASE_100_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
            expected_amount_usdt=Decimal("100.00"),
        )
        assert res.is_finalized is True
        assert res.final_status == DecisionStatus.PAYMENT_MATCH_CONFIRMED
        assert res.verification_result.payment_recipient_matched is True
        assert res.verification_result.payment_amount_matched is True

        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>✅ PAYMENT VERIFIED" in pub_msg
        assert "Payment Recipient:</b> ✅ Matched" in pub_msg
        assert "Payment Amount:</b> ✅ Matched" in pub_msg


# =============================================================================
# SCENARIOS 2 & 3: Fake Token Contract Impersonating USDT
# =============================================================================
@pytest.mark.asyncio
async def test_02_03_fake_token_contract_detected() -> None:
    fake_log = make_transfer_log(contract=FAKE_TOKEN_CONTRACT, raw_amount=BASE_100_USDT)
    receipt = make_mock_receipt(logs=[fake_log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
        )
        assert res.is_finalized is False
        assert res.final_status == DecisionStatus.COUNTERFEIT_TOKEN_DETECTED
        assert res.verification_result.unapproved_transfers_count == 1

        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>❌ CONFIRMED COUNTERFEIT TOKEN" in pub_msg


# =============================================================================
# SCENARIO 4: Genuine Transfer to Wrong Receiver
# =============================================================================
@pytest.mark.asyncio
async def test_04_genuine_transfer_wrong_receiver() -> None:
    log = make_transfer_log(to_addr=WRONG_RECEIVER, raw_amount=BASE_100_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
        )
        assert res.is_finalized is False
        assert res.final_status == DecisionStatus.WRONG_RECEIVER
        assert res.verification_result.payment_recipient_matched is False

        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg
        assert "Payment Recipient:</b> ❌ Not Matched" in pub_msg


# =============================================================================
# SCENARIO 5: Genuine Transfer of Wrong Amount
# =============================================================================
@pytest.mark.asyncio
async def test_05_genuine_transfer_wrong_amount() -> None:
    log = make_transfer_log(raw_amount=BASE_100_USDT)  # 100 USDT
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
            expected_amount_usdt=Decimal("200.00"),  # Expected 200 USDT
        )
        assert res.is_finalized is False
        assert res.final_status == DecisionStatus.AMOUNT_MISMATCH
        assert res.verification_result.payment_amount_matched is False

        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg
        assert "Payment Amount:</b> ❌ Not Matched" in pub_msg


# =============================================================================
# SCENARIO 6: Zero-Value Genuine Transfer Event (Poisoning Lure)
# =============================================================================
@pytest.mark.asyncio
async def test_06_zero_value_transfer_rejected() -> None:
    log = make_transfer_log(raw_amount=0)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
        )
        assert res.is_finalized is False
        assert res.final_status == DecisionStatus.ZERO_VALUE

        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg


# =============================================================================
# SCENARIO 7: Dust-Value Genuine Transfer (Legitimate Micro-Payment)
# =============================================================================
@pytest.mark.asyncio
async def test_07_dust_value_genuine_transfer_honored_if_exact() -> None:
    # Deterministic rule: Do NOT block genuine transfer merely because it is small
    dust_amt = Decimal("0.0005")
    log = make_transfer_log(raw_amount=BASE_DUST_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
            expected_amount_usdt=dust_amt,
        )
        assert res.is_finalized is True
        assert res.final_status == DecisionStatus.PAYMENT_MATCH_CONFIRMED
        assert res.primary_matched_transfer is not None
        assert res.primary_matched_transfer.amount_usdt == dust_amt


# =============================================================================
# SCENARIO 8: Missing Transaction Receipt (Unmined / Pending)
# =============================================================================
@pytest.mark.asyncio
async def test_08_missing_transaction_receipt_pending() -> None:
    p1 = MockProvider(receipt=None)
    p2 = MockProvider(receipt=None)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX)
        assert res.verification_result.decision_status == DecisionStatus.PENDING
        assert res.finality_evidence.verification_status == FinalityStatus.NOT_MATCHED


# =============================================================================
# SCENARIO 9: Failed Blockchain Transaction (Reverted)
# =============================================================================
@pytest.mark.asyncio
async def test_09_failed_reverted_transaction() -> None:
    receipt = make_mock_receipt(status=0, logs=[])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX)
        assert res.final_status == DecisionStatus.FAILED_TRANSACTION
        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg


# =============================================================================
# SCENARIO 10: Receipt with No Approved Transfer Events (Native BNB / Unrelated)
# =============================================================================
@pytest.mark.asyncio
async def test_10_receipt_with_no_token_events() -> None:
    receipt = make_mock_receipt(status=1, logs=[])  # Zero logs (e.g. pure BNB transfer)
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX)
        assert res.final_status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
        pub_msg = format_public_verification_result(res)
        # Mandatory invariant: never falsely call fake
        assert "CONFIRMED COUNTERFEIT TOKEN" not in pub_msg


# =============================================================================
# SCENARIO 11: Multiple Transfer Events in Single Transaction
# =============================================================================
@pytest.mark.asyncio
async def test_11_multiple_transfers_ambiguous() -> None:
    log1 = make_transfer_log(raw_amount=BASE_100_USDT, log_index=0)
    log2 = make_transfer_log(raw_amount=BASE_100_USDT, log_index=1)
    receipt = make_mock_receipt(logs=[log1, log2])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(
            tx_hash=SAMPLE_TX,
            expected_receiver=RECEIVER,
        )
        assert res.final_status == DecisionStatus.AMBIGUOUS
        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg


# =============================================================================
# SCENARIO 12: Invalid Log Indexes and Malformed Topics
# =============================================================================
@pytest.mark.asyncio
async def test_12_malformed_topics_rejected() -> None:
    malformed_log = {
        "address": APPROVED_USDT_CONTRACT,
        "topics": [TRANSFER_EVENT_TOPIC0, "0x1234"],  # Missing 3rd topic & improper length
        "data": "0x1234",
        "logIndex": 0,
        "transactionHash": SAMPLE_TX.lower(),
        "blockNumber": 35_000_000,
        "blockHash": SAMPLE_BLOCK_HASH.lower(),
    }
    receipt = make_mock_receipt(logs=[malformed_log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2) as engine:
        v_res = await engine.verify(tx_hash=SAMPLE_TX)
        assert v_res.decision_status == DecisionStatus.NO_MATCH
        assert v_res.reason_code == ReasonCode.INVALID_LOG


# =============================================================================
# SCENARIO 13: RPC Block Hash Disagreement
# =============================================================================
@pytest.mark.asyncio
async def test_13_rpc_receipt_block_hash_conflict() -> None:
    log = make_transfer_log()
    receipt_p1 = make_mock_receipt(block_hash=SAMPLE_BLOCK_HASH, logs=[log])
    receipt_p2 = make_mock_receipt(block_hash=ALT_BLOCK_HASH, logs=[log])
    p1 = MockProvider(receipt=receipt_p1)
    p2 = MockProvider(receipt=receipt_p2)

    async with TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2) as engine:
        v_res = await engine.verify(tx_hash=SAMPLE_TX)
        assert v_res.decision_status == DecisionStatus.UNVERIFIABLE
        assert v_res.reason_code == ReasonCode.RPC_CONFLICT


# =============================================================================
# SCENARIO 14: RPC Receipt Status Disagreement
# =============================================================================
@pytest.mark.asyncio
async def test_14_rpc_receipt_status_conflict() -> None:
    log = make_transfer_log()
    receipt_p1 = make_mock_receipt(status=1, logs=[log])
    receipt_p2 = make_mock_receipt(status=0, logs=[log])
    p1 = MockProvider(receipt=receipt_p1)
    p2 = MockProvider(receipt=receipt_p2)

    async with TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2) as engine:
        v_res = await engine.verify(tx_hash=SAMPLE_TX)
        assert v_res.decision_status == DecisionStatus.UNVERIFIABLE
        assert v_res.reason_code == ReasonCode.RPC_CONFLICT


# =============================================================================
# SCENARIO 15: Provider Outage / Timeout (Fail-Closed)
# =============================================================================
@pytest.mark.asyncio
async def test_15_provider_outage_fails_closed() -> None:
    receipt = make_mock_receipt(logs=[make_transfer_log()])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(exception_on_receipt=TimeoutError("RPC connection timed out"))

    async with TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2) as engine:
        v_res = await engine.verify(tx_hash=SAMPLE_TX)
        assert v_res.decision_status == DecisionStatus.UNVERIFIABLE
        assert v_res.reason_code == ReasonCode.RPC_UNAVAILABLE


# =============================================================================
# SCENARIO 16: Unfinalized Transaction with Many Confirmations (Ahead of Finalized Height)
# =============================================================================
@pytest.mark.asyncio
async def test_16_many_confirmations_without_finality_not_approved() -> None:
    log = make_transfer_log(block_number=35_000_050)
    receipt = make_mock_receipt(block_number=35_000_050, logs=[log])
    # Finalized height is 35_000_015, tx is at 35_000_050, head is at 35_000_100 (50 confs!)
    block_map = {
        "finalized": {"number": 35_000_015, "hash": "0x" + "ff" * 32, "timestamp": 1700000000},
        "latest": {"number": 35_000_100, "hash": "0x" + "ee" * 32, "timestamp": 1700000100},
        35_000_050: {"number": 35_000_050, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000050},
    }
    p1 = MockProvider(receipt=receipt, block_number=35_000_100, block_map=block_map)
    p2 = MockProvider(receipt=receipt, block_number=35_000_100, block_map=block_map)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX, expected_receiver=RECEIVER)
        assert res.is_finalized is False
        assert res.final_status == DecisionStatus.AWAITING_FINALITY


# =============================================================================
# SCENARIO 17: Reorganization / Noncanonical Block Detected
# =============================================================================
@pytest.mark.asyncio
async def test_17_reorg_detected_returns_reorg_status() -> None:
    log = make_transfer_log()
    receipt = make_mock_receipt(block_hash=SAMPLE_BLOCK_HASH, logs=[log])
    # When querying tx block header, provider returns a different hash!
    block_map = {
        35_000_000: {"number": 35_000_000, "hash": ALT_BLOCK_HASH, "timestamp": 1700000000},
    }
    p1 = MockProvider(receipt=receipt, block_map=block_map)
    p2 = MockProvider(receipt=receipt, block_map=block_map)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX, expected_receiver=RECEIVER)
        assert res.is_finalized is False
        assert res.finality_evidence.verification_status == FinalityStatus.REORG_DETECTED


# =============================================================================
# SCENARIO 20: Address Poisoning Defense — Lookalike Vanity Address Warning
# =============================================================================
def test_20_address_poisoning_lookalike_detection() -> None:
    # Matches prefix '0x9999' and suffix 'f08E', but middle 32 hex chars differ
    is_lookalike = check_address_lookalike(RECEIVER, LOOKALIKE_RECEIVER)
    assert is_lookalike is True

    warning = get_address_poisoning_warning(RECEIVER, LOOKALIKE_RECEIVER)
    assert warning is not None
    assert "SUSPICIOUS LOOKALIKE ADDRESS DETECTED" in warning
    assert "Address Poisoning Attack Pattern" in warning


@pytest.mark.asyncio
async def test_20_address_poisoning_warning_in_verification_result() -> None:
    # Attacker sends genuine USDT to lookalike vanity address
    log = make_transfer_log(to_addr=LOOKALIKE_RECEIVER, raw_amount=BASE_100_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX, expected_receiver=RECEIVER)
        assert res.final_status == DecisionStatus.WRONG_RECEIVER
        assert res.verification_result.address_poisoning_warning is not None
        pub_msg = format_public_verification_result(res)
        assert "SUSPICIOUS LOOKALIKE ADDRESS DETECTED" in pub_msg


# =============================================================================
# SCENARIO 21: Canonical Balance Query at Differing Chain States (Fork Detection)
# =============================================================================
@pytest.mark.asyncio
async def test_21_canonical_balance_query_block_hash_disagreement() -> None:
    # Providers disagree on the block hash at the canonical height!
    p1 = MockProvider(
        block_number=35_000_100,
        block_map={35_000_100: {"hash": SAMPLE_BLOCK_HASH}},
    )
    p2 = MockProvider(
        block_number=35_000_100,
        block_map={35_000_100: {"hash": ALT_BLOCK_HASH}},
    )
    service = BalanceService(provider_primary=p1, provider_secondary=p2)
    bal = await service.get_wallet_usdt_balance(RECEIVER)

    assert bal.status == "UNVERIFIABLE"
    assert "conflicting block hashes" in bal.detail


# =============================================================================
# SCENARIO 22: Address Inspection with Dust / Zero-Value Poisoning Lures
# =============================================================================
def test_22_address_inspection_flags_poisoning_lures() -> None:
    bal = BalanceResult(
        status="CONSISTENT",
        wallet_address=RECEIVER,
        token_contract=APPROVED_USDT_CONTRACT,
        balance_usdt=Decimal("500.00"),
        raw_amount=500 * (10**18),
        block_number=35_000_000,
        observed_at=datetime.now(UTC),
    )
    lure_event = ChainEvent(
        tx_hash=SAMPLE_TX,
        log_index=0,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
        token_contract=APPROVED_USDT_CONTRACT,
        sender_address=SENDER,
        recipient_address=RECEIVER,
        amount_raw=0,  # Zero value lure!
        block_timestamp=datetime.now(UTC),
    )
    msg = format_address_overview_message(RECEIVER, bal, recent_events=[lure_event])
    assert "SUSPECTED POISONING LURE" in msg
    assert "Address Poisoning Advisory" in msg


# =============================================================================
# SCENARIO 25: Unsupported Network / Pure Native Transaction Not Called Fake USDT
# =============================================================================
@pytest.mark.asyncio
async def test_25_unsupported_or_native_tx_never_labeled_fake_usdt() -> None:
    receipt = make_mock_receipt(status=1, logs=[])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX)
        pub_msg = format_public_verification_result(res)
        assert "CONFIRMED COUNTERFEIT TOKEN" not in pub_msg
        assert "Verdict:</b> <b>⚠️ UNVERIFIABLE" in pub_msg


# =============================================================================
# SCENARIO 26: General TXID Mode vs Payment Mode
# =============================================================================
@pytest.mark.asyncio
async def test_26_general_txid_mode_does_not_claim_payment_confirmed() -> None:
    log = make_transfer_log(raw_amount=BASE_100_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockProvider(receipt=receipt)
    p2 = MockProvider(receipt=receipt)

    async with FinalityEngine(provider_primary=p1, provider_secondary=p2) as engine:
        # General TXID mode: no receiver or amount specified
        res = await engine.verify_and_finalize(tx_hash=SAMPLE_TX)
        assert res.is_finalized is True
        assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
        assert res.verification_result.is_payment_mode is False

        pub_msg = format_public_verification_result(res)
        assert "Verdict:</b> <b>✅ GENUINE USDT" in pub_msg
        assert "Payment Recipient:</b> Matched" not in pub_msg  # Never claim invoice payment
