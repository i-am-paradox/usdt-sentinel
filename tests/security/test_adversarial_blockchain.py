"""Adversarial and security test suite: Blockchain Verification & Finality Engine.

Mandatory Audit Scenarios Covered:
1. Genuine finalized USDT transfer is accepted.
2. Fake USDT contract is rejected.
3. Identical token symbol with wrong contract is rejected.
4. Wrong recipient is rejected.
5. Wrong exact amount is rejected.
6. Zero-value transfer is rejected.
7. Failed transaction cannot be accepted.
8. Missing receipt remains pending/unverifiable.
9. Malformed event topics are rejected.
10. Multiple transfer logs cannot cause ambiguous acceptance.
11. RPC disagreement fails closed.
12. One RPC provider unavailable prevents approval.
13. Unfinalized transfer cannot mark invoice PAID / remains unfinalized.
14. Conflicting block evidence cannot pass (reorg detection).
"""

from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest

from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    TRANSFER_EVENT_TOPIC0,
    WATCH_RECEIVING_WALLET,
)
from guardian.verification.finality import (
    FinalityEngine,
    FinalityStatus,
)
from guardian.verification.models import (
    DecisionStatus,
    ReasonCode,
)
from guardian.verification.service import TransactionVerificationEngine

SAMPLE_TX = "0x" + "a1" * 32
SAMPLE_BLOCK_HASH = "0x" + "b2" * 32
ALT_BLOCK_HASH = "0x" + "c3" * 32
SENDER_ADDR = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
FAKE_TOKEN_CONTRACT = "0x1111111111111111111111111111111111111111"
WRONG_RECEIVER = "0x2222222222222222222222222222222222222222"


def _make_transfer_log(
    contract: str = APPROVED_USDT_CONTRACT,
    sender: str = SENDER_ADDR,
    receiver: str = WATCH_RECEIVING_WALLET,
    raw_amount: int = 100_000_000_000_000_000_000,  # 100 USDT
    log_index: int = 0,
    tx_hash: str = SAMPLE_TX,
    block_hash: str = SAMPLE_BLOCK_HASH,
    block_number: int = 40_000_000,
) -> dict:
    sender_padded = "0x000000000000000000000000" + sender[2:].lower()
    receiver_padded = "0x000000000000000000000000" + receiver[2:].lower()
    amount_hex = "0x" + hex(raw_amount)[2:].zfill(64)

    return {
        "address": contract,
        "topics": [
            TRANSFER_EVENT_TOPIC0,
            sender_padded,
            receiver_padded,
        ],
        "data": amount_hex,
        "logIndex": log_index,
        "transactionHash": tx_hash,
        "blockHash": block_hash,
        "blockNumber": block_number,
    }


def _make_receipt(
    status: int = 1,
    logs: list[dict] | None = None,
    tx_hash: str = SAMPLE_TX,
    block_number: int = 40_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
) -> dict:
    if logs is None:
        logs = [_make_transfer_log(block_number=block_number, block_hash=block_hash)]
    return {
        "transactionHash": tx_hash,
        "status": status,
        "blockNumber": block_number,
        "blockHash": block_hash,
        "logs": logs,
    }


def _setup_mock_providers(receipt_p1: dict | None, receipt_p2: dict | None):
    p1 = AsyncMock()
    p2 = AsyncMock()
    p1.get_chain_id.return_value = BSC_MAINNET_CHAIN_ID
    p2.get_chain_id.return_value = BSC_MAINNET_CHAIN_ID
    p1.get_transaction_receipt.return_value = receipt_p1
    p2.get_transaction_receipt.return_value = receipt_p2
    p1.sanitized_url = "https://rpc1.local"
    p2.sanitized_url = "https://rpc2.local"

    head_block = {"number": 40_000_020, "hash": "0xhead01", "timestamp": 1700000100}
    finalized_block = {"number": 40_000_018, "hash": "0xfinalized01", "timestamp": 1700000090}

    def _mock_get_block(arg: Any) -> dict[str, Any]:
        if arg == "latest":
            return head_block
        if arg == "finalized":
            return finalized_block
        return {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}

    p1.get_block.side_effect = _mock_get_block
    p2.get_block.side_effect = _mock_get_block
    return p1, p2


@pytest.mark.asyncio
async def test_case_01_genuine_finalized_usdt_transfer_accepted():
    """Case 1: Genuine finalized USDT transfer matching receiver, contract,
    and depth is accepted.
    """
    receipt = _make_receipt(status=1)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("100"),
    )

    assert result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.FINALIZED
    assert result.verification_result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert result.primary_matched_transfer is not None
    assert result.primary_matched_transfer.raw_amount == 100_000_000_000_000_000_000
    assert result.finality_evidence.confirmations >= 15


@pytest.mark.asyncio
async def test_case_02_fake_usdt_contract_rejected():
    """Case 2: Fake smart contract emitting Transfer event is rejected."""
    fake_log = _make_transfer_log(contract=FAKE_TOKEN_CONTRACT)
    receipt = _make_receipt(status=1, logs=[fake_log])
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER
    assert len(result.all_transfers) == 0


@pytest.mark.asyncio
async def test_case_03_identical_symbol_wrong_contract_rejected():
    """Case 3: Scam token with cosmetic 'USDT' symbol but wrong address is rejected."""
    fake_usdt_addr = "0xB0B0b0b0b0b0b0B0B0B0b0B0b0B0B0b0B0B0b0b0"
    fake_log = _make_transfer_log(contract=fake_usdt_addr)
    receipt = _make_receipt(status=1, logs=[fake_log])
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER


@pytest.mark.asyncio
async def test_case_04_wrong_recipient_rejected():
    """Case 4: USDT transfer to an unmonitored recipient is rejected."""
    wrong_log = _make_transfer_log(receiver=WRONG_RECEIVER)
    receipt = _make_receipt(status=1, logs=[wrong_log])
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_RECEIVER


@pytest.mark.asyncio
async def test_case_05_wrong_exact_amount_rejected():
    """Case 5: Genuine USDT transfer with amount mismatch is rejected."""
    receipt = _make_receipt(status=1)  # has 100 USDT
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("50.00"),  # expects 50, receipt has 100
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.AMOUNT_MISMATCH


@pytest.mark.asyncio
async def test_case_06_zero_value_transfer_rejected():
    """Case 6: Zero-value transfer attack is rejected."""
    zero_log = _make_transfer_log(raw_amount=0)
    receipt = _make_receipt(status=1, logs=[zero_log])
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.ZERO_VALUE


@pytest.mark.asyncio
async def test_case_07_failed_transaction_cannot_be_accepted():
    """Case 7: Reverted transaction (status 0) cannot be accepted."""
    receipt = _make_receipt(status=0)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.FAILED_TRANSACTION
    assert result.reason_code == ReasonCode.TRANSACTION_FAILED_ON_CHAIN


@pytest.mark.asyncio
async def test_case_08_missing_receipt_remains_pending():
    """Case 8: Unmined transaction with no receipt remains PENDING."""
    p1, p2 = _setup_mock_providers(None, None)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.PENDING
    assert result.reason_code == ReasonCode.RECEIPT_UNAVAILABLE


@pytest.mark.asyncio
async def test_case_09_malformed_event_topics_rejected():
    """Case 9: Malformed Transfer topics (truncated topic list or corrupted data) are rejected."""
    malformed_log = {
        "address": APPROVED_USDT_CONTRACT,
        "topics": [TRANSFER_EVENT_TOPIC0],  # Missing indexed from/to topics
        "data": "0x1234",
        "logIndex": 0,
        "transactionHash": SAMPLE_TX,
        "blockHash": SAMPLE_BLOCK_HASH,
        "blockNumber": 40_000_000,
    }
    receipt = _make_receipt(status=1, logs=[malformed_log])
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.INVALID_LOG


@pytest.mark.asyncio
async def test_case_10_multiple_transfer_logs_ambiguous():
    """Case 10: Multiple transfers to the same receiver without log index
    fails closed with AMBIGUOUS.
    """
    log_0 = _make_transfer_log(raw_amount=100_000_000_000_000_000_000, log_index=0)
    log_1 = _make_transfer_log(raw_amount=100_000_000_000_000_000_000, log_index=1)
    receipt = _make_receipt(status=1, logs=[log_0, log_1])
    p1, p2 = _setup_mock_providers(receipt, receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("100"),
    )

    assert result.decision_status == DecisionStatus.AMBIGUOUS
    assert result.reason_code == ReasonCode.AMBIGUOUS_TRANSFERS
    assert len(result.matching_transfers) == 2


@pytest.mark.asyncio
async def test_case_11_rpc_disagreement_fails_closed():
    """Case 11: Providers disagreeing on block number or status fail closed."""
    receipt_p1 = _make_receipt(status=1, block_number=40_000_000)
    receipt_p2 = _make_receipt(status=1, block_number=40_000_001)  # Mismatch!
    p1, p2 = _setup_mock_providers(receipt_p1, receipt_p2)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_CONFLICT
    assert not result.rpc_agreement


@pytest.mark.asyncio
async def test_case_12_one_rpc_provider_unavailable():
    """Case 12: If one provider times out or throws an error, approval is blocked."""
    receipt = _make_receipt(status=1)
    p1, p2 = _setup_mock_providers(receipt, receipt)
    p2.get_transaction_receipt.side_effect = TimeoutError("RPC Secondary timeout")

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_UNAVAILABLE
    assert not result.rpc_agreement


@pytest.mark.asyncio
async def test_case_13_unfinalized_transfer_remains_unfinalized():
    """Case 13: Transfer with insufficient confirmations (<15 blocks) cannot be finalized."""
    receipt = _make_receipt(status=1, block_number=40_000_000)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    # Latest block is only 5 blocks ahead (depth = 6 < 15 required)
    shallow_head = {"number": 40_000_005, "hash": "0xhead_shallow", "timestamp": 1700000050}
    shallow_final = {"number": 40_000_003, "hash": "0xfinal_shallow", "timestamp": 1700000030}

    def _mock_shallow(arg: Any) -> dict[str, Any]:
        if arg == "latest":
            return shallow_head
        if arg == "finalized":
            return shallow_final
        return {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}

    p1.get_block.side_effect = _mock_shallow
    p2.get_block.side_effect = _mock_shallow

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
        required_confirmations=15,
    )

    assert not result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.AWAITING_FINALITY
    assert result.finality_evidence.confirmations == 6
    assert result.finality_evidence.required_confirmations == 15


@pytest.mark.asyncio
async def test_case_14_conflicting_block_evidence_reorg_detected():
    """Case 14: Conflicting block hash between receipt and chain head indicates chain reorg."""
    receipt = _make_receipt(status=1, block_number=40_000_000, block_hash=SAMPLE_BLOCK_HASH)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    # Chain at block 40_000_000 now has ALT_BLOCK_HASH (reorg branch)
    reorg_block = {"number": 40_000_000, "hash": ALT_BLOCK_HASH, "timestamp": 1700000000}
    head_block = {"number": 40_000_020, "hash": "0xhead_reorg", "timestamp": 1700000100}

    def _mock_reorg(arg: Any) -> dict[str, Any]:
        if arg in ("latest", "finalized"):
            return head_block
        return reorg_block

    p1.get_block.side_effect = _mock_reorg
    p2.get_block.side_effect = _mock_reorg

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert not result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.REORG_DETECTED


@pytest.mark.asyncio
async def test_case_15_bep126_finalized_canonical_chain_verified():
    """Case 15: Transaction at or below both providers' BEP-126 finalized block is finalized."""
    receipt = _make_receipt(status=1, block_number=40_000_000, block_hash=SAMPLE_BLOCK_HASH)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    head_a = {"number": 40_000_025, "hash": "0xhead_a", "timestamp": 1700000100}
    head_b = {"number": 40_000_026, "hash": "0xhead_b", "timestamp": 1700000102}
    finalized_a = {"number": 40_000_018, "hash": "0xfin_a", "timestamp": 1700000090}
    finalized_b = {"number": 40_000_019, "hash": "0xfin_b", "timestamp": 1700000092}

    p1.get_block.side_effect = lambda arg: (
        head_a
        if arg == "latest"
        else finalized_a
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )
    p2.get_block.side_effect = lambda arg: (
        head_b
        if arg == "latest"
        else finalized_b
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("100"),
    )

    assert result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.FINALIZED
    assert result.finality_evidence.provider_evidence["primary_finalized_block"] == 40_000_018
    assert result.finality_evidence.provider_evidence["secondary_finalized_block"] == 40_000_019
    assert result.finality_evidence.provider_evidence["canonical_finalized_block"] == 40_000_018
    assert result.finality_evidence.provider_evidence["is_canonical_finalized"] is True


@pytest.mark.asyncio
async def test_case_16_depth_exceeded_but_not_in_finalized_chain_remains_awaiting():
    """Case 16: Depth >= 15 satisfied, but block > finalized_height -> NOT finalized (awaiting)."""
    # Block is 40_000_010. Latest head is 40_000_030 -> depth = 21 (>= 15 required)
    # But validator finalized height is only 40_000_005 (< 40_000_010)!
    receipt = _make_receipt(status=1, block_number=40_000_010, block_hash=SAMPLE_BLOCK_HASH)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    head = {"number": 40_000_030, "hash": "0xhead_deep", "timestamp": 1700000100}
    slow_finalized = {"number": 40_000_005, "hash": "0xfin_slow", "timestamp": 1700000050}

    p1.get_block.side_effect = lambda arg: (
        head
        if arg == "latest"
        else slow_finalized
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )
    p2.get_block.side_effect = lambda arg: (
        head
        if arg == "latest"
        else slow_finalized
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
        required_confirmations=15,
    )

    # Must NOT be finalized even though confirmations = 21 >= 15!
    assert not result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.AWAITING_FINALITY
    assert result.finality_evidence.confirmations == 21
    assert result.finality_evidence.provider_evidence["is_canonical_finalized"] is False


@pytest.mark.asyncio
async def test_case_17_finalized_block_fork_disagreement_reorg_detected():
    """Case 17: Both providers report same finalized block number but different block hashes."""
    receipt = _make_receipt(status=1, block_number=40_000_000, block_hash=SAMPLE_BLOCK_HASH)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    head = {"number": 40_000_020, "hash": "0xhead01", "timestamp": 1700000100}
    finalized_p1 = {"number": 40_000_015, "hash": "0x" + "11" * 32, "timestamp": 1700000080}
    finalized_p2 = {"number": 40_000_015, "hash": "0x" + "22" * 32, "timestamp": 1700000080}

    p1.get_block.side_effect = lambda arg: (
        head
        if arg == "latest"
        else finalized_p1
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )
    p2.get_block.side_effect = lambda arg: (
        head
        if arg == "latest"
        else finalized_p2
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert not result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.REORG_DETECTED
    assert result.finality_evidence.provider_evidence.get("finalized_fork_detected") is True


@pytest.mark.asyncio
async def test_case_18_finalized_height_severe_divergence_unverifiable():
    """Case 18: Providers diverge wildly on finalized block height (>50 blocks) -> UNVERIFIABLE."""
    receipt = _make_receipt(status=1, block_number=40_000_000, block_hash=SAMPLE_BLOCK_HASH)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    head = {"number": 40_000_150, "hash": "0xhead01", "timestamp": 1700000100}
    finalized_p1 = {"number": 40_000_120, "hash": "0xfin1", "timestamp": 1700000090}
    # Divergence diff = 110 > 50 blocks
    finalized_p2 = {"number": 40_000_010, "hash": "0xfin2", "timestamp": 1700000010}

    p1.get_block.side_effect = lambda arg: (
        head
        if arg == "latest"
        else finalized_p1
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )
    p2.get_block.side_effect = lambda arg: (
        head
        if arg == "latest"
        else finalized_p2
        if arg == "finalized"
        else {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}
    )

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert not result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.UNVERIFIABLE


@pytest.mark.asyncio
async def test_case_19_finality_api_unavailable_fails_closed_unverifiable():
    """Case 19: Finality API fails or throws on provider -> fails closed (UNVERIFIABLE)."""
    receipt = _make_receipt(status=1, block_number=40_000_000, block_hash=SAMPLE_BLOCK_HASH)
    p1, p2 = _setup_mock_providers(receipt, receipt)

    head = {"number": 40_000_020, "hash": "0xhead01", "timestamp": 1700000100}

    def _mock_p1(arg: Any):
        if arg == "latest":
            return head
        if arg == "finalized":
            raise RuntimeError("RPC method eth_getBlockByNumber('finalized') unsupported by node")
        return {"number": arg, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000}

    p1.get_block.side_effect = _mock_p1

    engine = FinalityEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify_and_finalize(
        tx_hash=SAMPLE_TX,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert not result.is_finalized
    assert result.finality_evidence.verification_status == FinalityStatus.UNVERIFIABLE
