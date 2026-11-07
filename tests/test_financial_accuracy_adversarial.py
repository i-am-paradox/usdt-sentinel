"""Adversarial Financial-Grade Accuracy Regression Suite (Phase 7).

PRIMARY OBJECTIVE:
Eliminate false-positive GENUINE verdicts, incorrect amounts, wrong recipients,
incorrect blockchain finality, and misleading network/token identification across
all supported networks (BSC, Ethereum, TRON).

INVARIANT UNDER TEST:
ZERO FALSE GENUINE RESULTS across the entire adversarial corpus.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

from guardian.blockchain.adapters.ethereum import EthereumAdapter
from guardian.blockchain.adapters.tron import TronAdapter
from guardian.domain.networks import tron_hex_to_base58
from guardian.verification.finality import (
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
)
from guardian.verification.models import (
    DecisionStatus,
    ReasonCode,
    VerificationResult,
)
from guardian.verification.parser import base_units_to_usdt, usdt_to_base_units

AUDIT_DIR = Path(__file__).resolve().parent.parent / "docs" / "audit_evidence" / "contradictory_txs"


# ==============================================================================
# PHASE 1 & 7: INDEPENDENT FORENSIC REPRODUCTION OF CONTRADICTORY TXS
# ==============================================================================


def test_ethereum_contradictory_tx_independent_decoding():
    """Verify Ethereum TX 0x6101a6... ground truth against independent RPC raw evidence."""
    receipt_file = AUDIT_DIR / "ethereum_tx_receipt_publicnode.json"
    assert receipt_file.exists(), "Raw PublicNode audit evidence missing"

    raw_receipt = json.loads(receipt_file.read_text(encoding="utf-8"))

    # 1. Independent extraction without calling production adapter
    raw_hash = raw_receipt["transactionHash"]
    assert raw_hash.lower() == "0x6101a626f3828e13b405283d079c3067da73c4be5bb1a89cbade9917e6a8e968"
    raw_block = int(raw_receipt["blockNumber"], 16)
    assert raw_block == 26201949, f"Expected block 26201949, got {raw_block}"
    assert raw_receipt["status"] == "0x1"

    # Transfer log index 4
    log = raw_receipt["logs"][0]
    raw_log_index = int(log["logIndex"], 16)
    assert raw_log_index == 4

    # Contract check: Official Tether USD₮
    raw_contract = log["address"].lower()
    assert raw_contract == "0xdac17f958d2ee523a2206206994597c13d831ec7"

    # Amount check: 0x12a05f200 = 5,000,000,000 base units (6 decimals) = 5,000 USDT
    raw_data_int = int(log["data"], 16)
    assert raw_data_int == 5000000000
    independent_amount = base_units_to_usdt(raw_data_int, decimals=6)
    assert independent_amount == Decimal("5000.000000")

    # 2. Feed into production EthereumAdapter decoder
    adapter = EthereumAdapter()
    decoded_transfers, unapproved_count, zero_count = adapter._decode_receipt_transfers(raw_receipt)

    assert len(decoded_transfers) == 1
    assert unapproved_count == 0
    assert zero_count == 0

    dt = decoded_transfers[0]
    assert dt.block_number == 26201949
    assert dt.log_index == 4
    assert dt.amount_usdt == Decimal("5000.000000")
    assert dt.raw_amount == 5000000000
    assert dt.from_address.lower() == "0xcf8c04cd27bb6a026cb1cc96ff83d6cf11291ce1"
    assert dt.to_address.lower() == "0x43b719b9c6cf849dca549765ba1af00f3dfc4ac1"

    # Reject the earlier erroneous report
    assert dt.amount_usdt != Decimal("50.000000"), "Erroneous mock report must NOT match"
    assert dt.block_number != 19753072, "Erroneous mock block must NOT match"


def test_tron_contradictory_tx_independent_decoding():
    """Verify TRON TX 6b257d... ground truth against independent TronGrid raw evidence."""
    tx_file = AUDIT_DIR / "tron_tx_info_trongrid.json"
    assert tx_file.exists(), "Raw TronGrid audit evidence missing"

    raw_tx = json.loads(tx_file.read_text(encoding="utf-8"))

    # 1. Independent extraction
    tx_id = raw_tx["id"]
    assert tx_id == "6b257dba0df0dc670e657c0063ee21c3b093a28a74952b46e0147bcdc5450afb"
    raw_block = raw_tx["blockNumber"]
    assert raw_block == 87147933
    assert raw_tx["receipt"]["result"] == "SUCCESS"

    log = raw_tx["log"][0]
    raw_contract_hex = "41" + log["address"]
    contract_base58 = tron_hex_to_base58(raw_contract_hex)
    assert contract_base58 == "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

    # Amount: 0xce6282c40 = 55,401,000,000 base units (6 decimals) = 55,401 USDT
    raw_data_int = int(log["data"], 16)
    assert raw_data_int == 55401000000
    independent_amount = base_units_to_usdt(raw_data_int, decimals=6)
    assert independent_amount == Decimal("55401.000000")

    # 2. Feed into production TronAdapter decoder
    adapter = TronAdapter()
    decoded_transfers, unapproved_count, zero_count = adapter._decode_tron_transfers(raw_tx)

    assert len(decoded_transfers) == 1
    assert unapproved_count == 0
    assert zero_count == 0

    dt = decoded_transfers[0]
    assert dt.block_number == 87147933
    assert dt.log_index == 0
    assert dt.amount_usdt == Decimal("55401.000000")
    assert dt.raw_amount == 55401000000
    assert dt.from_address == "TCNE486gvbqQntKP2B46pNqntQwT6CWDgK"
    assert dt.to_address == "TUwQkNyMSpzCaUFGAinfWCxPPBLAauteqZ"

    # Reject earlier erroneous report
    assert dt.amount_usdt != Decimal("100.000000"), "Erroneous mock report must NOT match"
    assert dt.block_number != 60100000, "Erroneous mock block must NOT match"


# ==============================================================================
# PHASE 7: ADVERSARIAL ACCURACY TESTS (ZERO FALSE GENUINES)
# ==============================================================================


@pytest.mark.asyncio
async def test_zero_value_transfer_rejected_across_all_adapters():
    """Verify that zero-value token transfers are strictly rejected from positive verification."""
    # Ethereum
    eth_adapter = EthereumAdapter()
    receipt_zero = {
        "status": "0x1",
        "blockNumber": "0x100",
        "blockHash": "0x" + "aa" * 32,
        "transactionHash": "0x" + "11" * 32,
        "logs": [
            {
                "address": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                "topics": [
                    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                    "0x000000000000000000000000cf8c04cd27bb6a026cb1cc96ff83d6cf11291ce1",
                    "0x00000000000000000000000043b719b9c6cf849dca549765ba1af00f3dfc4ac1",
                ],
                "data": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "logIndex": "0x0",
            }
        ],
    }
    transfers, unapproved, zero_cnt = eth_adapter._decode_receipt_transfers(receipt_zero)
    assert len(transfers) == 0, "Zero-value transfer must not be included in eligible transfers"
    assert zero_cnt == 1

    # TRON
    tron_adapter = TronAdapter()
    tron_tx_zero = {
        "id": "11" * 32,
        "blockNumber": 500000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": "a614f803b6fd780986a42c78ec9c7f77e6ded13c",
                "topics": [
                    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                    "0000000000000000000000001a4ab2927d8b6d4a62cb03a50198e503cc4762ac",
                    "000000000000000000000000d0135d218664fd521ed0fd19790c16de1aea8567",
                ],
                "data": "0000000000000000000000000000000000000000000000000000000000000000",
            }
        ],
    }
    t_transfers, t_unapproved, t_zero_cnt = tron_adapter._decode_tron_transfers(tron_tx_zero)
    assert len(t_transfers) == 0
    assert t_zero_cnt == 1


def test_counterfeit_unapproved_token_emitter_rejected():
    """Verify that transfers emitted by non-approved contracts are flagged as counterfeit."""
    eth_adapter = EthereumAdapter()
    # Fake token contract
    receipt_fake = {
        "status": "0x1",
        "blockNumber": "0x100",
        "blockHash": "0x" + "aa" * 32,
        "transactionHash": "0x" + "11" * 32,
        "logs": [
            {
                "address": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "topics": [
                    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                    "0x000000000000000000000000cf8c04cd27bb6a026cb1cc96ff83d6cf11291ce1",
                    "0x00000000000000000000000043b719b9c6cf849dca549765ba1af00f3dfc4ac1",
                ],
                "data": "0x000000000000000000000000000000000000000000000000000000003b9aca00",
                "logIndex": "0x0",
            }
        ],
    }
    transfers, unapproved, zero_cnt = eth_adapter._decode_receipt_transfers(receipt_fake)
    assert len(transfers) == 0, "Counterfeit token transfers must be excluded"
    assert unapproved == 1, "Must count unapproved transfers"


def test_top_level_recipient_substitution_prohibited():
    """Verify top-level recipient is NEVER substituted for token transfer recipient."""
    receipt = {
        "status": "0x1",
        "blockNumber": "0x100",
        "blockHash": "0x" + "aa" * 32,
        "transactionHash": "0x" + "11" * 32,
        "to": "0x7a250d5630b4cf539739df2c5dacb4c659f2488d",  # Uniswap Router (top-level tx to)
        "logs": [
            {
                "address": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                "topics": [
                    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                    "0x000000000000000000000000cf8c04cd27bb6a026cb1cc96ff83d6cf11291ce1",
                    # Actual receiver:
                    "0x00000000000000000000000043b719b9c6cf849dca549765ba1af00f3dfc4ac1",
                ],
                "data": "0x000000000000000000000000000000000000000000000000000000003b9aca00",
                "logIndex": "0x0",
            }
        ],
    }
    adapter = EthereumAdapter()
    transfers, _, _ = adapter._decode_receipt_transfers(receipt)
    assert len(transfers) == 1
    # The receiver MUST be the log topic recipient, NOT the Uniswap Router
    assert transfers[0].to_address.lower() != "0x7a250d5630b4cf539739df2c5dacb4c659f2488d", (
        "Prohibited top-level recipient substitution!"
    )
    assert transfers[0].to_address.lower() == "0x43b719b9c6cf849dca549765ba1af00f3dfc4ac1"


def test_reverted_execution_rejected_fail_closed():
    """Verify that reverted transactions (status 0 or FAILED) never issue GENUINE verdicts."""
    v_res_eth_failed = VerificationResult(
        transaction_hash="0x" + "11" * 32,
        decision_status=DecisionStatus.FAILED_TRANSACTION,
        reason_code=ReasonCode.TRANSACTION_FAILED_ON_CHAIN,
        transaction_status=0,
        rpc_agreement=True,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=100,
        required_confirmations=15,
        evidence_digest="test",
    )
    res = FinalizedVerificationResult(verification_result=v_res_eth_failed, finality_evidence=f_evi)
    assert res.final_status == DecisionStatus.FAILED_TRANSACTION
    assert "FAILED" in res.verdict_headline
    assert res.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED


def test_reorg_and_rpc_disagreement_fail_closed():
    """Verify that block hash mismatch (reorganization) or provider conflict yields UNVERIFIABLE."""
    # Case 1: Reorg detected
    v_res = VerificationResult(
        transaction_hash="0x" + "11" * 32,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        block_number=100,
        block_hash="0x" + "aa" * 32,
        rpc_agreement=True,
    )
    f_evi_reorg = FinalizedEvidence(
        verification_status=FinalityStatus.REORG_DETECTED,
        confirmations=10,
        required_confirmations=15,
        evidence_digest="test",
    )
    res_reorg = FinalizedVerificationResult(
        verification_result=v_res, finality_evidence=f_evi_reorg
    )
    assert res_reorg.final_status == DecisionStatus.UNVERIFIABLE
    assert res_reorg.final_reason_code == ReasonCode.RPC_CONFLICT

    # Case 2: rpc_agreement = False
    v_res_conflict = VerificationResult(
        transaction_hash="0x" + "11" * 32,
        decision_status=DecisionStatus.UNVERIFIABLE,
        reason_code=ReasonCode.RPC_CONFLICT,
        block_number=100,
        block_hash="0x" + "aa" * 32,
        rpc_agreement=False,
    )
    f_evi_ok = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        confirmations=20,
        required_confirmations=15,
        evidence_digest="test",
    )
    res_conflict = FinalizedVerificationResult(
        verification_result=v_res_conflict, finality_evidence=f_evi_ok
    )
    assert res_conflict.final_status == DecisionStatus.UNVERIFIABLE


def test_unfinalized_blocks_yield_awaiting_finality_never_genuine():
    """Verify that unfinalized / unsolidified blocks produce AWAITING_FINALITY, never GENUINE."""
    v_res = VerificationResult(
        transaction_hash="0x" + "11" * 32,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        block_number=100,
        block_hash="0x" + "aa" * 32,
        rpc_agreement=True,
    )
    f_evi_pending = FinalizedEvidence(
        verification_status=FinalityStatus.AWAITING_FINALITY,
        confirmations=3,
        required_confirmations=15,
        evidence_digest="test",
    )
    res_pending = FinalizedVerificationResult(
        verification_result=v_res, finality_evidence=f_evi_pending
    )
    assert res_pending.final_status == DecisionStatus.AWAITING_FINALITY
    assert res_pending.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert "AWAITING FINALITY" in res_pending.verdict_headline


def test_missing_transaction_returns_not_found_not_fake():
    """Verify transactions absent from a queried chain produce TRANSACTION_NOT_FOUND, not FAKE."""
    v_res_not_found = VerificationResult(
        transaction_hash="0x" + "99" * 32,
        decision_status=DecisionStatus.TRANSACTION_NOT_FOUND,
        reason_code=ReasonCode.TRANSACTION_NOT_FOUND,
        rpc_agreement=True,
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.NOT_MATCHED,
        evidence_digest="none",
    )
    res = FinalizedVerificationResult(verification_result=v_res_not_found, finality_evidence=f_evi)
    assert res.final_status == DecisionStatus.TRANSACTION_NOT_FOUND
    assert res.final_reason_code == ReasonCode.TRANSACTION_NOT_FOUND
    assert "TRANSACTION NOT FOUND" in res.verdict_headline
    assert "FAKE" not in res.verdict_headline


def test_integer_safe_arithmetic_precision():
    """Verify strict integer-safe arithmetic without floating point imprecision."""
    # Test 6 decimals (Ethereum, TRON)
    assert usdt_to_base_units(Decimal("1.000001"), decimals=6) == 1000001
    assert base_units_to_usdt(1000001, decimals=6) == Decimal("1.000001")

    # Test 18 decimals (BSC)
    assert usdt_to_base_units(Decimal("1.000000000000000001"), decimals=18) == 1000000000000000001
    assert base_units_to_usdt(1000000000000000001, decimals=18) == Decimal("1.000000000000000001")

    # Large values
    large_usdt = Decimal("1000000000.500000")
    base_large = usdt_to_base_units(large_usdt, decimals=6)
    assert base_large == 1000000000500000
    assert base_units_to_usdt(base_large, decimals=6) == large_usdt
