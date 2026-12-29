"""Regression tests for BSCProviderClient and verification/finality hardening."""

from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest

from guardian.blockchain.client import (
    BSCProviderClient,
    MalformedResponseError,
    TransientRPCError,
)
from guardian.blockchain.models import ProviderId
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    TRANSFER_EVENT_TOPIC0,
    WATCH_RECEIVING_WALLET,
)
from guardian.verification.decoder import decode_transfer_logs
from guardian.verification.finality import FinalityEngine, FinalityStatus
from guardian.verification.models import DecisionStatus, ReasonCode
from guardian.verification.service import TransactionVerificationEngine, _compare_receipt_logs

SAMPLE_TX_HASH = "0x" + "11" * 32
SAMPLE_BLOCK_HASH = "0x" + "aa" * 32
SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
BASE_18_USDT = 18 * (10**18)


def _make_transfer_log(
    *,
    contract: str = APPROVED_USDT_CONTRACT,
    from_addr: str = SENDER_WALLET,
    to_addr: str = WATCH_RECEIVING_WALLET,
    raw_amount: int = BASE_18_USDT,
    log_index: Any = 0,
    tx_hash: str = SAMPLE_TX_HASH,
    block_number: Any = 35_000_000,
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
        "transactionHash": tx_hash,
        "blockNumber": block_number,
        "blockHash": block_hash,
    }


def _make_receipt(
    *,
    tx_hash: str = SAMPLE_TX_HASH,
    status: Any = 1,
    block_number: Any = 35_000_000,
    block_hash: Any = SAMPLE_BLOCK_HASH,
    logs: Any = None,
) -> dict[str, Any]:
    return {
        "transactionHash": tx_hash,
        "blockNumber": block_number,
        "blockHash": block_hash,
        "status": status,
        "logs": [] if logs is None else logs,
        "from": SENDER_WALLET,
        "to": APPROVED_USDT_CONTRACT,
    }


class _StubBSCProvider:
    def __init__(
        self,
        *,
        endpoint_url: str = "https://rpc.example/v1/abcdef1234567890abcdef",
        sanitized_url: str = "https://rpc.example/v1/***",
        chain_id: Any = BSC_MAINNET_CHAIN_ID,
        receipt: Any = None,
        blocks: dict[Any, Any] | None = None,
        block_error: Exception | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.sanitized_url = sanitized_url
        self.provider_id = ProviderId.PRIMARY
        self._chain_id = chain_id
        self._receipt = receipt
        self._blocks = blocks or {}
        self._block_error = block_error

    async def get_chain_id(self) -> Any:
        return self._chain_id

    async def get_transaction_receipt(self, tx_hash: str) -> Any:
        return self._receipt

    async def get_block(self, identifier: int | str = "latest") -> Any:
        if self._block_error is not None:
            raise self._block_error
        return self._blocks[identifier]

    async def close(self) -> None:
        pass


@pytest.mark.asyncio
async def test_client_rejects_bool_in_chain_id_block_number_and_receipt() -> None:
    client = BSCProviderClient("https://bsc.example.org", max_attempts=1)
    client._w3 = AsyncMock()

    async def _bool_chain_id() -> bool:
        return True

    client._w3.eth.chain_id = _bool_chain_id()
    with pytest.raises(MalformedResponseError):
        await client.get_chain_id()

    async def _bool_block_num() -> bool:
        return True

    client._w3.eth.block_number = _bool_block_num()
    with pytest.raises(MalformedResponseError):
        await client.get_block_number()

    client._w3.eth.get_block = AsyncMock(
        return_value={"number": True, "hash": b"\xaa" * 32, "timestamp": 1700000000}
    )
    with pytest.raises(MalformedResponseError):
        await client.get_block(100)

    client._w3.eth.get_transaction_receipt = AsyncMock(
        return_value={
            "transactionHash": SAMPLE_TX_HASH,
            "blockNumber": True,
            "blockHash": SAMPLE_BLOCK_HASH,
            "status": True,
            "logs": [],
        }
    )
    with pytest.raises(MalformedResponseError):
        await client.get_transaction_receipt(SAMPLE_TX_HASH)


@pytest.mark.asyncio
async def test_client_get_block_normalizes_raw_32_byte_hash() -> None:
    client = BSCProviderClient("https://bsc.example.org", max_attempts=1)
    client._w3 = AsyncMock()
    client._w3.eth.get_block = AsyncMock(
        return_value={"number": 100, "hash": b"\xab" * 32, "timestamp": 1700000000}
    )
    block = await client.get_block(100)
    assert block["number"] == 100
    assert block["hash"] == "0x" + "ab" * 32


@pytest.mark.asyncio
async def test_client_receipt_and_logs_handle_hex_indices_and_none_logs() -> None:
    client = BSCProviderClient("https://bsc.example.org", max_attempts=1)
    client._w3 = AsyncMock()

    client._w3.eth.get_transaction_receipt = AsyncMock(
        return_value={
            "transactionHash": SAMPLE_TX_HASH,
            "blockNumber": 100,
            "blockHash": SAMPLE_BLOCK_HASH,
            "status": 1,
            "logs": None,
        }
    )
    receipt = await client.get_transaction_receipt(SAMPLE_TX_HASH)
    assert receipt is not None
    assert receipt["logs"] == []

    client._w3.eth.get_logs = AsyncMock(
        return_value=[
            {
                "address": APPROVED_USDT_CONTRACT.lower(),
                "topics": [TRANSFER_EVENT_TOPIC0],
                "data": b"\x00" * 32,
                "blockNumber": "0x64",
                "blockHash": b"\xaa" * 32,
                "transactionHash": b"\x11" * 32,
                "logIndex": "0x2",
            }
        ]
    )
    logs = await client.get_logs(100, 100)
    assert len(logs) == 1
    assert logs[0]["blockNumber"] == 100
    assert logs[0]["logIndex"] == 2

    client._w3.eth.get_transaction_receipt = AsyncMock(
        return_value={
            "transactionHash": SAMPLE_TX_HASH,
            "blockNumber": 100,
            "blockHash": SAMPLE_BLOCK_HASH,
            "status": 1,
            "logs": [{"address": APPROVED_USDT_CONTRACT, "logIndex": True}],
        }
    )
    with pytest.raises(MalformedResponseError):
        await client.get_transaction_receipt(SAMPLE_TX_HASH)


@pytest.mark.asyncio
async def test_client_sanitizes_rpc_url_in_transient_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_url = "https://rpc.secret.test/v2/deadbeef1234567890abcdef?api_key=supersecret"
    client = BSCProviderClient(secret_url, max_attempts=1)
    client._w3 = AsyncMock()
    client._w3.eth.get_block = AsyncMock(
        side_effect=RuntimeError(f"429 rate limit exceeded calling {secret_url}")
    )

    with pytest.raises(TransientRPCError) as exc_info:
        await client.get_block("latest")

    assert "deadbeef1234567890abcdef" not in str(exc_info.value)
    assert "supersecret" not in str(exc_info.value)
    assert "deadbeef1234567890abcdef" not in caplog.text
    assert "supersecret" not in caplog.text


@pytest.mark.asyncio
async def test_verification_rejects_non_dict_receipts_instead_of_pending() -> None:
    p1 = _StubBSCProvider(receipt=["unexpected"])
    p2 = _StubBSCProvider(receipt=["unexpected"])
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    res = await engine.verify(SAMPLE_TX_HASH)
    assert res.decision_status == DecisionStatus.UNVERIFIABLE
    assert res.reason_code == ReasonCode.RPC_CONFLICT
    assert res.rpc_agreement is False


@pytest.mark.asyncio
async def test_verification_rejects_empty_or_missing_receipt_fields_on_both_providers() -> None:
    bad_receipt = {
        "transactionHash": SAMPLE_TX_HASH,
        "blockNumber": None,
        "blockHash": "",
        "status": True,
        "logs": None,
    }
    p1 = _StubBSCProvider(receipt=bad_receipt)
    p2 = _StubBSCProvider(receipt=bad_receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    res = await engine.verify(SAMPLE_TX_HASH)
    assert res.decision_status == DecisionStatus.UNVERIFIABLE
    assert res.reason_code == ReasonCode.RPC_CONFLICT
    assert res.rpc_agreement is False


def test_compare_receipt_logs_normalizes_case_and_hex_log_index() -> None:
    log_a = _make_transfer_log(
        contract=APPROVED_USDT_CONTRACT.upper().replace("0X", "0x"),
        log_index=2,
    )
    log_b = _make_transfer_log(
        contract=APPROVED_USDT_CONTRACT.lower(),
        log_index="0x2",
    )
    log_b["topics"] = [t.upper().replace("0X", "0x") for t in log_b["topics"]]
    assert _compare_receipt_logs([log_a], [log_b]) is True
    assert _compare_receipt_logs(None, []) is False  # type: ignore[arg-type]


def test_decoder_handles_hex_log_index_raw_bytes_and_rejects_bool_index() -> None:
    hex_log = _make_transfer_log(log_index="0x3", block_number="0x20")
    hex_log["data"] = (BASE_18_USDT).to_bytes(32, "big")
    res_hex = decode_transfer_logs([hex_log], SAMPLE_TX_HASH)
    assert len(res_hex.transfers) == 1
    assert res_hex.transfers[0].log_index == 3
    assert res_hex.transfers[0].block_number == 32

    bool_log = _make_transfer_log(log_index=True)
    res_bool = decode_transfer_logs([bool_log], SAMPLE_TX_HASH)
    assert res_bool.transfers == []
    assert res_bool.has_invalid_usdt_log is True

    bool_block_log = _make_transfer_log(block_number=True)
    res_bool_block = decode_transfer_logs([bool_block_log], SAMPLE_TX_HASH)
    assert res_bool_block.transfers == []
    assert res_bool_block.has_invalid_usdt_log is True


@pytest.mark.asyncio
async def test_finality_normalizes_block_hash_case_and_sanitizes_errors() -> None:
    receipt = _make_receipt(
        block_number=1000,
        block_hash=SAMPLE_BLOCK_HASH.upper().replace("0X", "0x"),
        logs=[_make_transfer_log(block_number=1000, block_hash=SAMPLE_BLOCK_HASH)],
    )
    blocks = {
        "latest": {"number": 1030, "hash": "0x" + "cc" * 32},
        "finalized": {"number": 1010, "hash": "0x" + "dd" * 32},
        1000: {"number": 1000, "hash": SAMPLE_BLOCK_HASH.lower(), "timestamp": 1700000000},
    }
    p1 = _StubBSCProvider(receipt=receipt, blocks=blocks)
    p2 = _StubBSCProvider(receipt=receipt, blocks=blocks)
    finality = FinalityEngine(provider_primary=p1, provider_secondary=p2)

    res = await finality.verify_and_finalize(
        tx_hash=f"https://bscscan.com/tx/{SAMPLE_TX_HASH}",
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18"),
        required_confirmations=15,
    )
    assert res.finality_evidence.verification_status == FinalityStatus.FINALIZED
    assert res.final_status == DecisionStatus.PAYMENT_MATCH_CONFIRMED

    secret_err = RuntimeError("timeout calling https://bsc.secret/v1/abcdef1234567890abcdef?k=xyz")
    p1_err = _StubBSCProvider(receipt=receipt, block_error=secret_err)
    p2_err = _StubBSCProvider(receipt=receipt, block_error=secret_err)
    finality_err = FinalityEngine(provider_primary=p1_err, provider_secondary=p2_err)
    res_err = await finality_err.verify_and_finalize(tx_hash=SAMPLE_TX_HASH)
    assert res_err.final_status == DecisionStatus.UNVERIFIABLE
    err_text = str(res_err.finality_evidence.provider_evidence.get("error", ""))
    assert "abcdef1234567890abcdef" not in err_text
    assert "xyz" not in err_text


@pytest.mark.asyncio
async def test_finality_rejects_bool_heights() -> None:
    receipt = _make_receipt(
        block_number=1,
        block_hash=SAMPLE_BLOCK_HASH,
        logs=[_make_transfer_log(block_number=1, block_hash=SAMPLE_BLOCK_HASH)],
    )
    blocks = {
        "latest": {"number": True, "hash": "0x" + "cc" * 32},
        "finalized": {"number": True, "hash": "0x" + "dd" * 32},
        1: {"number": 1, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000},
    }
    p1 = _StubBSCProvider(receipt=receipt, blocks=blocks)
    p2 = _StubBSCProvider(receipt=receipt, blocks=blocks)
    finality = FinalityEngine(provider_primary=p1, provider_secondary=p2)

    res = await finality.verify_and_finalize(tx_hash=SAMPLE_TX_HASH, required_confirmations=1)
    assert res.finality_evidence.verification_status == FinalityStatus.UNVERIFIABLE
    assert res.final_status == DecisionStatus.UNVERIFIABLE


@pytest.mark.asyncio
async def test_finality_generic_cache_canonicalizes_bscscan_url() -> None:
    receipt = _make_receipt(
        block_number=1000,
        block_hash=SAMPLE_BLOCK_HASH,
        logs=[_make_transfer_log(block_number=1000, block_hash=SAMPLE_BLOCK_HASH)],
    )
    blocks = {
        "latest": {"number": 1030, "hash": "0x" + "cc" * 32},
        "finalized": {"number": 1010, "hash": "0x" + "dd" * 32},
        1000: {"number": 1000, "hash": SAMPLE_BLOCK_HASH, "timestamp": 1700000000},
    }
    p1 = _StubBSCProvider(receipt=receipt, blocks=blocks)
    p2 = _StubBSCProvider(receipt=receipt, blocks=blocks)
    finality = FinalityEngine(provider_primary=p1, provider_secondary=p2)

    first = await finality.verify_and_finalize(
        tx_hash=f"https://bscscan.com/tx/{SAMPLE_TX_HASH}",
        required_confirmations=15,
    )
    assert first.is_finalized is True

    # Ensure the raw hash lookup hits the cached entry without invoking providers again
    p1._block_error = RuntimeError("should not be called on cache hit")
    p2._block_error = RuntimeError("should not be called on cache hit")
    second = await finality.verify_and_finalize(tx_hash=SAMPLE_TX_HASH, required_confirmations=15)
    assert second.is_finalized is True
    assert (
        second.finality_evidence.verification_run_id == first.finality_evidence.verification_run_id
    )
