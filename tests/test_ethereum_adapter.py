"""Regression tests for EthereumAdapter URL sanitization and malformed RPC fail-closed guards."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from guardian.blockchain.adapters.ethereum import EthereumAdapter
from guardian.blockchain.models import ProviderHealthState, sanitize_rpc_url
from guardian.core.config import Settings
from guardian.domain.networks import ETH_USDT_CONTRACT, TRANSFER_EVENT_TOPIC0
from guardian.verification.finality import FinalityStatus
from guardian.verification.models import DecisionStatus, ReasonCode

SAMPLE_TX = "0x6101a626f3828e13b405283d079c3067da73c4be5bb1a89cbade9917e6a8e968"
SAMPLE_SENDER = "0x1111111111111111111111111111111111111111"
SAMPLE_RECEIVER = "0x7e59e1fb5cb8C809227C65D546ec0881E3e2d2B5"
SECRET_PATH_TOKEN = "deadbeefcafebabe1234567890abcdef"
SECRET_QUERY_TOKEN = "supersecretapikey999"
SECRET_RPC_URL = (
    f"https://eth-mainnet.g.alchemy.com/v2/{SECRET_PATH_TOKEN}?api_key={SECRET_QUERY_TOKEN}"
)


def _eth_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "ENVIRONMENT": "test",
        "SECRET_KEY": "test-secret-key-minimum-32-characters-long",
        "TELEGRAM_BOT_TOKEN": "123456789:AA_TEST_TOKEN",
        "PUBLIC_ACCESS_ENABLED": True,
        "ETH_ENABLED": True,
        "ETH_RPC_PRIMARY": SECRET_RPC_URL,
        "ETH_RPC_SECONDARY": "https://eth-sec.example.com",
    }
    base.update(overrides)
    return Settings(**base)


@pytest.mark.asyncio
async def test_health_check_sanitizes_rpc_url_and_errors() -> None:
    """health_check must never expose path tokens or query API keys in endpoint or error_code."""
    adapter = EthereumAdapter(settings=_eth_settings())

    async def mock_post(url: str, **kwargs: object) -> MagicMock:
        method = (kwargs.get("json") or {}).get("method")  # type: ignore[union-attr]
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_chainId":
            resp.json.return_value = {"jsonrpc": "2.0", "id": 1, "result": "0x1"}
        else:
            resp.json.return_value = {"jsonrpc": "2.0", "id": 1, "result": "0x12d6950"}
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)  # type: ignore[method-assign]
    healthy = await adapter.health_check()

    assert healthy.health_state == ProviderHealthState.HEALTHY
    assert healthy.endpoint == sanitize_rpc_url(SECRET_RPC_URL)
    assert SECRET_PATH_TOKEN not in healthy.endpoint
    assert SECRET_QUERY_TOKEN not in healthy.endpoint

    req = httpx.Request("POST", SECRET_RPC_URL)
    err_resp = httpx.Response(401, request=req)
    adapter._client_primary.post = AsyncMock(  # type: ignore[method-assign]
        side_effect=httpx.HTTPStatusError(
            f"Client error '401 Unauthorized' for url '{SECRET_RPC_URL}'",
            request=req,
            response=err_resp,
        )
    )
    unavail = await adapter.health_check()

    assert unavail.health_state == ProviderHealthState.UNAVAILABLE
    assert unavail.endpoint == sanitize_rpc_url(SECRET_RPC_URL)
    assert SECRET_PATH_TOKEN not in unavail.endpoint
    assert SECRET_QUERY_TOKEN not in unavail.endpoint
    assert unavail.error_code is not None
    assert SECRET_PATH_TOKEN not in unavail.error_code
    assert SECRET_QUERY_TOKEN not in unavail.error_code


@pytest.mark.asyncio
async def test_health_check_missing_primary_url_returns_config_missing() -> None:
    """Empty ETH_RPC_PRIMARY must report CONFIG_MISSING without issuing HTTP calls."""
    adapter = EthereumAdapter(settings=_eth_settings(ETH_RPC_PRIMARY=""))
    adapter._client_primary.post = AsyncMock()  # type: ignore[method-assign]

    res = await adapter.health_check()

    assert res.health_state == ProviderHealthState.CONFIG_MISSING
    assert res.endpoint == ""
    adapter._client_primary.post.assert_not_called()


@pytest.mark.asyncio
async def test_verify_transaction_sanitizes_rpc_error_in_evidence() -> None:
    """Primary RPC exceptions must sanitize endpoint API keys in provider_evidence."""
    adapter = EthereumAdapter(settings=_eth_settings())
    req = httpx.Request("POST", SECRET_RPC_URL)
    adapter._client_primary.post = AsyncMock(  # type: ignore[method-assign]
        side_effect=httpx.ConnectError(f"Failed connecting to {SECRET_RPC_URL}", request=req)
    )

    res = await adapter.verify_transaction(tx_hash=SAMPLE_TX)

    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    err_text = str(res.finality_evidence.provider_evidence)
    assert SECRET_PATH_TOKEN not in err_text
    assert SECRET_QUERY_TOKEN not in err_text


@pytest.mark.asyncio
async def test_verify_transaction_null_receipt_fields_fail_closed() -> None:
    """Receipts with null status or blockNumber must fail closed as UNVERIFIABLE rather than crash."""
    adapter = EthereumAdapter(settings=_eth_settings())

    async def mock_post(url: str, **kwargs: object) -> MagicMock:
        method = (kwargs.get("json") or {}).get("method")  # type: ignore[union-attr]
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"status": None, "blockNumber": None, "blockHash": None, "logs": None},
            }
        else:
            resp.json.return_value = {"jsonrpc": "2.0", "id": 1, "result": {}}
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)  # type: ignore[method-assign]
    res = await adapter.verify_transaction(tx_hash=SAMPLE_TX, expected_receiver=SAMPLE_RECEIVER)

    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.verification_result.rpc_agreement is False


@pytest.mark.asyncio
async def test_verify_transaction_empty_block_hash_fails_closed() -> None:
    """Empty blockHash on primary or secondary receipt must never satisfy canonical or consensus checks."""
    adapter = EthereumAdapter(settings=_eth_settings())
    from_topic = "0x" + "00" * 12 + SAMPLE_SENDER[2:].lower()
    to_topic = "0x" + "00" * 12 + SAMPLE_RECEIVER[2:].lower()
    valid_log = {
        "address": ETH_USDT_CONTRACT,
        "topics": [TRANSFER_EVENT_TOPIC0, from_topic, to_topic],
        "data": "0x" + hex(10_000_000)[2:].zfill(64),
        "logIndex": "0x0",
    }

    # Case 1: primary receipt and block both return empty blockHash ("")
    async def mock_primary_empty_hash(url: str, **kwargs: object) -> MagicMock:
        method = (kwargs.get("json") or {}).get("method")  # type: ignore[union-attr]
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {
                    "status": "0x1",
                    "blockNumber": "0x12d6870",
                    "blockHash": "",
                    "logs": [valid_log],
                },
            }
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"blockNumber": "0x12d6870", "blockHash": ""},
            }
        else:
            tag = (kwargs.get("json") or {}).get("params", [None])[0]  # type: ignore[union-attr]
            if tag == "finalized":
                resp.json.return_value = {
                    "jsonrpc": "2.0",
                    "result": {"number": "0x12d6900", "hash": "0x" + "bb" * 32},
                }
            elif tag == "latest":
                resp.json.return_value = {
                    "jsonrpc": "2.0",
                    "result": {"number": "0x12d6950", "hash": "0x" + "cc" * 32},
                }
            else:
                resp.json.return_value = {
                    "jsonrpc": "2.0",
                    "result": {"number": "0x12d6870", "hash": ""},
                }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_empty_hash)  # type: ignore[method-assign]
    adapter._client_secondary.post = AsyncMock(side_effect=mock_primary_empty_hash)  # type: ignore[method-assign, union-attr]

    res1 = await adapter.verify_transaction(tx_hash=SAMPLE_TX, expected_receiver=SAMPLE_RECEIVER)
    assert res1.finality_evidence.verification_status == FinalityStatus.UNVERIFIABLE
    assert res1.final_status == DecisionStatus.UNVERIFIABLE

    # Case 2: primary has valid hash, secondary omits blockHash
    primary_hash = "0x" + "aa" * 32

    async def mock_primary_valid(url: str, **kwargs: object) -> MagicMock:
        resp = await mock_primary_empty_hash(url, **kwargs)
        payload = resp.json.return_value
        if isinstance(payload.get("result"), dict) and "hash" in payload["result"]:
            if payload["result"]["hash"] == "":
                payload["result"]["hash"] = primary_hash
        elif isinstance(payload.get("result"), dict) and "blockHash" in payload["result"]:
            payload["result"]["blockHash"] = primary_hash
        return resp

    async def mock_secondary_missing_hash(url: str, **kwargs: object) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "jsonrpc": "2.0",
            "result": {
                "status": "0x1",
                "blockNumber": "0x12d6870",
                "blockHash": "",
                "logs": [valid_log],
            },
        }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_valid)  # type: ignore[method-assign]
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_missing_hash)  # type: ignore[method-assign, union-attr]

    res2 = await adapter.verify_transaction(tx_hash=SAMPLE_TX, expected_receiver=SAMPLE_RECEIVER)
    assert res2.verification_result.rpc_agreement is False
    assert res2.final_status == DecisionStatus.UNVERIFIABLE
    assert res2.final_reason_code == ReasonCode.RPC_CONFLICT


def test_decode_receipt_transfers_skips_malformed_logs_and_bool_log_index() -> None:
    """Malformed Transfer logs and boolean logIndex must not crash or forge log_index=1."""
    adapter = EthereumAdapter(settings=_eth_settings())
    from_topic = "0x" + "00" * 12 + SAMPLE_SENDER[2:].lower()
    to_topic = "0x" + "00" * 12 + SAMPLE_RECEIVER[2:].lower()

    receipt = {
        "status": "0x1",
        "blockNumber": "0x100",
        "blockHash": "0x" + "aa" * 32,
        "transactionHash": SAMPLE_TX,
        "logs": [
            None,
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [TRANSFER_EVENT_TOPIC0, "0x1234", "0x5678"],
                "data": "0xnothex",
                "logIndex": "0x0",
            },
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [TRANSFER_EVENT_TOPIC0, from_topic, to_topic],
                "data": "0x" + hex(25_000_000)[2:].zfill(64),
                "logIndex": True,
            },
        ],
    }

    transfers, unapproved, zero_cnt = adapter._decode_receipt_transfers(receipt)

    assert unapproved == 0
    assert zero_cnt == 0
    assert len(transfers) == 1
    assert transfers[0].log_index == 2


def test_compare_receipt_logs_handles_null_and_malformed_entries() -> None:
    """_compare_receipt_logs must return False on None or malformed log structures."""
    assert EthereumAdapter._compare_receipt_logs(None, []) is False  # type: ignore[arg-type]
    assert (
        EthereumAdapter._compare_receipt_logs([{"topics": None}], [{"topics": []}])  # type: ignore[list-item]
        is False
    )
