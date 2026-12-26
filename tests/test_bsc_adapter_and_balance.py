"""Regression tests for BSCAdapter and BalanceService hardening."""

from __future__ import annotations

import logging
from collections.abc import Iterator, Mapping
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from guardian.blockchain.adapters.base import LookupOutcome
from guardian.blockchain.adapters.bsc import BSCAdapter
from guardian.blockchain.balance import BalanceService
from guardian.blockchain.models import (
    ProviderCheckResult,
    ProviderHealthState,
    ProviderId,
)
from guardian.core.config import Settings
from guardian.domain.constants import APPROVED_USDT_CONTRACT
from guardian.domain.networks import SupportedNetwork

SAMPLE_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
SAMPLE_TX = "0x" + "aa" * 32
SAMPLE_BLOCK_HASH = "0x" + "11" * 32
SECRET_RPC_URL = "https://rpcuser:rpcpass@bsc-node.example.com/v1/0123456789abcdef0123456789abcdef?apiKey=topsecret"


class ReadOnlyMapping(Mapping[str, Any]):
    """Minimal Mapping (like web3 AttributeDict) that is not a dict subclass."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def _test_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
    )


@pytest.mark.asyncio
async def test_balance_service_sanitizes_rpc_urls_in_errors_and_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    p1 = MagicMock()
    p1.get_block_number = AsyncMock(side_effect=RuntimeError(f"Dial failed: {SECRET_RPC_URL}"))
    p2 = MagicMock()
    p2.get_block_number = AsyncMock(return_value=35_000_000)

    service = BalanceService(provider_primary=p1, provider_secondary=p2, settings=_test_settings())
    with caplog.at_level(logging.WARNING, logger="guardian.blockchain.balance"):
        res = await service.get_wallet_usdt_balance(SAMPLE_WALLET)

    assert res.status == "UNVERIFIABLE"
    assert "rpcuser" not in res.detail
    assert "rpcpass" not in res.detail
    assert "topsecret" not in res.detail
    assert "0123456789abcdef0123456789abcdef" not in res.detail
    assert "bsc-node.example.com" in res.detail
    assert "rpcpass" not in caplog.text
    assert "topsecret" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_block", [None, True, False, -5, "35000000"])
async def test_balance_service_rejects_invalid_block_numbers(bad_block: Any) -> None:
    p1 = MagicMock()
    p1.get_block_number = AsyncMock(return_value=bad_block)
    p2 = MagicMock()
    p2.get_block_number = AsyncMock(return_value=35_000_000)

    service = BalanceService(provider_primary=p1, provider_secondary=p2, settings=_test_settings())
    res = await service.get_wallet_usdt_balance(SAMPLE_WALLET)

    assert res.status == "UNVERIFIABLE"
    assert res.block_number is None


@pytest.mark.asyncio
async def test_balance_service_accepts_mapping_headers_and_mixed_hash_representations() -> None:
    hash_bytes = bytes.fromhex("11" * 32)
    hash_upper = "0x" + "11".upper() * 32
    amount_hex = "0x" + f"{25 * 10**18:064x}"

    p1 = MagicMock()
    p1.get_block_number = AsyncMock(return_value=35_000_010)
    p1.get_block = AsyncMock(
        return_value=ReadOnlyMapping({"hash": hash_bytes, "number": 35_000_010})
    )
    p1.eth_call = AsyncMock(return_value=amount_hex)

    p2 = MagicMock()
    p2.get_block_number = AsyncMock(return_value=35_000_012)
    p2.get_block = AsyncMock(return_value={"hash": hash_upper, "number": 35_000_010})
    p2.eth_call = AsyncMock(return_value=bytes.fromhex(f"{25 * 10**18:064x}"))

    service = BalanceService(provider_primary=p1, provider_secondary=p2, settings=_test_settings())
    res = await service.get_wallet_usdt_balance(SAMPLE_WALLET)

    assert res.status == "CONSISTENT"
    assert res.balance_usdt == Decimal("25")
    assert res.block_hash == SAMPLE_BLOCK_HASH
    assert res.token_contract.lower() == APPROVED_USDT_CONTRACT.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_call_result", ["-0x1", "+0x1", None, True, 123, 1.5, "0xZZZ", "0x" + "ff" * 33]
)
async def test_balance_service_rejects_malformed_or_negative_eth_call_results(
    bad_call_result: Any,
) -> None:
    p1 = MagicMock(spec=["get_block_number", "eth_call"])
    p1.get_block_number = AsyncMock(return_value=35_000_010)
    p1.eth_call = AsyncMock(return_value=bad_call_result)

    p2 = MagicMock(spec=["get_block_number", "eth_call"])
    p2.get_block_number = AsyncMock(return_value=35_000_010)
    p2.eth_call = AsyncMock(return_value=bad_call_result)

    service = BalanceService(provider_primary=p1, provider_secondary=p2, settings=_test_settings())
    res = await service.get_wallet_usdt_balance(SAMPLE_WALLET)

    assert res.status == "UNVERIFIABLE"
    assert p1.eth_call.await_count == 1


@pytest.mark.asyncio
async def test_balance_service_does_not_retry_identically_without_block_hash() -> None:
    p1 = MagicMock(spec=["get_block_number", "eth_call"])
    p1.get_block_number = AsyncMock(return_value=35_000_010)
    p1.eth_call = AsyncMock(side_effect=RuntimeError(f"boom {SECRET_RPC_URL}"))

    p2 = MagicMock(spec=["get_block_number", "eth_call"])
    p2.get_block_number = AsyncMock(return_value=35_000_010)
    p2.eth_call = AsyncMock(return_value="0x0")

    service = BalanceService(provider_primary=p1, provider_secondary=p2, settings=_test_settings())
    res = await service.get_wallet_usdt_balance(SAMPLE_WALLET)

    assert res.status == "UNVERIFIABLE"
    assert p1.eth_call.await_count == 1
    assert "rpcpass" not in res.detail
    assert "topsecret" not in res.detail


@pytest.mark.asyncio
async def test_bsc_adapter_lookup_handles_mapping_bool_hex_and_sanitizes_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    finality = MagicMock()
    balance_svc = MagicMock()

    # 1. Mapping receipt with hex string blockNumber
    provider = MagicMock()
    provider.get_transaction_receipt = AsyncMock(
        return_value=ReadOnlyMapping({"blockNumber": "0x2160ec0"})
    )
    adapter = BSCAdapter(
        finality_engine=finality,
        balance_service=balance_svc,
        provider_primary=provider,
        settings=_test_settings(),
    )
    found = await adapter.lookup_transaction(SAMPLE_TX)
    assert found.network == SupportedNetwork.BSC
    assert found.outcome == LookupOutcome.FOUND
    assert found.block_number == 0x2160EC0

    # 2. Bool blockNumber must never be treated as integer 1
    provider.get_transaction_receipt = AsyncMock(return_value={"blockNumber": True})
    bool_res = await adapter.lookup_transaction(SAMPLE_TX)
    assert bool_res.outcome == LookupOutcome.FOUND
    assert bool_res.block_number is None

    # 3. Unexpected exception sanitizes RPC credentials in detail and logs
    provider.get_transaction_receipt = AsyncMock(
        side_effect=RuntimeError(f"Transport error on {SECRET_RPC_URL}")
    )
    with caplog.at_level(logging.WARNING, logger="guardian.blockchain.adapters.bsc"):
        err_res = await adapter.lookup_transaction(SAMPLE_TX)

    assert err_res.outcome == LookupOutcome.UNAVAILABLE
    assert "rpcuser" not in err_res.detail
    assert "rpcpass" not in err_res.detail
    assert "topsecret" not in err_res.detail
    assert "0123456789abcdef0123456789abcdef" not in err_res.detail
    assert "bsc-node.example.com" in err_res.detail
    assert "rpcpass" not in caplog.text
    assert "topsecret" not in caplog.text


@pytest.mark.asyncio
async def test_bsc_adapter_health_check_sanitizes_endpoint_and_handles_exception() -> None:
    finality = MagicMock()
    balance_svc = MagicMock()

    provider = MagicMock()
    provider.sanitized_url = "https://bsc-node.example.com/v1/***"
    provider.check_health = AsyncMock(
        return_value=ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint=SECRET_RPC_URL,
            health_state=ProviderHealthState.HEALTHY,
        )
    )
    adapter = BSCAdapter(
        finality_engine=finality,
        balance_service=balance_svc,
        provider_primary=provider,
        settings=_test_settings(),
    )
    hc = await adapter.health_check()
    assert "rpcuser" not in hc.endpoint
    assert "rpcpass" not in hc.endpoint
    assert "topsecret" not in hc.endpoint
    assert "0123456789abcdef0123456789abcdef" not in hc.endpoint

    provider.check_health = AsyncMock(
        side_effect=RuntimeError(f"Health probe failed: {SECRET_RPC_URL}")
    )
    hc_err = await adapter.health_check()
    assert hc_err.health_state == ProviderHealthState.UNAVAILABLE
    assert hc_err.error_code == "HEALTH_CHECK_ERROR"
    assert "topsecret" not in hc_err.endpoint

    # Fallback endpoint extraction when provider has no sanitized_url/endpoint_url string
    bare_provider = MagicMock()
    bare_provider.check_health = AsyncMock(side_effect=RuntimeError("boom"))
    bare_adapter = BSCAdapter(
        finality_engine=finality,
        balance_service=balance_svc,
        provider_primary=bare_provider,
        settings=_test_settings(),
    )
    hc_bare = await bare_adapter.health_check()
    assert hc_bare.health_state == ProviderHealthState.UNAVAILABLE
    assert hc_bare.endpoint == "unconfigured"


@pytest.mark.asyncio
async def test_bsc_adapter_lookup_tx_fallback_and_negative_block() -> None:
    finality = MagicMock()
    balance_svc = MagicMock()
    provider = MagicMock()
    provider.get_transaction_receipt = AsyncMock(return_value=None)
    provider.web3.eth.get_transaction = AsyncMock(
        return_value=ReadOnlyMapping({"blockNumber": -10})
    )
    adapter = BSCAdapter(
        finality_engine=finality,
        balance_service=balance_svc,
        provider_primary=provider,
        settings=_test_settings(),
    )
    res = await adapter.lookup_transaction(SAMPLE_TX)
    assert res.outcome == LookupOutcome.FOUND
    assert res.block_number is None

    provider.web3.eth.get_transaction = AsyncMock(
        return_value=ReadOnlyMapping({"blockNumber": 35_000_042})
    )
    res_ok = await adapter.lookup_transaction(SAMPLE_TX)
    assert res_ok.outcome == LookupOutcome.FOUND
    assert res_ok.block_number == 35_000_042
