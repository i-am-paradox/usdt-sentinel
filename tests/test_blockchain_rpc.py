"""Automated offline test suite for BSC RPC Infrastructure (Phase 2).

All tests run fully offline with deterministic mock JSON-RPC responses.
Tests cover all 14 mandatory Phase 2 validation scenarios and CLI exit codes.
"""

import asyncio
import time
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import ClientError

from guardian.blockchain.cli import get_exit_code, run_cli
from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.models import (
    OverallHealthState,
    ProviderCheckResult,
    ProviderHealthState,
    ProviderId,
    sanitize_rpc_url,
)
from guardian.blockchain.monitor import RPCHealthMonitor
from guardian.core.config import Settings


def make_mock_rpc_handler(
    chain_id: int = 56,
    block_number: int = 1000,
    block_hashes: dict[int, str] | None = None,
    default_hash: str = "0x" + "a" * 64,
    fail_on: dict[str, Exception] | None = None,
    transient_failures: dict[str, int] | None = None,
) -> Any:
    """Create a mock JSON-RPC handler for AsyncHTTPProvider.make_request."""
    hashes = block_hashes or {}
    failures = dict(fail_on or {})
    transients = dict(transient_failures or {})

    async def handler(method: str, params: Any) -> dict[str, Any]:
        # Handle transient failures (fail N times then succeed)
        if method in transients and transients[method] > 0:
            transients[method] -= 1
            raise ClientError("Transient network failure simulation")

        # Handle permanent failures
        if method in failures:
            raise failures[method]

        if method == "eth_chainId":
            return {"jsonrpc": "2.0", "id": 1, "result": hex(chain_id)}

        if method == "eth_blockNumber":
            return {"jsonrpc": "2.0", "id": 1, "result": hex(block_number)}

        if method == "eth_getBlockByNumber":
            req_param = params[0] if params else "latest"
            if req_param == "latest":
                req_num = block_number
            else:
                req_num = int(req_param, 16) if isinstance(req_param, str) else int(req_param)

            b_hash = hashes.get(req_num, default_hash)
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "number": hex(req_num),
                    "hash": b_hash,
                    "parentHash": "0x" + "0" * 64,
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": (
                        "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
                    ),
                    "logsBloom": "0x" + "0" * 512,
                    "transactionsRoot": "0x" + "0" * 64,
                    "stateRoot": "0x" + "0" * 64,
                    "receiptsRoot": "0x" + "0" * 64,
                    "miner": "0x0000000000000000000000000000000000000000",
                    "difficulty": "0x0",
                    "totalDifficulty": "0x0",
                    "extraData": "0x00",
                    "size": "0x100",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x0",
                    "timestamp": "0x65432100",
                    "transactions": [],
                    "uncles": [],
                },
            }

        return {"jsonrpc": "2.0", "id": 1, "result": None}

    return handler


@pytest.fixture
def mock_settings() -> Settings:
    """Fixture providing valid settings with two distinct HTTPS RPC endpoints."""
    return Settings(
        BSC_CHAIN_ID=56,
        BSC_RPC_PRIMARY="https://primary.bsc.test",
        BSC_RPC_SECONDARY="https://secondary.bsc.test",
        RPC_TIMEOUT_SECONDS=2.0,
        RPC_MAX_ATTEMPTS=3,
        RPC_MAX_BLOCK_LAG=5,
        RPC_COMPARISON_DEPTH=3,
    )


# ==============================================================================
# Scenario 1: Both providers healthy -> READY
# ==============================================================================
@pytest.mark.asyncio
async def test_both_providers_healthy_ready(mock_settings: Settings) -> None:
    """Validate that when both providers are healthy and consistent, state is READY."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        primary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint="https://primary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1000,
            latest_block_hash="0x" + "1" * 64,
            latency_ms=45.0,
            error_code=None,
        )
        secondary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.SECONDARY,
            endpoint="https://secondary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1001,
            latest_block_hash="0x" + "2" * 64,
            latency_ms=52.0,
            error_code=None,
        )

        # Comparison block at height (1000 - 3) = 997
        common_hash = "0x" + "c" * 64
        primary_mock.get_block.return_value = {"number": 997, "hash": common_hash}
        secondary_mock.get_block.return_value = {"number": 997, "hash": common_hash}

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        report = await monitor.check_health()

        assert report.overall_state == OverallHealthState.READY
        assert report.is_eligible_for_verification is True
        assert report.comparison is not None
        assert report.comparison.hash_match is True
        assert report.comparison.comparison_height == 997


# ==============================================================================
# Scenario 2: Primary unavailable -> DEGRADED
# ==============================================================================
@pytest.mark.asyncio
async def test_primary_unavailable_degraded(mock_settings: Settings) -> None:
    """Validate that when primary provider fails but secondary is healthy, state is DEGRADED."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        primary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint="https://primary.bsc.test",
            health_state=ProviderHealthState.UNAVAILABLE,
            chain_id=None,
            block_height=None,
            latency_ms=2000.0,
            error_code="TIMEOUT",
        )
        secondary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.SECONDARY,
            endpoint="https://secondary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1000,
            latest_block_hash="0x" + "2" * 64,
            latency_ms=50.0,
            error_code=None,
        )

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        report = await monitor.check_health()

        assert report.overall_state == OverallHealthState.DEGRADED
        assert report.is_eligible_for_verification is False


# ==============================================================================
# Scenario 3: Secondary unavailable -> DEGRADED
# ==============================================================================
@pytest.mark.asyncio
async def test_secondary_unavailable_degraded(mock_settings: Settings) -> None:
    """Validate that when secondary provider fails but primary is healthy, state is DEGRADED."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        primary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint="https://primary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1000,
            latest_block_hash="0x" + "1" * 64,
            latency_ms=40.0,
            error_code=None,
        )
        secondary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.SECONDARY,
            endpoint="https://secondary.bsc.test",
            health_state=ProviderHealthState.UNAVAILABLE,
            chain_id=None,
            block_height=None,
            latency_ms=2000.0,
            error_code="TRANSPORT_ERROR",
        )

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        report = await monitor.check_health()

        assert report.overall_state == OverallHealthState.DEGRADED
        assert report.is_eligible_for_verification is False


# ==============================================================================
# Scenario 4: Both unavailable -> UNAVAILABLE
# ==============================================================================
@pytest.mark.asyncio
async def test_both_unavailable(mock_settings: Settings) -> None:
    """Validate that when both providers are down, state is UNAVAILABLE."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        primary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint="https://primary.bsc.test",
            health_state=ProviderHealthState.UNAVAILABLE,
            error_code="TIMEOUT",
        )
        secondary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.SECONDARY,
            endpoint="https://secondary.bsc.test",
            health_state=ProviderHealthState.UNAVAILABLE,
            error_code="TRANSPORT_ERROR",
        )

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        report = await monitor.check_health()

        assert report.overall_state == OverallHealthState.UNAVAILABLE
        assert report.is_eligible_for_verification is False


# ==============================================================================
# Scenario 5: Wrong chain ID -> provider rejected
# ==============================================================================
@pytest.mark.asyncio
async def test_wrong_chain_id_rejected() -> None:
    """Validate that a provider returning the wrong chain ID (e.g. 1 instead of 56) is rejected."""
    client = BSCProviderClient(
        endpoint_url="https://wrong-chain.bsc.test",
        provider_id=ProviderId.PRIMARY,
        expected_chain_id=56,
    )
    # Mock returning Ethereum Mainnet chain ID (1)
    assert client._provider is not None
    client._provider.make_request = AsyncMock(  # type: ignore[method-assign]
        side_effect=make_mock_rpc_handler(chain_id=1)
    )

    result = await client.check_health()

    assert result.health_state == ProviderHealthState.REJECTED
    assert result.error_code == "CHAIN_ID_MISMATCH"
    assert result.chain_id == 1
    assert result.is_healthy is False


# ==============================================================================
# Scenario 6: Different common-block hashes -> CONFLICT
# ==============================================================================
@pytest.mark.asyncio
async def test_different_common_block_hashes_conflict(mock_settings: Settings) -> None:
    """Validate that if block hashes differ at common comparison height, state is CONFLICT."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        primary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint="https://primary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1000,
            latest_block_hash="0x" + "1" * 64,
            latency_ms=45.0,
            error_code=None,
        )
        secondary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.SECONDARY,
            endpoint="https://secondary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1000,
            latest_block_hash="0x" + "2" * 64,
            latency_ms=50.0,
            error_code=None,
        )

        # Hash conflict at comparison height 997
        primary_mock.get_block.return_value = {"number": 997, "hash": "0x" + "a" * 64}
        secondary_mock.get_block.return_value = {"number": 997, "hash": "0x" + "b" * 64}

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        report = await monitor.check_health()

        assert report.overall_state == OverallHealthState.CONFLICT
        assert report.is_eligible_for_verification is False
        assert report.comparison is not None
        assert report.comparison.hash_match is False
        assert "Block hash conflict" in (report.comparison.conflict_reason or "")


# ==============================================================================
# Scenario 7: Excessive block-height difference -> CONFLICT
# ==============================================================================
@pytest.mark.asyncio
async def test_excessive_block_height_difference_conflict(mock_settings: Settings) -> None:
    """Validate that block height lag exceeding RPC_MAX_BLOCK_LAG (5) results in CONFLICT."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        # Height difference: 1010 - 1000 = 10 blocks (limit is 5)
        primary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.PRIMARY,
            endpoint="https://primary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1000,
            latency_ms=40.0,
            error_code=None,
        )
        secondary_mock.check_health.return_value = ProviderCheckResult(
            provider_id=ProviderId.SECONDARY,
            endpoint="https://secondary.bsc.test",
            health_state=ProviderHealthState.HEALTHY,
            chain_id=56,
            block_height=1010,
            latency_ms=42.0,
            error_code=None,
        )

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        report = await monitor.check_health()

        assert report.overall_state == OverallHealthState.CONFLICT
        assert report.is_eligible_for_verification is False
        assert report.comparison is not None
        assert report.comparison.lag_acceptable is False
        assert report.comparison.block_height_diff == 10


# ==============================================================================
# Scenario 8: Invalid or malformed RPC response -> safe failure
# ==============================================================================
@pytest.mark.asyncio
async def test_invalid_or_malformed_rpc_response() -> None:
    """Validate that malformed RPC responses are handled safely without unhandled crashes."""
    client = BSCProviderClient(
        endpoint_url="https://malformed.bsc.test",
        provider_id=ProviderId.PRIMARY,
    )

    # Malformed block header: hash is missing
    async def malformed_handler(method: str, params: Any) -> dict[str, Any]:
        if method == "eth_chainId":
            return {"jsonrpc": "2.0", "id": 1, "result": "0x38"}
        if method == "eth_blockNumber":
            return {"jsonrpc": "2.0", "id": 1, "result": "0x3e8"}
        if method == "eth_getBlockByNumber":
            # Missing "hash" in block
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "number": "0x3e8",
                    "extraData": "0x00",
                },
            }
        return {"jsonrpc": "2.0", "id": 1, "result": None}

    assert client._provider is not None
    client._provider.make_request = AsyncMock(  # type: ignore[method-assign]
        side_effect=malformed_handler
    )

    result = await client.check_health()

    assert result.health_state == ProviderHealthState.UNHEALTHY
    assert result.error_code == "MALFORMED_HEADER"
    assert result.is_healthy is False


# ==============================================================================
# Scenario 9: Request timeout -> bounded retry, then failure
# ==============================================================================
@pytest.mark.asyncio
async def test_request_timeout_bounded_retry_failure() -> None:
    """Validate that timeouts trigger bounded retries up to max_attempts, then fail safely."""
    client = BSCProviderClient(
        endpoint_url="https://timeout.bsc.test",
        provider_id=ProviderId.PRIMARY,
        timeout_seconds=0.05,
        max_attempts=3,
        base_backoff_seconds=0.01,
    )

    call_count = 0

    async def timeout_handler(method: str, params: Any) -> dict[str, Any]:
        nonlocal call_count
        call_count += 1
        await asyncio.sleep(0.2)  # Exceeds timeout_seconds=0.05
        return {"jsonrpc": "2.0", "id": 1, "result": "0x38"}

    assert client._provider is not None
    client._provider.make_request = AsyncMock(  # type: ignore[method-assign]
        side_effect=timeout_handler
    )

    result = await client.check_health()

    # Must attempt exactly max_attempts (3) times
    assert call_count == 3
    assert result.health_state == ProviderHealthState.UNAVAILABLE
    assert result.error_code == "TIMEOUT"


# ==============================================================================
# Scenario 10: Transient RPC failure -> successful bounded recovery
# ==============================================================================
@pytest.mark.asyncio
async def test_transient_rpc_failure_bounded_recovery() -> None:
    """Validate that transient transport errors recover on subsequent retry attempts."""
    client = BSCProviderClient(
        endpoint_url="https://transient.bsc.test",
        provider_id=ProviderId.PRIMARY,
        timeout_seconds=1.0,
        max_attempts=3,
        base_backoff_seconds=0.01,
    )

    # Fail first 2 attempts of eth_blockNumber, succeed on 3rd attempt
    assert client._provider is not None
    client._provider.make_request = AsyncMock(  # type: ignore[method-assign]
        side_effect=make_mock_rpc_handler(
            chain_id=56,
            block_number=2000,
            transient_failures={"eth_blockNumber": 2},
        )
    )

    result = await client.check_health()

    assert result.health_state == ProviderHealthState.HEALTHY
    assert result.chain_id == 56
    assert result.block_height == 2000
    assert result.is_healthy is True


# ==============================================================================
# Scenario 11: Missing RPC configuration -> CONFIG_MISSING
# ==============================================================================
@pytest.mark.asyncio
async def test_missing_rpc_configuration_config_missing() -> None:
    """Validate that unconfigured or invalid endpoints report CONFIG_MISSING."""
    # Both missing
    empty_settings = Settings(BSC_RPC_PRIMARY="", BSC_RPC_SECONDARY="")
    monitor1 = RPCHealthMonitor(empty_settings)
    report1 = await monitor1.check_health()
    assert report1.overall_state == OverallHealthState.CONFIG_MISSING
    assert report1.is_eligible_for_verification is False

    # One missing
    half_settings = Settings(BSC_RPC_PRIMARY="https://primary.test", BSC_RPC_SECONDARY="")
    monitor2 = RPCHealthMonitor(half_settings)
    report2 = await monitor2.check_health()
    assert report2.overall_state == OverallHealthState.CONFIG_MISSING

    # Non-HTTPS
    http_settings = Settings(
        BSC_RPC_PRIMARY="http://insecure.test",
        BSC_RPC_SECONDARY="https://secure.test",
    )
    monitor3 = RPCHealthMonitor(http_settings)
    report3 = await monitor3.check_health()
    assert report3.overall_state == OverallHealthState.CONFIG_MISSING

    # Identical endpoints
    identical_settings = Settings(
        BSC_RPC_PRIMARY="https://same-provider.test",
        BSC_RPC_SECONDARY="https://same-provider.test/",
    )
    monitor4 = RPCHealthMonitor(identical_settings)
    report4 = await monitor4.check_health()
    assert report4.overall_state == OverallHealthState.CONFIG_MISSING


# ==============================================================================
# Scenario 12: Sensitive RPC credentials -> never printed in logs or output
# ==============================================================================
def test_sensitive_rpc_credentials_never_printed() -> None:
    """Validate that basic auth and secret tokens in URLs are strictly sanitized."""
    sensitive_url = (
        "https://operator:super_secret_password_123@bsc.provider.io:8545"
        "/v1/4b99837920394b929a4a7ec56789abcd?apiKey=top_secret_token_999&foo=bar"
    )
    sanitized = sanitize_rpc_url(sensitive_url)

    assert "super_secret_password_123" not in sanitized
    assert "operator" not in sanitized
    assert "top_secret_token_999" not in sanitized
    assert "4b99837920394b929a4a7ec56789abcd" not in sanitized
    assert "***" in sanitized


# ==============================================================================
# Scenario 13: Concurrent provider queries -> independent execution
# ==============================================================================
@pytest.mark.asyncio
async def test_concurrent_provider_queries_independent(mock_settings: Settings) -> None:
    """Validate that provider checks execute concurrently without blocking each other."""
    monitor = RPCHealthMonitor(mock_settings)

    with patch("guardian.blockchain.monitor.BSCProviderClient") as mock_client_cls:
        primary_mock = AsyncMock(spec=BSCProviderClient)
        secondary_mock = AsyncMock(spec=BSCProviderClient)

        async def slow_primary() -> ProviderCheckResult:
            await asyncio.sleep(0.1)
            return ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                endpoint="https://primary.bsc.test",
                health_state=ProviderHealthState.HEALTHY,
                chain_id=56,
                block_height=5000,
                latency_ms=100.0,
                error_code=None,
            )

        async def slow_secondary() -> ProviderCheckResult:
            await asyncio.sleep(0.1)
            return ProviderCheckResult(
                provider_id=ProviderId.SECONDARY,
                endpoint="https://secondary.bsc.test",
                health_state=ProviderHealthState.HEALTHY,
                chain_id=56,
                block_height=5000,
                latency_ms=100.0,
                error_code=None,
            )

        primary_mock.check_health.side_effect = slow_primary
        secondary_mock.check_health.side_effect = slow_secondary
        primary_mock.get_block.return_value = {"number": 4997, "hash": "0x" + "9" * 64}
        secondary_mock.get_block.return_value = {"number": 4997, "hash": "0x" + "9" * 64}

        mock_client_cls.side_effect = [primary_mock, secondary_mock]

        start_time = time.perf_counter()
        report = await monitor.check_health()
        elapsed = time.perf_counter() - start_time

        # Concurrent execution should complete in ~0.1s rather than sequential 0.2s
        assert elapsed < 0.18
        assert report.overall_state == OverallHealthState.READY


# ==============================================================================
# Scenario 14: Resource cleanup -> no leaked clients/sessions
# ==============================================================================
@pytest.mark.asyncio
async def test_resource_cleanup_no_leaks() -> None:
    """Validate that client close() safely terminates all cached sessions."""
    client = BSCProviderClient("https://cleanup.bsc.test", ProviderId.PRIMARY)
    # Ensure close does not raise
    await client.close()

    # Context manager test
    async with BSCProviderClient("https://cleanup2.bsc.test", ProviderId.SECONDARY) as ctx_client:
        assert ctx_client.provider_id == ProviderId.SECONDARY


# ==============================================================================
# Scenario 15: CLI exit codes & JSON formatting
# ==============================================================================
def test_cli_exit_code_mappings() -> None:
    """Validate CLI exit code mapping logic per Step 7 specification."""
    assert get_exit_code(OverallHealthState.READY) == 0
    assert get_exit_code(OverallHealthState.DEGRADED) == 1
    assert get_exit_code(OverallHealthState.CONFLICT) == 2
    assert get_exit_code(OverallHealthState.UNAVAILABLE) == 2
    assert get_exit_code(OverallHealthState.CONFIG_MISSING) == 3


@pytest.mark.asyncio
async def test_cli_run_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validate that CLI returns exit code 3 when unconfigured."""
    from guardian.core.config import get_settings

    monkeypatch.setattr("sys.argv", ["guardian-rpc-health", "--json"])
    monkeypatch.setenv("BSC_RPC_PRIMARY", "")
    monkeypatch.setenv("BSC_RPC_SECONDARY", "")
    get_settings.cache_clear()
    exit_code = await run_cli()
    assert exit_code == 3
