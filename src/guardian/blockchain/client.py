"""Asynchronous BSC JSON-RPC client with fail-safe validation, timeouts, and bounded retries."""

import asyncio
import logging
import secrets
import threading
import time
from collections.abc import Callable, Coroutine
from typing import Any, TypeVar, cast

from aiohttp import ClientError, ClientResponseError, ClientTimeout
from web3 import AsyncHTTPProvider, AsyncWeb3, Web3
from web3._utils.async_caching import async_lock
from web3._utils.caching import generate_cache_key
from web3._utils.request import (
    _async_session_cache,
    _async_session_cache_lock,
    _async_session_pool,
)
from web3.exceptions import TransactionNotFound
from web3.middleware.geth_poa import async_geth_poa_middleware

from guardian.blockchain.models import (
    ProviderCheckResult,
    ProviderHealthState,
    ProviderId,
    sanitize_rpc_url,
)
from guardian.domain.constants import BSC_MAINNET_CHAIN_ID

logger = logging.getLogger("guardian.blockchain.client")

T = TypeVar("T")


class BlockchainClientError(Exception):
    """Base exception for blockchain client errors."""


class NonRetryableError(BlockchainClientError):
    """Errors that should NOT be retried."""


class ChainIdMismatchError(NonRetryableError):
    """Returned chain ID does not match expected BSC Mainnet (56)."""


class MalformedResponseError(NonRetryableError):
    """RPC response is malformed or missing required structural fields."""


class LogQueryUnsupportedError(NonRetryableError):
    """RPC provider does not support eth_getLogs or log queries are disabled."""


class LogQueryLimitExceededError(NonRetryableError):
    """RPC provider log query exceeded block range or maximum result limit."""


class TransientRPCError(BlockchainClientError):
    """Transient network or server error eligible for bounded retry."""


class BSCProviderClient:
    """Asynchronous BSC JSON-RPC Provider client with validation and resiliency."""

    def __init__(
        self,
        endpoint_url: str,
        provider_id: ProviderId = ProviderId.PRIMARY,
        expected_chain_id: int = BSC_MAINNET_CHAIN_ID,
        timeout_seconds: float = 10.0,
        max_attempts: int = 3,
        base_backoff_seconds: float = 0.2,
    ) -> None:
        self.endpoint_url = endpoint_url.strip()
        self.provider_id = provider_id
        self.expected_chain_id = expected_chain_id
        self.timeout_seconds = timeout_seconds
        self.max_attempts = max_attempts
        self.base_backoff_seconds = base_backoff_seconds
        self.sanitized_url = sanitize_rpc_url(self.endpoint_url)

        self._w3: AsyncWeb3 | None = None
        self._provider: AsyncHTTPProvider | None = None

        if self.endpoint_url:
            self._provider = AsyncHTTPProvider(
                self.endpoint_url,
                request_kwargs={"timeout": ClientTimeout(total=self.timeout_seconds)},
            )
            self._w3 = AsyncWeb3(self._provider)
            # Inject PoA middleware required for BSC PoSA extraData length (> 32 bytes)
            self._w3.middleware_onion.inject(async_geth_poa_middleware, layer=0)

    @property
    def web3(self) -> AsyncWeb3:
        """Return the underlying AsyncWeb3 instance."""
        if self._w3 is None:
            msg = f"Client for {self.provider_id.value} is not configured with an endpoint URL."
            raise ValueError(msg)
        return self._w3

    async def _execute_with_retry(
        self,
        coro_func: Callable[[], Coroutine[Any, Any, T]],
        operation_name: str,
    ) -> T:
        """Execute an asynchronous RPC operation with bounded exponential backoff and jitter."""
        last_exception: Exception | None = None

        for attempt in range(1, self.max_attempts + 1):
            try:
                # Enforce per-request timeout at the asyncio coroutine layer
                async with asyncio.timeout(self.timeout_seconds):
                    return await coro_func()
            except NonRetryableError:
                # Immediate rejection for wrong chain ID or malformed structures
                raise
            except TimeoutError as err:
                last_exception = err
                logger.warning(
                    "Timeout on %s [%s] attempt %d/%d (timeout=%.1fs)",
                    self.provider_id.value,
                    operation_name,
                    attempt,
                    self.max_attempts,
                    self.timeout_seconds,
                )
            except ClientResponseError as err:
                last_exception = err
                # 429 (Rate Limit) and 5xx are retryable
                if err.status in (429, 500, 502, 503, 504):
                    logger.warning(
                        "HTTP %d on %s [%s] attempt %d/%d",
                        err.status,
                        self.provider_id.value,
                        operation_name,
                        attempt,
                        self.max_attempts,
                    )
                else:
                    raise NonRetryableError(f"HTTP error {err.status}: {err.message}") from err
            except (ClientError, ConnectionError, OSError) as err:
                last_exception = err
                logger.warning(
                    "Network error on %s [%s] attempt %d/%d: %s",
                    self.provider_id.value,
                    operation_name,
                    attempt,
                    self.max_attempts,
                    type(err).__name__,
                )
            except Exception as err:
                # Check for transient message keywords in general RPC errors
                err_msg = str(err).lower()
                if any(k in err_msg for k in ("rate limit", "busy", "timeout", "too many")):
                    last_exception = err
                    logger.warning(
                        "Transient RPC error on %s [%s] attempt %d/%d: %s",
                        self.provider_id.value,
                        operation_name,
                        attempt,
                        self.max_attempts,
                        err,
                    )
                else:
                    raise

            if attempt < self.max_attempts:
                # Bounded exponential backoff with jitter (capped at 2.0s)
                backoff = min(
                    2.0,
                    self.base_backoff_seconds * (2 ** (attempt - 1))
                    + secrets.SystemRandom().uniform(0.01, 0.05),
                )
                await asyncio.sleep(backoff)

        if isinstance(last_exception, (TimeoutError, asyncio.TimeoutError)):
            msg = (
                f"Operation '{operation_name}' on {self.provider_id.value} "
                f"timed out after {self.max_attempts} attempts."
            )
            raise TimeoutError(msg) from last_exception

        msg = (
            f"Operation '{operation_name}' on {self.provider_id.value} "
            f"failed after {self.max_attempts} attempts: {last_exception}"
        )
        raise TransientRPCError(msg) from last_exception

    async def get_chain_id(self) -> int:
        """Query and return the integer chain ID."""

        async def _call() -> int:
            chain_id = await self.web3.eth.chain_id
            if not isinstance(chain_id, int):
                try:
                    chain_id = int(chain_id)
                except (ValueError, TypeError) as err:
                    raise MalformedResponseError(f"Chain ID is not an integer: {chain_id}") from err
            return chain_id

        return await self._execute_with_retry(_call, "eth_chainId")

    async def get_block_number(self) -> int:
        """Query and return the latest block number."""

        async def _call() -> int:
            num = await self.web3.eth.block_number
            if not isinstance(num, int) or num <= 0:
                raise MalformedResponseError(f"Invalid block number returned: {num}")
            return num

        return await self._execute_with_retry(_call, "eth_blockNumber")

    async def get_block(self, identifier: int | str = "latest") -> dict[str, Any]:
        """Query and return block header by identifier (number or 'latest')."""

        async def _call() -> dict[str, Any]:
            block = await self.web3.eth.get_block(cast(Any, identifier))
            if not block or "hash" not in block or "number" not in block:
                raise MalformedResponseError(f"Malformed block response for '{identifier}'")

            block_num = block.get("number")
            if not isinstance(block_num, int) or block_num < 0:
                raise MalformedResponseError(f"Block number is invalid: {block_num}")

            block_hash = block.get("hash")
            if block_hash is not None and hasattr(block_hash, "hex"):
                hash_hex = block_hash.hex()
            elif block_hash is not None:
                hash_hex = str(block_hash)
            else:
                raise MalformedResponseError(f"Block hash is missing for '{identifier}'")

            if not hash_hex.startswith("0x") or len(hash_hex) != 66:
                raise MalformedResponseError(f"Block hash format invalid: {hash_hex}")

            return {
                "number": block_num,
                "hash": hash_hex.lower(),
                "timestamp": block.get("timestamp"),
            }

        return await self._execute_with_retry(_call, f"eth_getBlock({identifier})")

    async def eth_call(
        self,
        to_address: str,
        data: str,
        block_identifier: int | str | dict[str, Any] = "latest",
    ) -> str:
        """Execute a read-only smart contract call via eth_call."""

        async def _call() -> str:
            tx = {"to": Web3.to_checksum_address(to_address), "data": data}
            res = await self.web3.eth.call(
                cast(Any, tx), block_identifier=cast(Any, block_identifier)
            )
            if hasattr(res, "hex"):
                return res.hex()
            if isinstance(res, bytes):
                return "0x" + res.hex()
            return str(res)

        return await self._execute_with_retry(
            _call, f"eth_call({to_address}, block={block_identifier})"
        )

    async def get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        """Fetch and normalize transaction receipt by hash.

        Returns None if the transaction is pending or not yet mined.
        Raises MalformedResponseError if the returned receipt is corrupted.
        """

        async def _call() -> dict[str, Any] | None:
            try:
                receipt = await self.web3.eth.get_transaction_receipt(cast(Any, tx_hash))
            except TransactionNotFound:
                return None
            except Exception as err:
                err_msg = str(err).lower()
                if "not found" in err_msg or "unknown transaction" in err_msg:
                    return None
                raise

            if receipt is None:
                return None

            if (
                "status" not in receipt
                or "blockNumber" not in receipt
                or "blockHash" not in receipt
                or "transactionHash" not in receipt
            ):
                raise MalformedResponseError(f"Receipt missing mandatory fields for '{tx_hash}'")

            def _to_hex(val: Any) -> str:
                if hasattr(val, "hex"):
                    h = val.hex()
                else:
                    h = str(val)
                if not h.startswith("0x"):
                    h = f"0x{h}"
                return h.lower()

            tx_hash_hex = _to_hex(receipt.get("transactionHash"))
            block_hash_hex = _to_hex(receipt.get("blockHash"))
            block_num = receipt.get("blockNumber")
            status = receipt.get("status")

            if not isinstance(block_num, int) or block_num < 0:
                raise MalformedResponseError(f"Invalid blockNumber in receipt: {block_num}")
            if status not in (0, 1):
                raise MalformedResponseError(f"Invalid status in receipt: {status}")
            if len(tx_hash_hex) != 66 or len(block_hash_hex) != 66:
                raise MalformedResponseError("Invalid hash format in receipt")

            raw_logs = receipt.get("logs", [])
            normalized_logs: list[dict[str, Any]] = []
            for idx, log in enumerate(raw_logs):
                addr = log.get("address")
                if not addr:
                    continue
                topics = [_to_hex(t) for t in log.get("topics", [])]
                data = _to_hex(log.get("data", "0x"))
                log_idx = log.get("logIndex")
                if log_idx is None:
                    log_idx = idx

                norm_addr = (
                    Web3.to_checksum_address(addr) if Web3.is_address(addr) else str(addr).lower()
                )
                normalized_logs.append(
                    {
                        "address": norm_addr,
                        "topics": topics,
                        "data": data,
                        "logIndex": log_idx if isinstance(log_idx, int) else int(log_idx),
                        "transactionHash": _to_hex(log.get("transactionHash", tx_hash_hex)),
                        "blockNumber": int(log.get("blockNumber", block_num)),
                        "blockHash": _to_hex(log.get("blockHash", block_hash_hex)),
                    }
                )

            from_addr = receipt.get("from")
            to_addr = receipt.get("to")
            norm_from = (
                Web3.to_checksum_address(from_addr)
                if from_addr and Web3.is_address(from_addr)
                else (str(from_addr).lower() if from_addr else None)
            )
            norm_to = (
                Web3.to_checksum_address(to_addr)
                if to_addr and Web3.is_address(to_addr)
                else (str(to_addr).lower() if to_addr else None)
            )

            return {
                "transactionHash": tx_hash_hex,
                "blockNumber": block_num,
                "blockHash": block_hash_hex,
                "status": int(status),
                "logs": normalized_logs,
                "from": norm_from,
                "to": norm_to,
            }

        return await self._execute_with_retry(_call, f"eth_getTransactionReceipt({tx_hash})")

    async def get_logs(
        self,
        from_block: int,
        to_block: int,
        address: str | list[str] | None = None,
        topics: list[Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Query event logs via eth_getLogs with bounded retries and error classification."""

        async def _call() -> list[dict[str, Any]]:
            filter_params: dict[str, Any] = {
                "fromBlock": hex(from_block) if isinstance(from_block, int) else from_block,
                "toBlock": hex(to_block) if isinstance(to_block, int) else to_block,
            }
            if address:
                if isinstance(address, list):
                    filter_params["address"] = [
                        Web3.to_checksum_address(a) if Web3.is_address(a) else a for a in address
                    ]
                else:
                    filter_params["address"] = (
                        Web3.to_checksum_address(address) if Web3.is_address(address) else address
                    )
            if topics:
                filter_params["topics"] = topics

            try:
                raw_logs = await self.web3.eth.get_logs(cast(Any, filter_params))
            except NonRetryableError:
                raise
            except Exception as err:
                err_msg = str(err).lower()
                if any(
                    k in err_msg
                    for k in (
                        "method not found",
                        "not supported",
                        "disabled",
                        "not allowed",
                        "unknown method",
                        "does not exist",
                        "not available",
                        "405",
                        "-32601",
                    )
                ):
                    raise LogQueryUnsupportedError(
                        f"Provider {self.provider_id.value} does not support eth_getLogs: {err}"
                    ) from err
                if any(
                    k in err_msg
                    for k in (
                        "limit exceeded",
                        "exceed",
                        "more than",
                        "too many",
                        "range",
                        "query returned more than",
                        "block range is too wide",
                        "maximum block range",
                        "-32005",
                    )
                ):
                    raise LogQueryLimitExceededError(
                        f"Provider {self.provider_id.value} log query limit exceeded: {err}"
                    ) from err
                raise

            def _to_hex(val: Any) -> str:
                if hasattr(val, "hex"):
                    h = val.hex()
                else:
                    h = str(val)
                if not h.startswith("0x"):
                    h = f"0x{h}"
                return h.lower()

            normalized_logs: list[dict[str, Any]] = []
            for idx, log in enumerate(raw_logs):
                addr = log.get("address")
                if not addr:
                    continue
                norm_addr = (
                    Web3.to_checksum_address(addr) if Web3.is_address(addr) else str(addr).lower()
                )
                top_list = [_to_hex(t) for t in log.get("topics", [])]
                data_hex = _to_hex(log.get("data", "0x"))
                tx_h = _to_hex(log.get("transactionHash", "0x"))
                blk_h = _to_hex(log.get("blockHash", "0x"))
                blk_n = log.get("blockNumber")
                log_i = log.get("logIndex")
                if log_i is None:
                    log_i = idx

                normalized_logs.append(
                    {
                        "address": norm_addr,
                        "topics": top_list,
                        "data": data_hex,
                        "blockNumber": int(blk_n) if blk_n is not None else 0,
                        "blockHash": blk_h,
                        "transactionHash": tx_h,
                        "logIndex": log_i if isinstance(log_i, int) else int(log_i),
                    }
                )
            return normalized_logs

        return await self._execute_with_retry(_call, f"eth_getLogs([{from_block}, {to_block}])")

    async def check_health(self) -> ProviderCheckResult:
        """Run complete health validation against this provider."""
        # Check for missing configuration
        if not self.endpoint_url:
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint="<missing>",
                health_state=ProviderHealthState.CONFIG_MISSING,
                error_code="CONFIG_MISSING",
            )

        # Enforce HTTPS scheme
        if not self.endpoint_url.lower().startswith("https://"):
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                health_state=ProviderHealthState.CONFIG_MISSING,
                error_code="HTTPS_REQUIRED",
            )

        start_time = time.perf_counter()

        try:
            chain_id = await self.get_chain_id()
            if chain_id != self.expected_chain_id:
                latency_ms = (time.perf_counter() - start_time) * 1000.0
                return ProviderCheckResult(
                    provider_id=self.provider_id,
                    endpoint=self.sanitized_url,
                    chain_id=chain_id,
                    latency_ms=round(latency_ms, 2),
                    health_state=ProviderHealthState.REJECTED,
                    error_code="CHAIN_ID_MISMATCH",
                )

            block_num = await self.get_block_number()
            latest_block = await self.get_block("latest")
            latency_ms = (time.perf_counter() - start_time) * 1000.0

            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                chain_id=chain_id,
                block_height=block_num,
                latest_block_hash=latest_block["hash"],
                latency_ms=round(latency_ms, 2),
                health_state=ProviderHealthState.HEALTHY,
                error_code=None,
            )

        except TimeoutError:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                latency_ms=round(latency_ms, 2),
                health_state=ProviderHealthState.UNAVAILABLE,
                error_code="TIMEOUT",
            )
        except ChainIdMismatchError:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                latency_ms=round(latency_ms, 2),
                health_state=ProviderHealthState.REJECTED,
                error_code="CHAIN_ID_MISMATCH",
            )
        except MalformedResponseError:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                latency_ms=round(latency_ms, 2),
                health_state=ProviderHealthState.UNHEALTHY,
                error_code="MALFORMED_HEADER",
            )
        except (TransientRPCError, ClientError, ConnectionError, OSError):
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                latency_ms=round(latency_ms, 2),
                health_state=ProviderHealthState.UNAVAILABLE,
                error_code="TRANSPORT_ERROR",
            )
        except Exception:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return ProviderCheckResult(
                provider_id=self.provider_id,
                endpoint=self.sanitized_url,
                latency_ms=round(latency_ms, 2),
                health_state=ProviderHealthState.UNHEALTHY,
                error_code="UNEXPECTED_ERROR",
            )

    async def close(self) -> None:
        """Close provider sessions and clean up resources."""
        if not self.endpoint_url:
            return

        cache_key = generate_cache_key(f"{threading.get_ident()}:{self.endpoint_url}")
        async with async_lock(_async_session_pool, _async_session_cache_lock):
            cached_session = _async_session_cache.get_cache_entry(cache_key)
            if cached_session and not cached_session.closed:
                await cached_session.close()
            _async_session_cache._data.pop(cache_key, None)

    async def __aenter__(self) -> "BSCProviderClient":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()
