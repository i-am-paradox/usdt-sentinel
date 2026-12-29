"""Asynchronous BSC JSON-RPC client with fail-safe validation, timeouts, and bounded retries."""

import asyncio
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable, Coroutine, Mapping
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

_HEX_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")
_URL_IN_TEXT_RE = re.compile(r"(?:https?|wss?)://[^\s'\"<>]+", re.IGNORECASE)


def _sanitize_error_text(err: BaseException | str, endpoint_url: str = "") -> str:
    """Scrub raw RPC endpoints and embedded URLs from error strings."""
    text = str(err)
    if endpoint_url:
        text = text.replace(endpoint_url, sanitize_rpc_url(endpoint_url))
    return _URL_IN_TEXT_RE.sub(lambda m: sanitize_rpc_url(m.group(0)), text)


def _to_hex(val: Any) -> str:
    """Normalize bytes, HexBytes, or hex string to a lowercase 0x-prefixed hex string."""
    if val is None or isinstance(val, bool):
        return ""
    if isinstance(val, (bytes, bytearray)):
        return "0x" + bytes(val).hex()
    if hasattr(val, "hex") and callable(val.hex):
        h = str(val.hex()).strip()
    elif isinstance(val, str):
        h = val.strip()
    else:
        return ""
    if not h:
        return ""
    if not h.lower().startswith("0x"):
        h = f"0x{h}"
    return h.lower()


def _parse_rpc_int(value: Any, *, field_name: str, allow_zero: bool = True) -> int:
    """Parse a non-boolean integer from an int or decimal/hex string."""
    if isinstance(value, bool) or value is None:
        raise MalformedResponseError(f"Invalid {field_name}: {value!r}")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        s = value.strip()
        if not s or s.startswith(("+", "-")) or "_" in s:
            raise MalformedResponseError(f"Invalid {field_name}: {value!r}")
        try:
            if s.lower().startswith("0x"):
                if len(s) <= 2:
                    raise ValueError("empty hex")
                parsed = int(s, 16)
            elif s.isascii() and s.isdigit():
                parsed = int(s, 10)
            else:
                raise ValueError("non-numeric")
        except ValueError as err:
            raise MalformedResponseError(f"Invalid {field_name}: {value!r}") from err
    else:
        raise MalformedResponseError(f"Invalid {field_name}: {value!r}")

    if parsed < 0 or (not allow_zero and parsed == 0):
        raise MalformedResponseError(f"Invalid {field_name}: {value!r}")
    return parsed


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
                    safe_msg = _sanitize_error_text(err.message, self.endpoint_url)
                    raise NonRetryableError(f"HTTP error {err.status}: {safe_msg}") from err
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
                    safe_err = _sanitize_error_text(err, self.endpoint_url)
                    logger.warning(
                        "Transient RPC error on %s [%s] attempt %d/%d: %s",
                        self.provider_id.value,
                        operation_name,
                        attempt,
                        self.max_attempts,
                        safe_err,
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

        safe_last = (
            _sanitize_error_text(last_exception, self.endpoint_url)
            if last_exception is not None
            else "unknown error"
        )
        msg = (
            f"Operation '{operation_name}' on {self.provider_id.value} "
            f"failed after {self.max_attempts} attempts: {safe_last}"
        )
        raise TransientRPCError(msg) from last_exception

    async def get_chain_id(self) -> int:
        """Query and return the integer chain ID."""

        async def _call() -> int:
            chain_id = await self.web3.eth.chain_id
            return _parse_rpc_int(chain_id, field_name="chain ID", allow_zero=False)

        return await self._execute_with_retry(_call, "eth_chainId")

    async def get_block_number(self) -> int:
        """Query and return the latest block number."""

        async def _call() -> int:
            num = await self.web3.eth.block_number
            return _parse_rpc_int(num, field_name="block number", allow_zero=False)

        return await self._execute_with_retry(_call, "eth_blockNumber")

    async def get_block(self, identifier: int | str = "latest") -> dict[str, Any]:
        """Query and return block header by identifier (number or 'latest')."""

        async def _call() -> dict[str, Any]:
            block = await self.web3.eth.get_block(cast(Any, identifier))
            if not isinstance(block, Mapping) or "hash" not in block or "number" not in block:
                raise MalformedResponseError(f"Malformed block response for '{identifier}'")

            block_num = _parse_rpc_int(block.get("number"), field_name="block number")
            hash_hex = _to_hex(block.get("hash"))
            if not hash_hex:
                raise MalformedResponseError(f"Block hash is missing for '{identifier}'")
            if not _HEX_HASH_RE.match(hash_hex):
                raise MalformedResponseError(f"Block hash format invalid: {hash_hex}")

            return {
                "number": block_num,
                "hash": hash_hex,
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
            if not isinstance(receipt, Mapping):
                raise MalformedResponseError(f"Malformed receipt response for '{tx_hash}'")

            if (
                "status" not in receipt
                or "blockNumber" not in receipt
                or "blockHash" not in receipt
                or "transactionHash" not in receipt
            ):
                raise MalformedResponseError(f"Receipt missing mandatory fields for '{tx_hash}'")

            tx_hash_hex = _to_hex(receipt.get("transactionHash"))
            block_hash_hex = _to_hex(receipt.get("blockHash"))
            block_num = _parse_rpc_int(receipt.get("blockNumber"), field_name="receipt blockNumber")
            status = _parse_rpc_int(receipt.get("status"), field_name="receipt status")

            if status not in (0, 1):
                raise MalformedResponseError(f"Invalid status in receipt: {status}")
            if not _HEX_HASH_RE.match(tx_hash_hex) or not _HEX_HASH_RE.match(block_hash_hex):
                raise MalformedResponseError("Invalid hash format in receipt")

            raw_logs = receipt.get("logs")
            if raw_logs is None:
                raw_logs = []
            elif not isinstance(raw_logs, (list, tuple)):
                raise MalformedResponseError("Malformed logs list in receipt")

            normalized_logs: list[dict[str, Any]] = []
            for idx, log in enumerate(raw_logs):
                if not isinstance(log, Mapping):
                    continue
                addr = log.get("address")
                if not addr:
                    continue
                raw_topics = log.get("topics")
                topics_seq = raw_topics if isinstance(raw_topics, (list, tuple)) else []
                topics = [_to_hex(t) for t in topics_seq]
                data_val = log.get("data", "0x")
                data = _to_hex(data_val) or "0x"
                raw_log_idx = log.get("logIndex")
                log_idx = (
                    idx
                    if raw_log_idx is None
                    else _parse_rpc_int(raw_log_idx, field_name="logIndex")
                )
                raw_log_block = log.get("blockNumber")
                log_block_num = (
                    block_num
                    if raw_log_block is None
                    else _parse_rpc_int(raw_log_block, field_name="log blockNumber")
                )

                norm_addr = (
                    Web3.to_checksum_address(addr) if Web3.is_address(addr) else str(addr).lower()
                )
                normalized_logs.append(
                    {
                        "address": norm_addr,
                        "topics": topics,
                        "data": data,
                        "logIndex": log_idx,
                        "transactionHash": _to_hex(log.get("transactionHash")) or tx_hash_hex,
                        "blockNumber": log_block_num,
                        "blockHash": _to_hex(log.get("blockHash")) or block_hash_hex,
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
                "fromBlock": (
                    hex(from_block)
                    if isinstance(from_block, int) and not isinstance(from_block, bool)
                    else from_block
                ),
                "toBlock": (
                    hex(to_block)
                    if isinstance(to_block, int) and not isinstance(to_block, bool)
                    else to_block
                ),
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
                    safe_err = _sanitize_error_text(err, self.endpoint_url)
                    raise LogQueryUnsupportedError(
                        f"Provider {self.provider_id.value} does not support eth_getLogs: {safe_err}"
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
                    safe_err = _sanitize_error_text(err, self.endpoint_url)
                    raise LogQueryLimitExceededError(
                        f"Provider {self.provider_id.value} log query limit exceeded: {safe_err}"
                    ) from err
                raise

            if raw_logs is None:
                return []
            if not isinstance(raw_logs, (list, tuple)):
                raise MalformedResponseError("Malformed logs list from eth_getLogs")

            normalized_logs: list[dict[str, Any]] = []
            for idx, log in enumerate(raw_logs):
                if not isinstance(log, Mapping):
                    continue
                addr = log.get("address")
                if not addr:
                    continue
                norm_addr = (
                    Web3.to_checksum_address(addr) if Web3.is_address(addr) else str(addr).lower()
                )
                raw_topics = log.get("topics")
                topics_seq = raw_topics if isinstance(raw_topics, (list, tuple)) else []
                top_list = [_to_hex(t) for t in topics_seq]
                data_hex = _to_hex(log.get("data", "0x")) or "0x"
                tx_h = _to_hex(log.get("transactionHash", "0x")) or "0x"
                blk_h = _to_hex(log.get("blockHash", "0x")) or "0x"
                blk_n = log.get("blockNumber")
                log_i = log.get("logIndex")
                parsed_blk_n = (
                    0 if blk_n is None else _parse_rpc_int(blk_n, field_name="log blockNumber")
                )
                parsed_log_i = (
                    idx if log_i is None else _parse_rpc_int(log_i, field_name="logIndex")
                )

                normalized_logs.append(
                    {
                        "address": norm_addr,
                        "topics": top_list,
                        "data": data_hex,
                        "blockNumber": parsed_blk_n,
                        "blockHash": blk_h,
                        "transactionHash": tx_h,
                        "logIndex": parsed_log_i,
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
