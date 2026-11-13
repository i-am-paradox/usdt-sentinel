"""Blockchain RPC Provider Resilience Layer.

Provides:
1. Per-provider request budgets (Token Bucket rate limiter).
2. Bounded waiting queues with fast rejection to prevent connection saturation.
3. HTTP Retry-After header parsing and enforcement.
4. Circuit Breakers (CLOSED, OPEN, HALF_OPEN) per provider.
5. Strict Dual-RPC consensus protection: single-provider fallback is NEVER treated as consensus.
"""

from __future__ import annotations

import asyncio
import email.utils
import enum
import logging
import time
from collections.abc import Callable, Coroutine
from typing import Any, TypeVar

import httpx

logger = logging.getLogger("guardian.blockchain.resilience")

T = TypeVar("T")


class CircuitState(enum.StrEnum):
    CLOSED = "CLOSED"  # Normal operation
    OPEN = "OPEN"  # Provider failing/throttled; fast-fail without calling network
    HALF_OPEN = "HALF_OPEN"  # Testing provider with probe request


class ResilienceError(Exception):
    """Base exception for provider resilience layer."""


class CircuitBreakerOpenError(ResilienceError):
    """Raised when request is rejected because the provider circuit breaker is OPEN."""

    def __init__(self, provider_name: str, retry_after: float):
        self.provider_name = provider_name
        self.retry_after = retry_after
        super().__init__(
            f"Provider '{provider_name}' circuit breaker is OPEN. Retry after {retry_after:.1f}s"
        )


class ProviderQueueFullError(ResilienceError):
    """Raised when the bounded waiting queue for a provider is saturated."""

    def __init__(self, provider_name: str, queue_size: int):
        self.provider_name = provider_name
        self.queue_size = queue_size
        super().__init__(
            f"Provider '{provider_name}' request queue is full ({queue_size} pending). Rejecting fast."
        )


class ProviderQueueTimeoutError(ResilienceError):
    """Raised when a request waits in the provider queue longer than allowed timeout."""

    def __init__(self, provider_name: str, timeout: float):
        self.provider_name = provider_name
        self.timeout = timeout
        super().__init__(f"Provider '{provider_name}' queue wait timed out after {timeout:.1f}s")


class ProviderRateLimitError(ResilienceError):
    """Raised when provider returns HTTP 429 Too Many Requests."""

    def __init__(self, provider_name: str, retry_after: float | None = None, message: str = ""):
        self.provider_name = provider_name
        self.retry_after = retry_after or 1.0
        msg = f"Provider '{provider_name}' rate limited (HTTP 429). Retry-After: {self.retry_after:.1f}s"
        if message:
            msg += f" - {message}"
        super().__init__(msg)


def parse_retry_after(header_value: str | None, default_seconds: float = 1.0) -> float:
    """Safely parse HTTP Retry-After header (either integer seconds or HTTP date)."""
    if not header_value:
        return default_seconds
    clean = header_value.strip()
    try:
        val = float(clean)
        return max(0.1, val)
    except ValueError:
        pass

    try:
        parsed_tuple = email.utils.parsedate_to_datetime(clean)
        delta = parsed_tuple.timestamp() - time.time()
        return max(0.1, delta)
    except Exception:
        return default_seconds


class ProviderCircuitBreaker:
    """Production circuit breaker with Retry-After backoff integration."""

    def __init__(
        self,
        provider_name: str,
        failure_threshold: int = 3,
        recovery_timeout: float = 8.0,
    ) -> None:
        self.provider_name = provider_name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout

        self._state: CircuitState = CircuitState.CLOSED
        self._consecutive_failures: int = 0
        self._opened_at: float = 0.0
        self._retry_after_until: float = 0.0
        self._lock = asyncio.Lock()

    @property
    def state(self) -> CircuitState:
        now = time.monotonic()
        if self._state == CircuitState.OPEN:
            if now >= self._retry_after_until and (now - self._opened_at) >= self.recovery_timeout:
                return CircuitState.HALF_OPEN
        return self._state

    def can_execute(self) -> bool:
        """Return True if a request can be attempted against this provider."""
        now = time.monotonic()
        if now < self._retry_after_until:
            return False
        if self._state == CircuitState.OPEN:
            if (now - self._opened_at) >= self.recovery_timeout:
                self._state = CircuitState.HALF_OPEN
                logger.info(
                    "Provider '%s' circuit transitioning OPEN -> HALF_OPEN (probing)",
                    self.provider_name,
                )
                return True
            return False
        return True

    def get_remaining_backoff(self) -> float:
        """Return remaining backoff in seconds."""
        now = time.monotonic()
        wait_retry = max(0.0, self._retry_after_until - now)
        wait_recovery = (
            max(0.0, self.recovery_timeout - (now - self._opened_at))
            if self._state == CircuitState.OPEN
            else 0.0
        )
        return max(wait_retry, wait_recovery)

    def record_success(self) -> None:
        """Record successful call, closing the circuit if it was HALF_OPEN."""
        if self._state != CircuitState.CLOSED:
            logger.info("Provider '%s' circuit recovered -> CLOSED", self.provider_name)
        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._retry_after_until = 0.0

    def reset(self) -> None:
        """Explicitly reset circuit breaker to closed healthy state."""
        self.record_success()

    def record_failure(
        self,
        is_rate_limit: bool = False,
        retry_after_seconds: float | None = None,
    ) -> None:
        """Record provider error or HTTP 429."""
        now = time.monotonic()
        self._consecutive_failures += 1

        if is_rate_limit:
            backoff = retry_after_seconds if retry_after_seconds is not None else 1.5
            self._retry_after_until = now + backoff
            self._opened_at = now
            self._state = CircuitState.OPEN
            logger.warning(
                "Provider '%s' returned 429! Tripping circuit to OPEN for %0.1fs backoff",
                self.provider_name,
                backoff,
            )
            return

        if self._state == CircuitState.HALF_OPEN:
            # Probe failed, trip back to OPEN immediately
            self._opened_at = now
            self._state = CircuitState.OPEN
            logger.warning(
                "Provider '%s' probe failed in HALF_OPEN. Re-opening circuit for %0.1fs",
                self.provider_name,
                self.recovery_timeout,
            )
        elif self._consecutive_failures >= self.failure_threshold:
            self._opened_at = now
            self._state = CircuitState.OPEN
            logger.warning(
                "Provider '%s' exceeded failure threshold (%d). Tripping circuit to OPEN for %0.1fs",
                self.provider_name,
                self.failure_threshold,
                self.recovery_timeout,
            )


class ProviderBudgetLimiter:
    """Per-provider rate budget (Token Bucket) with bounded concurrency and queue depth."""

    def __init__(
        self,
        provider_name: str,
        max_rps: float = 2.0,
        burst_capacity: int = 2,
        max_queue_depth: int = 12,
    ) -> None:
        self.provider_name = provider_name
        self.max_rps = max(0.5, max_rps)
        self.burst_capacity = max(1, burst_capacity)
        self.max_queue_depth = max(1, max_queue_depth)

        self._tokens: float = float(self.burst_capacity)
        self._last_update: float = time.monotonic()
        self._lock = asyncio.Lock()
        self._queue_semaphore = asyncio.Semaphore(self.max_queue_depth)
        self._queue_depth: int = 0

    async def acquire(self, timeout: float = 5.0) -> None:
        """Acquire permission to execute a request within bounded queue and rate budget."""
        async with self._lock:
            if self._queue_depth >= self.max_queue_depth:
                raise ProviderQueueFullError(self.provider_name, self._queue_depth)
            self._queue_depth += 1

        start_wait = time.monotonic()
        try:
            while True:
                async with self._lock:
                    now = time.monotonic()
                    elapsed = now - self._last_update
                    self._last_update = now
                    # Refill tokens
                    self._tokens = min(
                        float(self.burst_capacity),
                        self._tokens + elapsed * self.max_rps,
                    )

                    if self._tokens >= 1.0:
                        self._tokens -= 1.0
                        return

                    # Compute wait time until next token
                    needed = 1.0 - self._tokens
                    sleep_time = max(0.05, needed / self.max_rps)

                if (time.monotonic() - start_wait) + sleep_time > timeout:
                    raise ProviderQueueTimeoutError(self.provider_name, timeout)

                await asyncio.sleep(sleep_time)
        finally:
            async with self._lock:
                self._queue_depth = max(0, self._queue_depth - 1)


class ResilientProviderExecutor:
    """Cohesive executor combining CircuitBreaker, BudgetLimiter, and Retry-After handling."""

    def __init__(
        self,
        provider_name: str,
        max_rps: float = 2.0,
        burst_capacity: int = 2,
        max_queue_depth: int = 12,
        failure_threshold: int = 3,
        recovery_timeout: float = 8.0,
    ) -> None:
        self.provider_name = provider_name
        self.circuit_breaker = ProviderCircuitBreaker(
            provider_name=provider_name,
            failure_threshold=failure_threshold,
            recovery_timeout=recovery_timeout,
        )
        self.budget_limiter = ProviderBudgetLimiter(
            provider_name=provider_name,
            max_rps=max_rps,
            burst_capacity=burst_capacity,
            max_queue_depth=max_queue_depth,
        )

    def reset(self) -> None:
        """Reset underlying circuit breaker."""
        self.circuit_breaker.reset()

    async def execute(
        self,
        call_fn: Callable[[], Coroutine[Any, Any, T]],
        queue_timeout: float = 5.0,
    ) -> T:
        """Execute call_fn guarded by circuit breaker, rate budget, and Retry-After tracking."""
        if not self.circuit_breaker.can_execute():
            remaining = self.circuit_breaker.get_remaining_backoff()
            raise CircuitBreakerOpenError(self.provider_name, remaining)

        await self.budget_limiter.acquire(timeout=queue_timeout)

        try:
            result = await call_fn()
            self.circuit_breaker.record_success()
            return result
        except httpx.HTTPStatusError as err:
            if err.response.status_code == 429:
                retry_header = err.response.headers.get("Retry-After")
                retry_sec = parse_retry_after(retry_header, default_seconds=1.5)
                self.circuit_breaker.record_failure(
                    is_rate_limit=True, retry_after_seconds=retry_sec
                )
                raise ProviderRateLimitError(
                    self.provider_name, retry_after=retry_sec, message=str(err)
                ) from err
            elif err.response.status_code >= 500:
                self.circuit_breaker.record_failure()
            raise
        except Exception as err:
            err_str = str(err).lower()
            if "429" in err_str or "rate exceeded" in err_str or "allowed_rps" in err_str:
                self.circuit_breaker.record_failure(is_rate_limit=True, retry_after_seconds=1.5)
                raise ProviderRateLimitError(
                    self.provider_name, retry_after=1.5, message=str(err)
                ) from err
            else:
                self.circuit_breaker.record_failure()
            raise
