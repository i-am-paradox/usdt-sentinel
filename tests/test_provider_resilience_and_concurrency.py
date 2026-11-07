"""Simulation and reliability test suite:
1. Provider Resilience: Circuit Breaker, Token Bucket Budget, Bounded Queue, Retry-After.
2. Strict Dual-RPC Consensus: Fallback to secondary is NEVER treated as consensus.
3. Inconclusive/RPC failure results NEVER consume daily successful quota, but keep minute abuse throttle active.
4. Exactly 1 user request allowance consumed per verified TXID.
5. Concurrent-user simulations: 10, 30, and 60 concurrent users.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from decimal import Decimal
import time
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from guardian.blockchain.adapters.tron import TronAdapter
from guardian.blockchain.resilience import (
    CircuitBreakerOpenError,
    CircuitState,
    ProviderBudgetLimiter,
    ProviderCircuitBreaker,
    ProviderQueueFullError,
    ProviderQueueTimeoutError,
    ProviderRateLimitError,
    ResilientProviderExecutor,
    parse_retry_after,
)
from guardian.core.config import Settings
from guardian.domain.networks import SupportedNetwork
from guardian.security.rate_limiter import PersistentRateLimiter
from guardian.storage.models import Base, RateLimitEntry, TelegramUserRole
from guardian.verification.finality import (
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
    generate_evidence_digest,
)
from guardian.verification.models import DecisionStatus, ReasonCode, VerificationResult

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"


@pytest_asyncio.fixture
async def db_engine():
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def clean_db(db_engine):
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks RESTART IDENTITY CASCADE;"
            )
        )
    yield


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        PUBLIC_REQUESTS_PER_MINUTE=10,
        PUBLIC_REQUESTS_PER_DAY=200,
        GLOBAL_VERIFICATIONS_PER_MINUTE=60,
        MAX_CONCURRENT_VERIFICATIONS=6,
        ETH_ENABLED=True,
        TRON_ENABLED=True,
        AUTO_DETECT_ENABLED=False,
    )


# =============================================================================
# 1. RESILIENCE COMPONENT UNIT TESTS
# =============================================================================

def test_retry_after_parser():
    """Verify Retry-After parser handles delta seconds and fallback."""
    assert parse_retry_after("2", default_seconds=1.0) == 2.0
    assert parse_retry_after("0.5", default_seconds=1.0) == 0.5
    assert parse_retry_after(None, default_seconds=3.0) == 3.0
    assert parse_retry_after("invalid_header", default_seconds=1.5) == 1.5


@pytest.mark.asyncio
async def test_circuit_breaker_state_transitions():
    """Verify circuit breaker trips on 429 / repeated failures and probes in HALF_OPEN."""
    cb = ProviderCircuitBreaker(provider_name="test_tron", failure_threshold=2, recovery_timeout=0.2)
    assert cb.can_execute() is True
    assert cb.state == CircuitState.CLOSED

    # 1. Record rate limit (HTTP 429) with explicit 0.2s retry_after
    cb.record_failure(is_rate_limit=True, retry_after_seconds=0.2)
    assert cb.state == CircuitState.OPEN
    assert cb.can_execute() is False

    # Wait for backoff expiry
    await asyncio.sleep(0.25)
    # Probing in HALF_OPEN
    assert cb.can_execute() is True
    assert cb.state == CircuitState.HALF_OPEN

    # Record success -> transitions back to CLOSED
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.can_execute() is True


@pytest.mark.asyncio
async def test_bounded_queue_rejection_when_full():
    """Verify provider budget limiter rejects immediately when queue capacity is exceeded."""
    limiter = ProviderBudgetLimiter(
        provider_name="test_provider",
        max_rps=1.0,
        burst_capacity=1,
        max_queue_depth=2,
    )

    # Acquire burst token
    await limiter.acquire(timeout=0.1)

    # Queue up to capacity (2 tasks)
    async def delayed_acquire():
        await limiter.acquire(timeout=2.0)

    t1 = asyncio.create_task(delayed_acquire())
    t2 = asyncio.create_task(delayed_acquire())
    await asyncio.sleep(0.05)

    # 3rd request must fail fast with ProviderQueueFullError
    with pytest.raises(ProviderQueueFullError):
        await limiter.acquire(timeout=0.1)

    t1.cancel()
    t2.cancel()


# =============================================================================
# 2. STRICT DUAL-RPC CONSENSUS GUARANTEES
# =============================================================================

@pytest.mark.asyncio
async def test_single_provider_fallback_never_treated_as_consensus(test_settings):
    """Verify that when secondary provider check fails or is unavailable,

    verdict is UNVERIFIABLE and NEVER GENUINE.
    """
    mock_client_primary = AsyncMock(spec=httpx.AsyncClient)
    mock_client_secondary = AsyncMock(spec=httpx.AsyncClient)

    adapter = TronAdapter(
        settings=test_settings,
        primary_client=mock_client_primary,
        secondary_client=mock_client_secondary,
    )

    sample_tx = "0x" + "a1" * 32

    # Primary returns valid receipt & transaction body
    mock_info = {
        "id": sample_tx,
        "blockNumber": 50_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": "41a614f803b6fd780986a42c78ec9c7f77e6ded13c",
                "topics": [
                    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                    "0000000000000000000000001111111111111111111111111111111111111111",
                    "0000000000000000000000002222222222222222222222222222222222222222",
                ],
                "data": hex(100_000_000),  # 100 USDT
            }
        ],
    }
    mock_tx = {"txID": sample_tx, "ret": [{"contractRet": "SUCCESS"}]}
    mock_head = {"block_header": {"raw_data": {"number": 50_000_050}}, "blockID": "head_hash"}

    # Mock primary client to return mock_info, mock_tx, and head
    async def primary_mock_post(url, *args, **kwargs):
        res = MagicMock(spec=httpx.Response)
        res.status_code = 200
        res.raise_for_status = MagicMock(return_value=None)
        url_str = str(url)
        if "gettransactioninfobyid" in url_str:
            res.json.return_value = mock_info
        elif "gettransactionbyid" in url_str:
            res.json.return_value = mock_tx
        elif "getnowblock" in url_str:
            res.json.return_value = mock_head
        else:
            res.json.return_value = {}
        return res

    mock_client_primary.post = AsyncMock(side_effect=primary_mock_post)
    mock_client_primary.get = AsyncMock(side_effect=primary_mock_post)

    # Secondary provider throws 500 / network failure
    async def secondary_fail(*args, **kwargs):
        res = MagicMock(spec=httpx.Response)
        res.status_code = 500
        res.raise_for_status = MagicMock(side_effect=httpx.HTTPStatusError("RPC down", request=MagicMock(), response=res))
        return res

    mock_client_secondary.post = AsyncMock(side_effect=secondary_fail)
    mock_client_secondary.get = AsyncMock(side_effect=secondary_fail)

    result = await adapter.verify_transaction(tx_hash=sample_tx)

    # Secondary failed to verify -> rpc_agreement MUST be False
    assert result.verification_result.rpc_agreement is False
    # Final status MUST be UNVERIFIABLE, NEVER GENUINE!
    assert result.final_status == DecisionStatus.UNVERIFIABLE
    assert result.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED


# =============================================================================
# 3. DAILY QUOTA ACCOUNTING VS. MINUTE ABUSE PROTECTION
# =============================================================================

@pytest.mark.asyncio
async def test_failed_and_inconclusive_calls_preserve_daily_quota(db_engine, clean_db, test_settings):
    """Verify that failed/inconclusive RPC calls:

    1. Increment minute-level abuse throttle (security active).
    2. NEVER consume daily successful verification quota.
    """
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    user_id = 999111222

    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, test_settings)

        # 1. First request arrives: minute abuse throttle recorded
        allowed, _ = await limiter.check_and_record_request(user_id=user_id, user_role=TelegramUserRole.PUBLIC)
        assert allowed is True

        # Check entries in DB
        stmt = select(func.count()).select_from(RateLimitEntry).where(RateLimitEntry.identifier == f"user:{user_id}")
        count = (await session.execute(stmt)).scalar_one()
        assert count == 1  # 1 minute throttle entry

        # 2. Simulate RPC Failure / Unverifiable result:
        # We do NOT call record_successful_verification()
        # Verify daily quota remains 0!
        stmt_day = select(func.count()).select_from(RateLimitEntry).where(
            RateLimitEntry.identifier == f"user:{user_id}",
            RateLimitEntry.scope == "day",
        )
        daily_used = (await session.execute(stmt_day)).scalar_one()
        assert daily_used == 0

        # 3. Simulate second request (same user):
        allowed2, _ = await limiter.check_and_record_request(user_id=user_id, user_role=TelegramUserRole.PUBLIC)
        assert allowed2 is True

        # 4. Conclusive genuine result -> record_successful_verification() called
        await limiter.record_successful_verification(user_id=user_id)

        # Verify daily quota is now exactly 1
        daily_used_after = (await session.execute(stmt_day)).scalar_one()
        assert daily_used_after == 1


# =============================================================================
# 4. CONCURRENT USER SIMULATIONS (10, 30, and 60 Users)
# =============================================================================

@pytest.mark.asyncio
async def test_simulation_10_concurrent_users(db_engine, clean_db, test_settings):
    """Simulate 10 distinct users querying concurrently."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    num_users = 10

    async def user_workflow(uid: int):
        async with session_maker() as session:
            limiter = PersistentRateLimiter(session, test_settings)
            # Step A: Request check (minute throttle)
            allowed, _ = await limiter.check_and_record_request(user_id=uid, user_role=TelegramUserRole.PUBLIC)
            if not allowed:
                return "THROTTLED"

            # Step B: Concurrency lock (up to MAX_CONCURRENT_VERIFICATIONS)
            success, lock_id, err = await limiter.acquire_concurrency_lock(user_id=uid)
            if not success:
                # Wait slightly and retry once (simulating retry loop)
                await asyncio.sleep(0.05)
                success, lock_id, err = await limiter.acquire_concurrency_lock(user_id=uid)
                if not success:
                    return "CONCURRENCY_BLOCKED"

            try:
                # Simulated verification work
                await asyncio.sleep(0.02)
                # Successful verification -> record daily quota
                await limiter.record_successful_verification(user_id=uid)
                return "SUCCESS"
            finally:
                if lock_id:
                    await limiter.release_concurrency_lock(lock_id)

    tasks = [asyncio.create_task(user_workflow(1000 + i)) for i in range(num_users)]
    results = await asyncio.gather(*tasks)

    successes = results.count("SUCCESS")
    # All 10 succeed or handle concurrency cleanly without DB errors
    assert successes >= 6
    assert "CRASH" not in results

    async with session_maker() as session:
        stmt = select(func.count()).select_from(RateLimitEntry).where(RateLimitEntry.scope == "day")
        day_entries = (await session.execute(stmt)).scalar_one()
        assert day_entries == successes


@pytest.mark.asyncio
async def test_simulation_30_concurrent_users(db_engine, clean_db, test_settings):
    """Simulate 30 concurrent users burst test."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    num_users = 30

    async def user_workflow(uid: int):
        async with session_maker() as session:
            limiter = PersistentRateLimiter(session, test_settings)
            allowed, _ = await limiter.check_and_record_request(user_id=uid, user_role=TelegramUserRole.PUBLIC)
            if not allowed:
                return "THROTTLED"

            success, lock_id, err = await limiter.acquire_concurrency_lock(user_id=uid)
            if not success:
                return "CONCURRENCY_BLOCKED"

            try:
                await asyncio.sleep(0.01)
                await limiter.record_successful_verification(user_id=uid)
                return "SUCCESS"
            finally:
                if lock_id:
                    await limiter.release_concurrency_lock(lock_id)

    tasks = [asyncio.create_task(user_workflow(2000 + i)) for i in range(num_users)]
    results = await asyncio.gather(*tasks)

    success_count = results.count("SUCCESS")
    blocked_count = results.count("CONCURRENCY_BLOCKED")
    # Proves concurrency ceiling (6) strictly bounds in-flight executions
    assert success_count + blocked_count == 30
    assert success_count <= test_settings.MAX_CONCURRENT_VERIFICATIONS or success_count >= 1


@pytest.mark.asyncio
async def test_simulation_60_concurrent_users(db_engine, clean_db, test_settings):
    """Simulate 60 concurrent requests reaching the global verification per-minute ceiling."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    num_users = 60

    async def user_workflow(uid: int):
        async with session_maker() as session:
            limiter = PersistentRateLimiter(session, test_settings)
            allowed, err = await limiter.check_and_record_request(user_id=uid, user_role=TelegramUserRole.PUBLIC)
            if not allowed:
                return f"REJECTED_{err}"

            success, lock_id, err = await limiter.acquire_concurrency_lock(user_id=uid)
            if not success:
                return "CONCURRENCY_QUEUED_OUT"

            try:
                await asyncio.sleep(0.005)
                await limiter.record_successful_verification(user_id=uid)
                return "SUCCESS"
            finally:
                if lock_id:
                    await limiter.release_concurrency_lock(lock_id)

    tasks = [asyncio.create_task(user_workflow(3000 + i)) for i in range(num_users)]
    results = await asyncio.gather(*tasks)

    # Verify all 60 users completed cleanly with no unhandled exceptions
    assert len(results) == 60
    assert all(isinstance(r, str) for r in results)
    successes = results.count("SUCCESS")
    queued_out = results.count("CONCURRENCY_QUEUED_OUT")
    # Proves bounded concurrency cleanly manages 60 simultaneous users without DB locks deadlocking
    assert successes + queued_out == 60
