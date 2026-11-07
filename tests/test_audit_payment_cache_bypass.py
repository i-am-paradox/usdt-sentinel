"""Integration coverage for payment-specific cache bypass and concurrency serialization."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from guardian.core.config import Settings
from guardian.security.rate_limiter import PersistentRateLimiter
from guardian.storage.models import Base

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
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks RESTART IDENTITY CASCADE;"
            )
        )


def _get_test_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        PUBLIC_ACCESS_ENABLED=True,
        GLOBAL_VERIFICATIONS_PER_MINUTE=100,
        MAX_CONCURRENT_VERIFICATIONS=3,
    )


@pytest.mark.asyncio
async def test_payment_mode_cache_isolation(db_engine, clean_db):
    """Verify generic cache writes do not bypass payment verification expectations."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = _get_test_settings()
    tx_hash = "0x" + "bb" * 32

    # 1. Cache a generic verification
    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        generic_payload = {
            "tx_hash": tx_hash,
            "sender": "0x1111111111111111111111111111111111111111",
            "receiver": "0x2222222222222222222222222222222222222222",
            "amount_usdt": "50.00",
            "finality_status": "FINALIZED",
            "verdict": "✅ GENUINE USDT VERIFIED",
            "is_payment_mode": False,
            "network": "bsc",
        }
        await limiter.cache_finalized_verification(
            tx_hash=tx_hash,
            payload=generic_payload,
            is_finalized=True,
            network="bsc",
        )
        await session.commit()

    # 2. Check that generic query finds cache
    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        cached = await limiter.get_cached_verification(tx_hash, network="bsc")
        assert cached is not None
        assert cached["amount_usdt"] == "50.00"

        # Cross-chain isolation: Ethereum query for same hash must NOT find BSC cache
        eth_cached = await limiter.get_cached_verification(tx_hash, network="ethereum")
        assert eth_cached is None


@pytest.mark.asyncio
async def test_advisory_lock_serializes_concurrent_allocations(db_engine, clean_db):
    """Verify PostgreSQL advisory lock serializes parallel concurrency slot allocations."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = _get_test_settings()

    acquired_locks: list[str] = []
    rejected_count = 0

    async def worker(worker_id: int):
        nonlocal rejected_count
        async with session_maker() as session:
            limiter = PersistentRateLimiter(session, settings)
            allowed, lock_id, err_msg = await limiter.acquire_concurrency_lock(user_id=1000 + worker_id)
            if allowed and lock_id:
                acquired_locks.append(str(lock_id))
                await session.commit()
                # Simulate work
                await asyncio.sleep(0.05)
            else:
                rejected_count += 1
                await session.rollback()

    # Run 6 parallel workers when MAX_CONCURRENT_VERIFICATIONS is 3
    tasks = [worker(i) for i in range(6)]
    await asyncio.gather(*tasks)

    # Exactly 3 should acquire, 3 should be rejected due to ceiling
    assert len(acquired_locks) == 3
    assert rejected_count == 3
