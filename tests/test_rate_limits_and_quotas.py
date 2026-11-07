"""Tests for proposed rate limits, UTC midnight reset, decoupled daily quota, and concurrency."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from aiogram.types import Message
import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from guardian.core.config import Settings
from guardian.domain.networks import SupportedNetwork
from guardian.security.balance_quota import DAILY_BALANCE_LIMIT, DailyBalanceQuotaService
from guardian.security.rate_limiter import PersistentRateLimiter
from guardian.storage.models import (
    ActiveVerificationLock,
    Base,
    RateLimitEntry,
    TelegramUserRole,
)

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"
PUBLIC_USER_ID = 8887776665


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
                "active_verification_locks, system_kill_switches, "
                "telegram_callback_tokens, telegram_users, payment_allocations, "
                "verification_evidence, chain_events, audit_logs, payments, wallets "
                "RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks, system_kill_switches, "
                "telegram_callback_tokens, telegram_users, payment_allocations, "
                "verification_evidence, chain_events, audit_logs, payments, wallets "
                "RESTART IDENTITY CASCADE;"
            )
        )


def test_proposed_ceilings_configuration():
    """Verify Settings defaults match the requested proposed rate limit ceilings."""
    s = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
    )
    assert s.PUBLIC_REQUESTS_PER_MINUTE == 30
    assert s.PUBLIC_REQUESTS_PER_DAY == 500
    assert s.GLOBAL_VERIFICATIONS_PER_MINUTE == 120
    assert s.MAX_CONCURRENT_VERIFICATIONS == 12
    assert s.PUBLIC_RATE_LIMIT_COUNT == 30
    assert s.TRON_MAX_CONCURRENT_REQUESTS == 4
    assert DAILY_BALANCE_LIMIT == 10


@pytest.mark.asyncio
async def test_daily_quota_strict_utc_midnight_reset(db_engine, clean_db):
    """Verify daily quota strictly resets at 00:00 UTC (yesterday entries ignored)."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        PUBLIC_REQUESTS_PER_DAY=200,
        PUBLIC_REQUESTS_PER_MINUTE=10,
    )

    now = datetime.now(UTC)
    utc_midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday = utc_midnight - timedelta(hours=2)

    # Pre-seed 200 daily quota entries from yesterday UTC
    async with session_maker() as session:
        for _ in range(200):
            session.add(
                RateLimitEntry(
                    identifier=f"user:{PUBLIC_USER_ID}",
                    scope="day",
                    created_at=yesterday,
                )
            )
        await session.commit()

    # Even though 200 entries exist from yesterday, today's allowance must be fresh
    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        allowed, err = await limiter.check_and_record_request(
            PUBLIC_USER_ID, TelegramUserRole.PUBLIC
        )
        assert allowed is True
        assert err is None

    # Now add 200 entries created today UTC
    async with session_maker() as session:
        today_time = utc_midnight + timedelta(minutes=5)
        for _ in range(200):
            session.add(
                RateLimitEntry(
                    identifier=f"user:{PUBLIC_USER_ID}",
                    scope="day",
                    created_at=today_time,
                )
            )
        await session.commit()

    # User must now be blocked by daily quota
    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        allowed, err = await limiter.check_and_record_request(
            PUBLIC_USER_ID, TelegramUserRole.PUBLIC
        )
        assert allowed is False
        assert "Daily quota exceeded" in str(err)
        assert "00:00 UTC" in str(err)


@pytest.mark.asyncio
async def test_decoupled_daily_quota_accounting(db_engine, clean_db):
    """Verify check_and_record_request does not consume daily quota until record_successful_verification."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        PUBLIC_REQUESTS_PER_DAY=200,
        PUBLIC_REQUESTS_PER_MINUTE=10,
    )

    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        # Run 5 checks (simulating user queries or retries)
        for _ in range(5):
            allowed, _ = await limiter.check_and_record_request(
                PUBLIC_USER_ID, TelegramUserRole.PUBLIC
            )
            assert allowed is True

        # Count daily quota entries: must be 0!
        daily_count = (
            await session.execute(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.identifier == f"user:{PUBLIC_USER_ID}",
                    RateLimitEntry.scope == "day",
                )
            )
        ).scalar() or 0
        assert daily_count == 0

        # Now simulate a completed successful verification
        await limiter.record_successful_verification(PUBLIC_USER_ID)

        # Count daily quota entries: must now be 1
        daily_count_after = (
            await session.execute(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.identifier == f"user:{PUBLIC_USER_ID}",
                    RateLimitEntry.scope == "day",
                )
            )
        ).scalar() or 0
        assert daily_count_after == 1


@pytest.mark.asyncio
async def test_concurrency_capacity_up_to_6(db_engine, clean_db):
    """Verify atomic concurrency enforcement allows up to 6 concurrent locks and rejects the 7th."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        MAX_CONCURRENT_VERIFICATIONS=6,
    )

    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        locks = []

        # 6 concurrent verifications must succeed
        for i in range(6):
            ok, lock_id, err = await limiter.acquire_concurrency_lock(
                user_id=1000 + i,
                tx_hash=f"0x{i:064x}",
            )
            assert ok is True
            assert lock_id is not None
            assert err is None
            locks.append(lock_id)

        # 7th concurrent verification must be rejected with SERVICE_BUSY
        ok_7, lock_7, err_7 = await limiter.acquire_concurrency_lock(
            user_id=1007,
            tx_hash="0x0000000000000000000000000000000000000000000000000000000000000007",
        )
        assert ok_7 is False
        assert lock_7 is None
        assert "SERVICE_BUSY" in str(err_7)
        assert "6" in str(err_7)

        # Release 1 lock
        await limiter.release_concurrency_lock(locks[0])

        # 7th can now acquire successfully
        ok_retry, lock_retry, _ = await limiter.acquire_concurrency_lock(
            user_id=1007,
            tx_hash="0x0000000000000000000000000000000000000000000000000000000000000007",
        )
        assert ok_retry is True
        assert lock_retry is not None

        # Clean up remaining
        for lid in locks[1:]:
            await limiter.release_concurrency_lock(lid)
        await limiter.release_concurrency_lock(lock_retry)


@pytest.mark.asyncio
async def test_retry_after_seconds_in_rate_limit_message(db_engine, clean_db):
    """Verify user per-minute limit returns calculated retry-after seconds."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        PUBLIC_REQUESTS_PER_MINUTE=2,
    )

    async with session_maker() as session:
        limiter = PersistentRateLimiter(session, settings)
        ok1, _ = await limiter.check_and_record_request(PUBLIC_USER_ID, TelegramUserRole.PUBLIC)
        assert ok1 is True
        ok2, _ = await limiter.check_and_record_request(PUBLIC_USER_ID, TelegramUserRole.PUBLIC)
        assert ok2 is True

        # 3rd request is blocked
        ok3, err3 = await limiter.check_and_record_request(PUBLIC_USER_ID, TelegramUserRole.PUBLIC)
        assert ok3 is False
        assert "RATE_LIMITED" in str(err3)
        assert "Please retry in" in str(err3)


@pytest.mark.asyncio
async def test_network_prompt_zero_quota_consumption(db_engine, clean_db):
    """Verify presenting network selection keyboard consumes ZERO rate limit entries and ZERO locks."""
    from apps.telegram_bot.handlers.verification import _handle_tx_verification
    from guardian.blockchain.adapters.registry import AdapterRegistry

    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        AUTO_DETECT_ENABLED=False,
    )

    mock_msg = AsyncMock(spec=Message)
    mock_status_msg = AsyncMock(spec=Message)
    mock_status_msg.edit_text = AsyncMock()

    # Mock adapter registry with 2 enabled adapters
    registry = MagicMock(spec=AdapterRegistry)
    adapter1 = MagicMock()
    adapter1.network_id = SupportedNetwork.BSC
    adapter2 = MagicMock()
    adapter2.network_id = SupportedNetwork.ETHEREUM
    registry.get_enabled_adapters.return_value = [adapter1, adapter2]

    async with session_maker() as session:
        await _handle_tx_verification(
            message=mock_msg,
            clean_tx="0xf190e810e5e038e330bac2a370435a0f44f2f0ecdf1ddf37efeb55e963cb9e42",
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            user_id=PUBLIC_USER_ID,
            adapter_registry=registry,
            target_network=None,  # User hasn't chosen yet
            status_msg=mock_status_msg,
            settings=settings,
        )

        # Assert network selection prompt was rendered
        assert mock_status_msg.edit_text.called
        assert "SELECT NETWORK" in str(mock_status_msg.edit_text.call_args)

        # Assert ZERO rate limit entries were recorded!
        rate_entries = (
            await session.execute(select(func.count(RateLimitEntry.id)))
        ).scalar() or 0
        assert rate_entries == 0

        # Assert ZERO active verification locks were retained!
        locks_count = (
            await session.execute(select(func.count(ActiveVerificationLock.id)))
        ).scalar() or 0
        assert locks_count == 0


@pytest.mark.asyncio
async def test_failed_rpc_does_not_consume_daily_quota(db_engine, clean_db):
    """Verify that a provider RPC failure or exception does NOT burn user's successful daily quota."""
    from apps.telegram_bot.handlers.verification import _handle_tx_verification
    from guardian.blockchain.adapters.registry import AdapterRegistry

    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_TOKEN",
        PUBLIC_REQUESTS_PER_DAY=200,
        PUBLIC_REQUESTS_PER_MINUTE=10,
    )

    mock_msg = AsyncMock(spec=Message)
    mock_status_msg = AsyncMock(spec=Message)
    mock_status_msg.edit_text = AsyncMock()

    # Mock adapter that raises provider error
    registry = MagicMock(spec=AdapterRegistry)
    adapter = MagicMock()
    adapter.is_enabled = True
    adapter.verify_transaction = AsyncMock(side_effect=RuntimeError("RPC Connection Timeout"))
    registry.get_adapter.return_value = adapter
    registry.get_enabled_adapters.return_value = [adapter]

    async with session_maker() as session:
        await _handle_tx_verification(
            message=mock_msg,
            clean_tx="0xf190e810e5e038e330bac2a370435a0f44f2f0ecdf1ddf37efeb55e963cb9e42",
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            user_id=PUBLIC_USER_ID,
            adapter_registry=registry,
            target_network=SupportedNetwork.BSC,
            status_msg=mock_status_msg,
            settings=settings,
        )

        # Assert provider error was displayed
        assert mock_status_msg.edit_text.called
        assert "Verification Error" in str(mock_status_msg.edit_text.call_args)

        # Assert daily quota entry was NOT recorded!
        daily_count = (
            await session.execute(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.identifier == f"user:{PUBLIC_USER_ID}",
                    RateLimitEntry.scope == "day",
                )
            )
        ).scalar() or 0
        assert daily_count == 0
