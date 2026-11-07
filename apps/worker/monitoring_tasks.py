"""Asynchronous task execution cycles for scanning, outbox dispatching, and health."""

import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from guardian.monitoring.models import MonitoringLagReport, ScanResult
from guardian.monitoring.outbox_worker import OutboxDeliveryWorker
from guardian.monitoring.wallet_monitor import WalletMonitor
from guardian.storage.models import Wallet

logger = logging.getLogger("guardian.worker.tasks")


async def run_wallet_scanning_cycle(
    wallet_monitor: WalletMonitor,
    session_maker: async_sessionmaker[AsyncSession],
) -> list[ScanResult]:
    """Execute scanning pass across all registered and enabled receiving wallets."""
    async with session_maker() as session:
        stmt = select(Wallet).where(Wallet.enabled.is_(True))
        wallets = (await session.execute(stmt)).scalars().all()

    results: list[ScanResult] = []
    for w in wallets:
        try:
            res = await wallet_monitor.scan_wallet_range(w.id)
            results.append(res)
        except Exception as err:
            logger.exception("Unexpected error scanning wallet %s: %s", w.address_normalized, err)

    return results


async def run_outbox_delivery_cycle(
    outbox_worker: OutboxDeliveryWorker,
    limit: int = 50,
) -> dict[str, int]:
    """Drain and dispatch pending or retrying notification outbox records."""
    try:
        return await outbox_worker.process_outbox_batch(limit=limit)
    except Exception as err:
        logger.exception("Error in outbox delivery cycle: %s", err)
        return {"recovered": 0, "claimed": 0, "sent": 0, "retried": 0, "failed": 0}


async def run_monitoring_health_cycle(
    wallet_monitor: WalletMonitor,
    session_maker: async_sessionmaker[AsyncSession],
) -> list[MonitoringLagReport]:
    """Check and return cursor lag metrics for all enabled wallets."""
    async with session_maker() as session:
        stmt = select(Wallet).where(Wallet.enabled.is_(True))
        wallets = (await session.execute(stmt)).scalars().all()

    reports: list[MonitoringLagReport] = []
    for w in wallets:
        try:
            rep = await wallet_monitor.check_wallet_lag(w.id)
            reports.append(rep)
            if rep.is_stale:
                logger.warning(
                    "ALERT: Monitoring cursor for wallet %s is STALE! Lag: %d blocks",
                    w.address_normalized,
                    rep.lag_blocks,
                )
        except Exception as err:
            logger.error("Failed calculating lag for wallet %s: %s", w.address_normalized, err)

    return reports
