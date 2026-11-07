"""Background Worker Entrypoint for USDT Guardian Pro.

Continuously runs persistent wallet monitoring cycles, dual-RPC consensus discovery,
blockchain finality verification, and transactional outbox Telegram alert dispatching.
"""

import asyncio
import logging

from aiogram import Bot
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode

from apps.worker.monitoring_tasks import (
    run_monitoring_health_cycle,
    run_outbox_delivery_cycle,
    run_wallet_scanning_cycle,
)
from guardian.blockchain.client import BSCProviderClient
from guardian.core.config import get_settings
from guardian.monitoring.outbox_worker import OutboxDeliveryWorker
from guardian.monitoring.wallet_monitor import WalletMonitor
from guardian.storage.database import get_async_engine, get_async_session_maker
from guardian.verification.finality import FinalityEngine

logger = logging.getLogger("guardian.worker")


async def main() -> None:
    """Initialize and run background wallet monitoring and outbox dispatch loops."""
    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger.info("Starting USDT Guardian Pro Worker...")
    logger.info("Monitoring Chain: BSC Mainnet (Chain ID %s)", settings.BSC_CHAIN_ID)
    logger.info("Token Contract: %s", settings.APPROVED_USDT_CONTRACT)
    logger.info("Batch Size: %d blocks", settings.MONITOR_BATCH_SIZE_BLOCKS)
    logger.info("Confirmation Depth: %d blocks", settings.CONFIRMATION_BLOCKS_REQUIRED)

    engine = get_async_engine(settings.DATABASE_URL)
    session_maker = get_async_session_maker(settings.DATABASE_URL)

    # Initialize dual RPC providers
    p1 = BSCProviderClient(
        endpoint_url=settings.BSC_RPC_PRIMARY or settings.BSC_RPC_URL,
        timeout_seconds=settings.RPC_TIMEOUT_SECONDS,
        max_attempts=settings.RPC_MAX_ATTEMPTS,
    )
    p2 = BSCProviderClient(
        endpoint_url=settings.BSC_RPC_SECONDARY or settings.BSC_RPC_URL,
        timeout_seconds=settings.RPC_TIMEOUT_SECONDS,
        max_attempts=settings.RPC_MAX_ATTEMPTS,
    )

    finality_engine = FinalityEngine(
        provider_primary=p1,
        provider_secondary=p2,
        settings=settings,
    )

    wallet_monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=finality_engine,
        settings=settings,
        token_contract=settings.APPROVED_USDT_CONTRACT,
        batch_size=settings.MONITOR_BATCH_SIZE_BLOCKS,
    )

    token = settings.TELEGRAM_BOT_TOKEN.get_secret_value()
    bot = Bot(
        token=token if token else "0000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )

    outbox_worker = OutboxDeliveryWorker(
        session_maker=session_maker,
        bot=bot,
        max_retries=settings.OUTBOX_MAX_RETRIES,
        claim_timeout_seconds=settings.OUTBOX_CLAIM_TIMEOUT_SECONDS,
    )

    scan_interval = settings.MONITOR_POLL_INTERVAL_SECONDS
    outbox_interval = settings.OUTBOX_POLL_INTERVAL_SECONDS

    logger.info("Worker initialization complete. Starting background polling loops...")

    try:
        while True:
            scan_results = await run_wallet_scanning_cycle(wallet_monitor, session_maker)
            for sr in scan_results:
                if sr.events_discovered > 0:
                    logger.info(
                        "Discovered %d transfers on wallet %s",
                        sr.events_discovered,
                        sr.wallet_address,
                    )

            outbox_metrics = await run_outbox_delivery_cycle(outbox_worker)
            if outbox_metrics["sent"] > 0 or outbox_metrics["failed"] > 0:
                logger.info("Outbox cycle metrics: %s", outbox_metrics)

            await run_monitoring_health_cycle(wallet_monitor, session_maker)

            await asyncio.sleep(min(scan_interval, outbox_interval))
    except asyncio.CancelledError:
        logger.info("Worker loops received cancellation request.")
    finally:
        logger.info("Closing worker connections and database engine...")
        await bot.session.close()
        await engine.dispose()
        logger.info("Worker shutdown clean.")


def run() -> None:
    """Synchronous worker CLI entrypoint."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Worker process interrupted by user.")


if __name__ == "__main__":
    run()
