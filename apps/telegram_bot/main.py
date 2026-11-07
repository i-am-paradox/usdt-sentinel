"""Telegram Bot Entrypoint and dependency wiring for USDT Guardian Pro."""

import asyncio
import logging
from typing import Any

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.telegram_bot.handlers import (
    admin_router,
    allocate_router,
    balance_router,
    common_router,
    history_router,
    invoice_router,
    verification_router,
)
from apps.telegram_bot.middleware import (
    AuthorizationMiddleware,
    DeduplicationMiddleware,
    RateLimitMiddleware,
)
from guardian.blockchain.adapters import (
    AdapterRegistry,
    BSCAdapter,
    EthereumAdapter,
    TronAdapter,
)
from guardian.blockchain.balance import BalanceService
from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.monitor import RPCHealthMonitor
from guardian.core.config import Settings, get_settings
from guardian.storage.database import get_async_engine, get_async_session_maker
from guardian.verification.finality import FinalityEngine

logger = logging.getLogger("guardian.telegram_bot")


def build_bot(
    settings: Settings | None = None,
    session_maker: async_sessionmaker[AsyncSession] | None = None,
    finality_engine: FinalityEngine | Any | None = None,
    balance_service: BalanceService | Any | None = None,
    rpc_monitor: RPCHealthMonitor | Any | None = None,
    provider_primary: BSCProviderClient | Any | None = None,
    provider_secondary: BSCProviderClient | Any | None = None,
    adapter_registry: AdapterRegistry | Any | None = None,
) -> tuple[Bot, Dispatcher]:
    """Instantiate Bot, Dispatcher, Middlewares, and Routers with dependency injection."""
    st = settings or get_settings()
    sm = session_maker or get_async_session_maker(st.DATABASE_URL)

    # Blockchain providers & services
    p1 = provider_primary or BSCProviderClient(
        endpoint_url=st.BSC_RPC_PRIMARY or st.BSC_RPC_URL,
        timeout_seconds=st.RPC_TIMEOUT_SECONDS,
        max_attempts=st.RPC_MAX_ATTEMPTS,
    )
    p2 = provider_secondary or BSCProviderClient(
        endpoint_url=st.BSC_RPC_SECONDARY or st.BSC_RPC_URL,
        timeout_seconds=st.RPC_TIMEOUT_SECONDS,
        max_attempts=st.RPC_MAX_ATTEMPTS,
    )
    fe = finality_engine or FinalityEngine(
        provider_primary=p1,
        provider_secondary=p2,
        settings=st,
    )
    bs = balance_service or BalanceService(
        provider_primary=p1,
        provider_secondary=p2,
        settings=st,
    )
    rm = rpc_monitor or RPCHealthMonitor(settings=st)

    # Multi-Chain Adapter Registry
    if adapter_registry is None:
        bsc_ad = BSCAdapter(finality_engine=fe, balance_service=bs, settings=st)
        eth_ad = EthereumAdapter(settings=st)
        tron_ad = TronAdapter(settings=st)
        adapter_registry = AdapterRegistry(adapters=[bsc_ad, eth_ad, tron_ad], settings=st)

    token = st.TELEGRAM_BOT_TOKEN.get_secret_value()
    # Dummy token if unconfigured (for tests or initial build without network)
    bot = Bot(
        token=token if token else "0000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )

    dp = Dispatcher()

    dp["settings"] = st
    dp["session_maker"] = sm
    dp["finality_engine"] = fe
    dp["balance_service"] = bs
    dp["rpc_monitor"] = rm
    dp["adapter_registry"] = adapter_registry

    dp.update.outer_middleware(DeduplicationMiddleware())

    auth_middleware = AuthorizationMiddleware(session_maker=sm, settings=st)
    rate_limiter = RateLimitMiddleware(
        rate_limit_count=15,
        window_seconds=10.0,
        public_rate_limit_count=st.PUBLIC_RATE_LIMIT_COUNT,
        public_window_seconds=st.PUBLIC_RATE_LIMIT_WINDOW_SECONDS,
    )

    dp.message.middleware(auth_middleware)
    dp.callback_query.middleware(auth_middleware)

    dp.message.middleware(rate_limiter)
    dp.callback_query.middleware(rate_limiter)

    for r in (
        common_router,
        verification_router,
        balance_router,
        invoice_router,
        allocate_router,
        history_router,
        admin_router,
    ):
        r._parent_router = None
        dp.include_router(r)

    return bot, dp


async def main() -> None:
    """Initialize and run bot long-polling with graceful shutdown."""
    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger.info("Starting USDT Guardian Pro Telegram Bot...")
    logger.info("Security Mode: WATCH-ONLY (No private keys)")
    logger.info("Chain ID: %s (BSC Mainnet)", settings.BSC_CHAIN_ID)
    logger.info("Watch Wallet: %s", settings.WATCH_RECEIVING_WALLET)
    logger.info("Owner Telegram ID: %s", settings.OWNER_TELEGRAM_ID or "<not configured>")

    token = settings.TELEGRAM_BOT_TOKEN.get_secret_value()
    if not token or token.startswith("0000000000"):
        logger.warning(
            "TELEGRAM_BOT_TOKEN is missing or placeholder. Provide real token in .env to poll."
        )
        return

    engine = get_async_engine(settings.DATABASE_URL)
    session_maker = get_async_session_maker(settings.DATABASE_URL)

    bot, dp = build_bot(settings=settings, session_maker=session_maker)

    try:
        logger.info("Bot starting long-polling...")
        await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())
    finally:
        logger.info("Closing bot session and database engine...")
        await bot.session.close()
        await engine.dispose()
        logger.info("Bot shutdown clean.")


def run() -> None:
    """Synchronous CLI entrypoint."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Bot process interrupted by user.")


if __name__ == "__main__":
    run()
