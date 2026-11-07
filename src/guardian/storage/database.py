"""Async SQLAlchemy engine and session factory for PostgreSQL with asyncpg."""

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from guardian.core.config import get_settings
from guardian.storage.models import Base


def get_async_engine(database_url: str | None = None) -> AsyncEngine:
    """Create and configure an asynchronous SQLAlchemy engine for PostgreSQL."""
    url = database_url or get_settings().DATABASE_URL
    return create_async_engine(
        url,
        echo=False,
        pool_size=10,
        max_overflow=20,
        pool_pre_ping=True,
    )


def get_async_session_maker(
    engine_or_url: AsyncEngine | str | None = None,
) -> async_sessionmaker[AsyncSession]:
    """Create a scoped async session factory bound to the async engine."""
    if isinstance(engine_or_url, str):
        eng = get_async_engine(engine_or_url)
    elif engine_or_url is not None:
        eng = engine_or_url
    else:
        eng = get_async_engine()
    return async_sessionmaker(
        bind=eng,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def init_db_schema(engine: AsyncEngine) -> None:
    """Initialize relational database schema tables directly."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def drop_db_schema(engine: AsyncEngine) -> None:
    """Drop relational database schema tables (for test isolation)."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Yield an active asynchronous database session."""
    session_factory = get_async_session_maker()
    async with session_factory() as session:
        try:
            yield session
        finally:
            await session.close()
