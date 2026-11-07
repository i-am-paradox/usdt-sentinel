"""Pytest configuration and shared test fixtures."""

import os
from collections.abc import Generator

import pytest

from guardian.core.config import Settings, get_settings


@pytest.fixture(autouse=True)
def clean_environment() -> Generator[None, None, None]:
    """Ensure test environment does not inherit host environment variables."""
    old_env = os.environ.copy()
    # Remove any project-specific env vars that might be set in the shell
    for key in list(os.environ.keys()):
        if key.startswith(
            (
                "BSC_",
                "RPC_",
                "TELEGRAM_",
                "APPROVED_USDT_",
                "WATCH_RECEIVING_",
                "PUBLIC_",
                "ETH_",
                "TRON_",
                "AUTO_DETECT_",
            )
        ):
            del os.environ[key]
    os.environ["PUBLIC_ACCESS_ENABLED"] = "false"
    os.environ["ETH_ENABLED"] = "false"
    os.environ["TRON_ENABLED"] = "false"
    get_settings.cache_clear()
    yield
    os.environ.clear()
    os.environ.update(old_env)
    get_settings.cache_clear()


@pytest.fixture
def test_settings() -> Settings:
    """Provide a fresh instance of Settings with test environment parameters."""
    return Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:TEST_BOT_TOKEN_FOR_FIXTURES",
        TELEGRAM_ADMIN_IDS=[123456789],
    )
