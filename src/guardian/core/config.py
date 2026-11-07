"""Centralized, validated environment configuration using Pydantic Settings.

Enforces production-grade configuration rules, watch-only wallet security,
and verified BSC Mainnet constants.
"""

import os
from functools import lru_cache
from typing import Any, Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from web3 import Web3

from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT as DEFAULT_USDT_CONTRACT,
)
from guardian.domain.constants import (
    BSC_MAINNET_CHAIN_ID,
    DEFAULT_CONFIRMATION_BLOCKS,
)
from guardian.domain.constants import (
    WATCH_RECEIVING_WALLET as DEFAULT_WATCH_WALLET,
)
from guardian.security.invariants import assert_no_private_keys


class Settings(BaseSettings):
    """Central configuration for USDT Guardian Pro."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Environment
    ENVIRONMENT: Literal["development", "staging", "production", "test"] = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # API Server
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8000
    SECRET_KEY: SecretStr = SecretStr("insecure-dev-secret-key-change-in-production-min-32-chars")

    # Telegram Bot
    TELEGRAM_BOT_TOKEN: SecretStr = Field(
        default=SecretStr(""),
        validation_alias=AliasChoices("TELEGRAM_BOT_TOKEN", "BOT_TOKEN"),
    )
    OWNER_TELEGRAM_ID: int | None = Field(
        default=None,
        description="Immutable numeric Telegram user ID of the trusted bootstrap owner",
    )
    TELEGRAM_ADMIN_IDS: list[int] = Field(default_factory=list)

    # Public Access Configuration (Future Rollout, Disabled by Default)
    PUBLIC_ACCESS_ENABLED: bool = Field(
        default=False,
        description="Toggle public verification tier. Default is False (private operator only).",
    )
    PUBLIC_RATE_LIMIT_COUNT: int = Field(
        default=30,
        description="Maximum requests allowed per window for public users.",
    )
    PUBLIC_RATE_LIMIT_WINDOW_SECONDS: float = Field(
        default=60.0,
        description="Sliding rate limit window in seconds for public users.",
    )
    PUBLIC_REQUESTS_PER_MINUTE: int = Field(
        default=30,
        description="Maximum requests allowed per minute for a public user.",
    )
    PUBLIC_REQUESTS_PER_DAY: int = Field(
        default=500,
        description="Maximum successful requests allowed per UTC day for a public user.",
    )
    GLOBAL_VERIFICATIONS_PER_MINUTE: int = Field(
        default=120,
        description="Maximum global public verifications allowed per minute.",
    )
    MAX_CONCURRENT_VERIFICATIONS: int = Field(
        default=12,
        description="Maximum concurrent in-flight public verifications allowed globally.",
    )
    TRON_MAX_CONCURRENT_REQUESTS: int = Field(
        default=4,
        description="Maximum concurrent outbound requests to TRON API providers to prevent 429 throttling.",
    )
    KILL_SWITCH_PUBLIC_VERIFICATION: bool = Field(
        default=False,
        description="Emergency server-side kill switch to disable all public verifications.",
    )

    # Blockchain (BSC Mainnet)
    BSC_RPC_URL: str = "https://bsc-dataseed.binance.org/"
    BSC_CHAIN_ID: int = BSC_MAINNET_CHAIN_ID
    APPROVED_USDT_CONTRACT: str = DEFAULT_USDT_CONTRACT
    WATCH_RECEIVING_WALLET: str = DEFAULT_WATCH_WALLET
    CONFIRMATION_BLOCKS_REQUIRED: int = DEFAULT_CONFIRMATION_BLOCKS

    # BSC RPC Multi-Provider Infrastructure
    BSC_RPC_PRIMARY: str = ""
    BSC_RPC_SECONDARY: str = ""
    RPC_TIMEOUT_SECONDS: float = 10.0
    RPC_MAX_ATTEMPTS: int = 3
    RPC_MAX_BLOCK_LAG: int = 5
    RPC_COMPARISON_DEPTH: int = 3

    # Multi-Chain Feature Flags & Endpoints
    ETH_ENABLED: bool = Field(
        default=False,
        description="Toggle Ethereum ERC-20 USDT verification adapter.",
    )
    TRON_ENABLED: bool = Field(
        default=False,
        description="Toggle TRON TRC-20 USDT verification adapter.",
    )
    ETH_RPC_PRIMARY: str = Field(
        default="https://ethereum-rpc.publicnode.com",
        description="Primary Ethereum JSON-RPC endpoint URL.",
        validation_alias=AliasChoices("ETH_RPC_PRIMARY", "ETH_RPC_URL"),
    )
    ETH_RPC_SECONDARY: str = Field(
        default="https://rpc.mevblocker.io",
        description="Secondary Ethereum JSON-RPC endpoint URL.",
        validation_alias=AliasChoices("ETH_RPC_SECONDARY"),
    )
    ETH_CONFIRMATION_BLOCKS_REQUIRED: int = Field(
        default=32,
        description="Confirmation blocks required for Ethereum finality.",
    )
    TRON_API_PRIMARY: str = Field(
        default="https://api.trongrid.io",
        description="Primary TRON FullNode / Solidity API base URL.",
        validation_alias=AliasChoices("TRON_API_PRIMARY", "TRON_RPC_PRIMARY", "TRON_RPC_URL"),
    )
    TRON_API_SECONDARY: str = Field(
        default="https://api.tronstack.io",
        description="Secondary TRON FullNode / Solidity API base URL.",
        validation_alias=AliasChoices("TRON_API_SECONDARY", "TRON_RPC_SECONDARY"),
    )
    TRON_PRO_API_KEY: str | None = Field(
        default=None,
        description=(
            "Optional TronGrid API key (TRON-PRO-API-KEY) to increase rate limit "
            "from 3 RPS to 15 RPS."
        ),
    )
    TRON_CONFIRMATION_BLOCKS_REQUIRED: int = Field(
        default=19,
        description="Solidification block confirmations required for TRON.",
    )
    AUTO_DETECT_TIMEOUT_SECONDS: float = Field(
        default=5.0,
        description="Timeout per network for concurrent automatic network discovery.",
    )
    AUTO_DETECT_ENABLED: bool = Field(
        default=False,
        description=(
            "Allow automatic multi-network detection if user does not specify a network. "
            "Disabled by default per financial-grade accuracy policy."
        ),
    )

    # Persistence & Cache
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian"
    REDIS_URL: str = "redis://localhost:6379/0"

    # Wallet Monitoring & Outbox Worker
    MONITOR_BATCH_SIZE_BLOCKS: int = 100
    MONITOR_MIN_BATCH_SIZE_BLOCKS: int = 5
    MONITOR_POLL_INTERVAL_SECONDS: float = 3.0
    MONITOR_LAG_ALERT_THRESHOLD_BLOCKS: int = 50
    OUTBOX_POLL_INTERVAL_SECONDS: float = 2.0
    OUTBOX_MAX_RETRIES: int = 5
    OUTBOX_CLAIM_TIMEOUT_SECONDS: int = 300

    def __init__(self, *args: Any, **values: Any) -> None:
        """Initialize settings while strictly forbidding private keys or seed phrases."""
        assert_no_private_keys(values)
        assert_no_private_keys(dict(os.environ))
        super().__init__(*args, **values)

    @model_validator(mode="before")
    @classmethod
    def check_for_forbidden_secrets(cls, data: Any) -> Any:
        """Enforce watch-only architecture by rejecting private keys or seed phrases."""
        if isinstance(data, dict):
            assert_no_private_keys(data)
        return data

    @field_validator("BSC_CHAIN_ID")
    @classmethod
    def validate_chain_id(cls, v: int) -> int:
        """Validate that the configured chain ID is BSC Mainnet (56)."""
        if v != BSC_MAINNET_CHAIN_ID:
            msg = (
                f"Invalid chain ID: {v}. USDT Guardian Pro is configured for "
                f"BSC Mainnet (Chain ID {BSC_MAINNET_CHAIN_ID})."
            )
            raise ValueError(msg)
        return v

    @field_validator("APPROVED_USDT_CONTRACT", "WATCH_RECEIVING_WALLET")
    @classmethod
    def validate_and_checksum_address(cls, v: str) -> str:
        """Ensure EVM addresses are valid format and normalize to EIP-55 checksum."""
        if not Web3.is_address(v):
            msg = f"Invalid EVM address format: {v}"
            raise ValueError(msg)
        return Web3.to_checksum_address(v)

    @field_validator("OWNER_TELEGRAM_ID", mode="before")
    @classmethod
    def parse_owner_id(cls, v: Any) -> int | None:
        """Parse empty strings as None for OWNER_TELEGRAM_ID."""
        if v is None or v == "" or (isinstance(v, str) and not v.strip()):
            return None
        return int(v)

    @field_validator("TELEGRAM_ADMIN_IDS", mode="before")
    @classmethod
    def parse_admin_ids(cls, v: Any) -> list[int]:
        """Parse comma-separated strings or list of admin Telegram user IDs."""
        if isinstance(v, str):
            stripped = v.strip()
            if not stripped:
                return []
            return [int(item.strip()) for item in stripped.split(",") if item.strip()]
        if isinstance(v, list):
            return [int(item) for item in v]
        return []

    @field_validator("TRON_API_PRIMARY", "TRON_API_SECONDARY", mode="before")
    @classmethod
    def clean_tron_api_url(cls, v: Any) -> str:
        """Sanitize TRON FullNode/Solidity API URLs to ensure exact root base path format."""
        if not isinstance(v, str):
            return str(v or "")
        clean = v.strip().rstrip("/")
        # Strip subpaths if someone inadvertently pasted endpoint path
        for subpath in (
            "/wallet/gettransactioninfobyid",
            "/walletsolidity/gettransactioninfobyid",
            "/wallet/gettransactionbyid",
            "/walletsolidity/getnowblock",
            "/wallet/getnowblock",
            "/wallet/triggerconstantcontract",
            "/walletsolidity",
            "/wallet",
        ):
            if clean.endswith(subpath):
                clean = clean[: -len(subpath)].rstrip("/")
        return clean

    @property
    def is_production(self) -> bool:
        """Return True if running in production environment."""
        return self.ENVIRONMENT == "production"

    @property
    def is_test(self) -> bool:
        """Return True if running in test environment."""
        return self.ENVIRONMENT == "test"


@lru_cache
def get_settings() -> Settings:
    """Return a cached singleton instance of Settings."""
    return Settings()
