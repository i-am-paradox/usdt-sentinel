"""Unit and security invariant test suite for USDT Guardian Pro configuration."""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from apps.api.main import app
from guardian.core.config import Settings, get_settings
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    DEFAULT_CONFIRMATION_BLOCKS,
    TRANSFER_EVENT_TOPIC0,
    USDT_DECIMALS,
    USDT_SYMBOL,
)
from guardian.security.invariants import (
    ANTI_FRAUD_EVIDENCE_POLICY,
    ZERO_PRIVATE_KEY_POLICY,
    SecurityInvariantError,
)


def test_default_settings() -> None:
    """Validate that default settings match requirement specifications."""
    settings = Settings(_env_file=None)

    assert settings.BSC_CHAIN_ID == 56
    assert settings.BSC_CHAIN_ID == BSC_MAINNET_CHAIN_ID
    assert settings.APPROVED_USDT_CONTRACT == "0x55d398326f99059fF775485246999027B3197955"
    assert settings.WATCH_RECEIVING_WALLET == "0x0000000000000000000000000000000000000000"
    assert settings.CONFIRMATION_BLOCKS_REQUIRED == DEFAULT_CONFIRMATION_BLOCKS
    assert settings.ENVIRONMENT == "development"
    assert not settings.DEBUG


def test_address_checksum_normalization() -> None:
    """Validate that valid lowercase EVM addresses normalize to EIP-55 checksum."""
    lowercase_contract = "0x55d398326f99059ff775485246999027b3197955"
    lowercase_wallet = "0x1111111111111111111111111111111111111111"

    settings = Settings(
        APPROVED_USDT_CONTRACT=lowercase_contract,
        WATCH_RECEIVING_WALLET=lowercase_wallet,
    )

    assert settings.APPROVED_USDT_CONTRACT == APPROVED_USDT_CONTRACT
    assert settings.WATCH_RECEIVING_WALLET == "0x1111111111111111111111111111111111111111"


def test_invalid_address_rejection() -> None:
    """Validate that malformed EVM addresses are strictly rejected."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(APPROVED_USDT_CONTRACT="0xInvalidContractAddress")
    assert "Invalid EVM address format" in str(exc_info.value)

    with pytest.raises(ValidationError) as exc_info:
        Settings(WATCH_RECEIVING_WALLET="not-an-address")
    assert "Invalid EVM address format" in str(exc_info.value)


def test_invalid_chain_id_rejection() -> None:
    """Validate that any chain ID other than BSC Mainnet (56) is rejected."""
    # Ethereum Mainnet (1) should be rejected
    with pytest.raises(ValidationError) as exc_info:
        Settings(BSC_CHAIN_ID=1)
    assert "Invalid chain ID: 1" in str(exc_info.value)

    # Polygon (137) should be rejected
    with pytest.raises(ValidationError) as exc_info:
        Settings(BSC_CHAIN_ID=137)
    assert "Invalid chain ID: 137" in str(exc_info.value)


def test_zero_private_key_security_invariant() -> None:
    """Validate that supplying private keys or seed phrases triggers SecurityInvariantError."""
    # Test private_key keyword
    with pytest.raises(SecurityInvariantError) as exc_info:
        Settings(PRIVATE_KEY="0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")  # noqa: S106
    assert "Forbidden secret key 'PRIVATE_KEY' detected" in str(exc_info.value)

    # Test seed_phrase keyword
    with pytest.raises(SecurityInvariantError) as exc_info:
        Settings(seed_phrase="word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11")
    assert "Forbidden secret key 'seed_phrase' detected" in str(exc_info.value)

    # Test mnemonic keyword
    with pytest.raises(SecurityInvariantError) as exc_info:
        Settings(wallet_mnemonic="apple banana cherry dog elephant fox grape horse igloo jaguar")
    assert "Forbidden secret key 'wallet_mnemonic' detected" in str(exc_info.value)


def test_private_key_env_var_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validate that supplying private keys via environment variables is strictly rejected."""
    monkeypatch.setenv(
        "PRIVATE_KEY",
        "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    with pytest.raises((SecurityInvariantError, ValidationError)) as exc_info:
        Settings()
    assert "Forbidden secret key 'PRIVATE_KEY' detected" in str(exc_info.value)


def test_admin_ids_parsing() -> None:
    """Validate Telegram admin ID parsing from various formats."""
    # Comma-separated string
    settings_str = Settings(TELEGRAM_ADMIN_IDS="111111, 222222, 333333")  # type: ignore[arg-type]
    assert settings_str.TELEGRAM_ADMIN_IDS == [111111, 222222, 333333]

    # Empty string
    settings_empty = Settings(TELEGRAM_ADMIN_IDS="")  # type: ignore[arg-type]
    assert settings_empty.TELEGRAM_ADMIN_IDS == []

    # Direct list
    settings_list = Settings(TELEGRAM_ADMIN_IDS=[444444, 555555])
    assert settings_list.TELEGRAM_ADMIN_IDS == [444444, 555555]


def test_domain_constants_and_anti_fraud_invariants() -> None:
    """Validate domain constants and documented anti-fraud policy rules."""
    assert BSC_MAINNET_CHAIN_ID == 56
    assert USDT_DECIMALS == 18
    assert USDT_SYMBOL == "USDT"
    assert (
        TRANSFER_EVENT_TOPIC0
        == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    )

    # Invariant policy statements
    assert "strictly a watch-only service" in ZERO_PRIVATE_KEY_POLICY
    assert "Screenshots, chat messages, and token symbols" in ANTI_FRAUD_EVIDENCE_POLICY


def test_cached_get_settings() -> None:
    """Validate that get_settings() returns a cached singleton."""
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2


def test_api_scaffold_endpoints() -> None:
    """Validate that the FastAPI application returns proper metadata and health status."""
    client = TestClient(app)

    # Root endpoint
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "USDT Guardian Pro API"
    assert data["chain_id"] == 56
    assert data["mode"] == "watch-only"
    assert data["watch_receiving_wallet"] == get_settings().WATCH_RECEIVING_WALLET
    assert data["approved_usdt_contract"] == "0x55d398326f99059fF775485246999027B3197955"

    # Health check
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    # Readiness check
    ready_resp = client.get("/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.json()["status"] == "ready"
    assert ready_resp.json()["chain_id_valid"] is True


def test_multichain_settings_aliases_and_url_sanitization() -> None:
    """Validate that TRON and ETH settings accept aliases and sanitize base paths."""
    # Test alias TRON_RPC_PRIMARY and subpath stripping
    st1 = Settings(
        _env_file=None,
        TRON_RPC_PRIMARY="https://api.trongrid.io/wallet/gettransactioninfobyid/",
        TRON_RPC_SECONDARY="https://api.tronstack.io/wallet/",
        ETH_RPC_URL="https://ethereum-rpc.publicnode.com/",
    )
    assert st1.TRON_API_PRIMARY == "https://api.trongrid.io"
    assert st1.TRON_API_SECONDARY == "https://api.tronstack.io"
    assert st1.ETH_RPC_PRIMARY == "https://ethereum-rpc.publicnode.com/"

    # Test TRON_API_PRIMARY with /walletsolidity subpath
    st2 = Settings(
        _env_file=None,
        TRON_API_PRIMARY="https://api.trongrid.io/walletsolidity",
    )
    assert st2.TRON_API_PRIMARY == "https://api.trongrid.io"
