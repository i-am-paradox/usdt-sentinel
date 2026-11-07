"""Base interface, models, and contracts for multi-chain network adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from decimal import Decimal
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from guardian.blockchain.balance import BalanceResult
from guardian.blockchain.models import ProviderCheckResult
from guardian.domain.networks import NetworkConfig, SupportedNetwork
from guardian.verification.finality import FinalizedVerificationResult


class LookupOutcome(StrEnum):
    """Result status of checking whether a transaction exists on a network."""

    FOUND = "FOUND"
    NOT_FOUND = "NOT_FOUND"
    UNAVAILABLE = "UNAVAILABLE"
    INVALID_FORMAT = "INVALID_FORMAT"


class TransactionLookupResult(BaseModel):
    """Typed result of looking up transaction presence on a network."""

    model_config = ConfigDict(frozen=True)

    network: SupportedNetwork
    outcome: LookupOutcome
    tx_hash: str
    block_number: int | None = None
    detail: str = ""


class NetworkAdapter(ABC):
    """Common abstraction for blockchain network verification and balance adapters.

    Every network adapter is responsible for:
    1. Transaction presence lookup with bounded timeout
    2. Deep on-chain verification of approved USDT transfers
    3. Finality validation using network-specific consensus
    4. Token balance checks across configured RPC providers
    5. Health monitoring and connectivity verification
    """

    @property
    @abstractmethod
    def network_id(self) -> SupportedNetwork:
        """Return the unique network identifier."""

    @property
    @abstractmethod
    def config(self) -> NetworkConfig:
        """Return network configuration metadata."""

    @property
    @abstractmethod
    def is_enabled(self) -> bool:
        """Return True if adapter is enabled via feature flag."""

    @abstractmethod
    def validate_address(self, address: str) -> bool:
        """Validate if address format is valid for this network."""

    @abstractmethod
    def normalize_address(self, address: str) -> str:
        """Normalize address according to network standards."""

    @abstractmethod
    def validate_tx_format(self, tx_hash: str) -> bool:
        """Validate if transaction hash format is valid for this network."""

    @abstractmethod
    def normalize_tx_hash(self, tx_hash: str) -> str:
        """Normalize transaction hash with network prefix/case conventions."""

    @abstractmethod
    async def lookup_transaction(self, tx_hash: str) -> TransactionLookupResult:
        """Check if transaction exists on this network with fail-closed timeout."""

    @abstractmethod
    async def verify_transaction(
        self,
        tx_hash: str,
        expected_receiver: str | None = None,
        expected_amount_usdt: Decimal | str | int | None = None,
        expected_log_index: int | None = None,
    ) -> FinalizedVerificationResult:
        """Execute full on-chain verification, log decoding, and finality assessment."""

    @abstractmethod
    async def get_balance(self, wallet_address: str) -> BalanceResult:
        """Query and return the verified token balance on this network."""

    @abstractmethod
    async def health_check(self) -> ProviderCheckResult:
        """Check network RPC provider connectivity and health."""
