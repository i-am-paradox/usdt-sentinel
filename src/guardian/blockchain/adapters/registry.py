"""Central registry and auto-detection orchestrator for multi-chain network adapters."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from decimal import Decimal
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from guardian.blockchain.adapters.base import (
    LookupOutcome,
    NetworkAdapter,
    TransactionLookupResult,
)
from guardian.blockchain.balance import BalanceResult
from guardian.blockchain.models import ProviderCheckResult
from guardian.core.config import Settings, get_settings
from guardian.domain.networks import (
    SupportedNetwork,
    is_valid_tx_hash,
)
from guardian.verification.finality import FinalizedVerificationResult

logger = logging.getLogger("guardian.blockchain.adapters.registry")


class DetectionStatus(StrEnum):
    """Outcomes of multi-chain transaction auto-detection."""

    EXACT_MATCH = "EXACT_MATCH"
    AMBIGUOUS = "AMBIGUOUS"
    NOT_FOUND = "NOT_FOUND"
    INCOMPLETE = "INCOMPLETE"
    INVALID_FORMAT = "INVALID_FORMAT"


class NetworkDetectionResult(BaseModel):
    """Result of attempting automatic network detection across adapters."""

    model_config = ConfigDict(frozen=True)

    status: DetectionStatus
    tx_hash: str
    network: SupportedNetwork | None = None
    matching_networks: list[SupportedNetwork] = Field(default_factory=list)
    lookup_results: dict[str, TransactionLookupResult] = Field(default_factory=dict)
    detail: str = ""


class AdapterRegistry:
    """Production registry managing multi-chain adapters and concurrent auto-discovery."""

    def __init__(
        self,
        adapters: list[NetworkAdapter] | None = None,
        settings: Settings | None = None,
        cache_ttl_seconds: float = 300.0,
        cache_max_size: int = 1000,
    ) -> None:
        self.settings = settings or get_settings()
        self._adapters: dict[SupportedNetwork, NetworkAdapter] = {}
        if adapters:
            for ad in adapters:
                self.register(ad)

        self._cache_ttl = cache_ttl_seconds
        self._cache_max_size = cache_max_size
        self._discovery_cache: OrderedDict[str, tuple[SupportedNetwork, float]] = OrderedDict()
        self._timeout = self.settings.AUTO_DETECT_TIMEOUT_SECONDS

    def register(self, adapter: NetworkAdapter) -> None:
        """Register a network adapter."""
        self._adapters[adapter.network_id] = adapter
        logger.info(
            "Registered network adapter: %s (enabled=%s)",
            adapter.network_id,
            adapter.is_enabled,
        )

    def get_adapter(self, network: SupportedNetwork) -> NetworkAdapter | None:
        """Retrieve an adapter if registered and enabled."""
        ad = self._adapters.get(network)
        if ad and ad.is_enabled:
            return ad
        return None

    def is_network_enabled(self, network: SupportedNetwork) -> bool:
        """Check if a network adapter is registered and enabled."""
        return self.get_adapter(network) is not None

    def get_enabled_adapters(self) -> list[NetworkAdapter]:
        """List all currently active and enabled network adapters."""
        return [ad for ad in self._adapters.values() if ad.is_enabled]

    def get_eligible_adapters_for_tx(self, tx_hash: str) -> list[NetworkAdapter]:
        """Determine which supported network adapters can accept this transaction hash format.

        INVARIANT: A 32-byte (64 hex characters) transaction hash is valid on BSC, Ethereum,
        AND TRON. The presence or absence of an optional '0x' prefix must NEVER exclude TRON
        or EVM networks from being evaluated.
        """
        clean_tx = tx_hash.strip().lower()
        if clean_tx.startswith("0x"):
            clean_tx = clean_tx[2:]

        if not is_valid_tx_hash(clean_tx):
            return []

        # Return all enabled adapters that accept this 32-byte hash
        def _check_format(ad: NetworkAdapter) -> bool:
            try:
                res = ad.validate_tx_format(clean_tx)
                if asyncio.iscoroutine(res):
                    res.close()
                    return True
                return bool(res)
            except Exception:
                return False

        return [ad for ad in self._adapters.values() if ad.is_enabled and _check_format(ad)]

    def clear_cache(self) -> None:
        """Clear discovery cache (for testing or resets)."""
        self._discovery_cache.clear()

    async def detect_network(self, tx_hash: str) -> NetworkDetectionResult:
        """Execute concurrent multi-network transaction presence detection.

        Invariants:
        1. Formats not matching 32-byte hex fail fast without RPC calls.
        2. TRON is NEVER excluded solely because a 32-byte hash includes an optional '0x' prefix.
        3. Queries eligible enabled adapters concurrently with strict per-network timeouts
           and a safe overall request budget.
        4. If exactly one network confirms transaction, returns EXACT_MATCH.
        5. If multiple networks match, returns AMBIGUOUS requiring manual disambiguation.
        6. If all available networks reliably report absence, returns NOT_FOUND (never FAKE).
        7. If any network check fails or times out without any match, returns INCOMPLETE.
        """
        clean_tx = tx_hash.strip().lower()
        if clean_tx.startswith("0x"):
            clean_tx = clean_tx[2:]

        if not is_valid_tx_hash(clean_tx):
            return NetworkDetectionResult(
                status=DetectionStatus.INVALID_FORMAT,
                tx_hash=tx_hash,
                detail="Transaction hash format does not match 32-byte hex",
            )

        # Check in-memory discovery cache
        now = time.monotonic()
        if clean_tx in self._discovery_cache:
            cached_net, cached_time = self._discovery_cache[clean_tx]
            if now - cached_time < self._cache_ttl:
                self._discovery_cache.move_to_end(clean_tx)
                adapter = self.get_adapter(cached_net)
                if adapter:
                    return NetworkDetectionResult(
                        status=DetectionStatus.EXACT_MATCH,
                        tx_hash=tx_hash,
                        network=cached_net,
                        matching_networks=[cached_net],
                        detail="Resolved from network discovery cache",
                    )
            else:
                self._discovery_cache.pop(clean_tx, None)

        eligible = self.get_eligible_adapters_for_tx(tx_hash)
        if not eligible:
            enabled = self.get_enabled_adapters()
            if not enabled:
                return NetworkDetectionResult(
                    status=DetectionStatus.INCOMPLETE,
                    tx_hash=tx_hash,
                    detail="No network adapters are currently enabled",
                )
            return NetworkDetectionResult(
                status=DetectionStatus.INVALID_FORMAT,
                tx_hash=tx_hash,
                detail="Transaction hash format not accepted by any enabled adapter",
            )

        # Execute concurrent bounded lookups with per-adapter timeout and overall budget
        tasks = [
            asyncio.create_task(
                asyncio.wait_for(ad.lookup_transaction(clean_tx), timeout=self._timeout)
            )
            for ad in eligible
        ]

        overall_budget = self._timeout + 1.0
        try:
            raw_results = await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True),
                timeout=overall_budget,
            )
        except TimeoutError:
            logger.warning(
                "Global network detection budget (%.1fs) timed out for %s",
                overall_budget,
                clean_tx,
            )
            return NetworkDetectionResult(
                status=DetectionStatus.INCOMPLETE,
                tx_hash=clean_tx,
                detail="Global network detection budget timed out",
            )

        found_networks: list[SupportedNetwork] = []
        unavailable_networks: list[SupportedNetwork] = []
        lookup_map: dict[str, TransactionLookupResult] = {}

        for ad, res in zip(eligible, raw_results, strict=False):
            net = ad.network_id
            if isinstance(res, Exception):
                logger.warning("Adapter %s lookup failed with error: %s", net, res)
                unavailable_networks.append(net)
                lookup_map[net] = TransactionLookupResult(
                    network=net,
                    outcome=LookupOutcome.UNAVAILABLE,
                    tx_hash=clean_tx,
                    detail=str(res),
                )
            elif isinstance(res, TransactionLookupResult):
                lookup_map[net] = res
                if res.outcome == LookupOutcome.FOUND:
                    found_networks.append(net)
                elif res.outcome == LookupOutcome.UNAVAILABLE:
                    unavailable_networks.append(net)

        if len(found_networks) == 1:
            matched_net = found_networks[0]
            # Store in cache
            if len(self._discovery_cache) >= self._cache_max_size:
                self._discovery_cache.popitem(last=False)
            self._discovery_cache[clean_tx] = (matched_net, now)

            return NetworkDetectionResult(
                status=DetectionStatus.EXACT_MATCH,
                tx_hash=clean_tx,
                network=matched_net,
                matching_networks=[matched_net],
                lookup_results=lookup_map,
                detail=f"Transaction identified on {matched_net.value.upper()}",
            )

        if len(found_networks) > 1:
            return NetworkDetectionResult(
                status=DetectionStatus.AMBIGUOUS,
                tx_hash=clean_tx,
                matching_networks=found_networks,
                lookup_results=lookup_map,
                detail="Transaction hash exists on multiple networks",
            )

        if unavailable_networks:
            return NetworkDetectionResult(
                status=DetectionStatus.INCOMPLETE,
                tx_hash=clean_tx,
                lookup_results=lookup_map,
                detail=f"Network lookup inconclusive for: {', '.join(unavailable_networks)}",
            )

        return NetworkDetectionResult(
            status=DetectionStatus.NOT_FOUND,
            tx_hash=clean_tx,
            lookup_results=lookup_map,
            detail="Transaction not found on any queried network",
        )

    async def verify_transaction(
        self,
        network: SupportedNetwork,
        tx_hash: str,
        expected_receiver: str | None = None,
        expected_amount_usdt: Decimal | str | int | None = None,
        expected_log_index: int | None = None,
    ) -> FinalizedVerificationResult:
        """Route verification to the designated network adapter."""
        adapter = self.get_adapter(network)
        if not adapter:
            msg = f"Network adapter for {network} is not available or disabled"
            raise ValueError(msg)
        return await adapter.verify_transaction(
            tx_hash=tx_hash,
            expected_receiver=expected_receiver,
            expected_amount_usdt=expected_amount_usdt,
            expected_log_index=expected_log_index,
        )

    async def get_balance(
        self,
        network: SupportedNetwork,
        wallet_address: str,
    ) -> BalanceResult:
        """Route token balance check to the designated network adapter."""
        adapter = self.get_adapter(network)
        if not adapter:
            msg = f"Network adapter for {network} is not available or disabled"
            raise ValueError(msg)
        return await adapter.get_balance(wallet_address)

    async def health_check_all(self) -> dict[SupportedNetwork, ProviderCheckResult]:
        """Execute health checks across all enabled network adapters."""
        res: dict[SupportedNetwork, ProviderCheckResult] = {}
        for net, ad in self._adapters.items():
            if ad.is_enabled:
                try:
                    res[net] = await ad.health_check()
                except Exception as err:
                    logger.warning("Health check failed for %s: %s", net, err)
        return res
