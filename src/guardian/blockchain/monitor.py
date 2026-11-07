"""Multi-provider RPC health monitor and cross-provider consistency evaluator."""

import asyncio
import logging

from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.models import (
    ComparisonResult,
    NetworkHealthReport,
    OverallHealthState,
    ProviderCheckResult,
    ProviderHealthState,
    ProviderId,
)
from guardian.core.config import Settings, get_settings

logger = logging.getLogger("guardian.blockchain.monitor")


class RPCHealthMonitor:
    """Orchestrates health checks and cross-provider consistency evaluation for BSC RPCs."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def _validate_configuration(self) -> tuple[bool, str | None]:
        """Verify presence, HTTPS requirement, and distinctness of RPC endpoints."""
        primary_url = self.settings.BSC_RPC_PRIMARY.strip()
        secondary_url = self.settings.BSC_RPC_SECONDARY.strip()

        if not primary_url and not secondary_url:
            return False, "Both BSC_RPC_PRIMARY and BSC_RPC_SECONDARY are unconfigured."
        if not primary_url:
            return False, "BSC_RPC_PRIMARY is unconfigured."
        if not secondary_url:
            return False, "BSC_RPC_SECONDARY is unconfigured."

        if not primary_url.lower().startswith("https://"):
            return False, "BSC_RPC_PRIMARY must use HTTPS."
        if not secondary_url.lower().startswith("https://"):
            return False, "BSC_RPC_SECONDARY must use HTTPS."

        # Require distinct endpoints
        if primary_url.rstrip("/").lower() == secondary_url.rstrip("/").lower():
            return False, "BSC_RPC_PRIMARY and BSC_RPC_SECONDARY must be distinct endpoints."

        return True, None

    async def check_health(self) -> NetworkHealthReport:
        """Execute concurrent health checks and evaluate network health."""
        valid_config, config_error = self._validate_configuration()

        if not valid_config:
            primary_res = ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                endpoint=self.settings.BSC_RPC_PRIMARY or "<missing>",
                health_state=ProviderHealthState.CONFIG_MISSING,
                error_code="CONFIG_MISSING",
            )
            secondary_res = ProviderCheckResult(
                provider_id=ProviderId.SECONDARY,
                endpoint=self.settings.BSC_RPC_SECONDARY or "<missing>",
                health_state=ProviderHealthState.CONFIG_MISSING,
                error_code="CONFIG_MISSING",
            )
            return NetworkHealthReport(
                overall_state=OverallHealthState.CONFIG_MISSING,
                primary=primary_res,
                secondary=secondary_res,
                details=config_error or "Required RPC configuration is missing or invalid.",
            )

        primary_client = BSCProviderClient(
            endpoint_url=self.settings.BSC_RPC_PRIMARY,
            provider_id=ProviderId.PRIMARY,
            expected_chain_id=self.settings.BSC_CHAIN_ID,
            timeout_seconds=self.settings.RPC_TIMEOUT_SECONDS,
            max_attempts=self.settings.RPC_MAX_ATTEMPTS,
        )
        secondary_client = BSCProviderClient(
            endpoint_url=self.settings.BSC_RPC_SECONDARY,
            provider_id=ProviderId.SECONDARY,
            expected_chain_id=self.settings.BSC_CHAIN_ID,
            timeout_seconds=self.settings.RPC_TIMEOUT_SECONDS,
            max_attempts=self.settings.RPC_MAX_ATTEMPTS,
        )

        try:
            # Query both providers concurrently
            primary_res, secondary_res = await asyncio.gather(
                primary_client.check_health(),
                secondary_client.check_health(),
            )

            # Evaluate health and consistency
            return await self._evaluate_results(
                primary_res,
                secondary_res,
                primary_client,
                secondary_client,
            )
        finally:
            # Clean up sessions and connections
            await primary_client.close()
            await secondary_client.close()

    async def _evaluate_results(
        self,
        primary_res: ProviderCheckResult,
        secondary_res: ProviderCheckResult,
        primary_client: BSCProviderClient,
        secondary_client: BSCProviderClient,
    ) -> NetworkHealthReport:
        """Evaluate provider states and perform cross-provider consistency check."""
        primary_ok = primary_res.is_healthy
        secondary_ok = secondary_res.is_healthy

        # Case 1: Neither provider is healthy
        if not primary_ok and not secondary_ok:
            # If both returned chain IDs but they differ, or one rejected chain ID
            if (
                primary_res.health_state == ProviderHealthState.REJECTED
                or secondary_res.health_state == ProviderHealthState.REJECTED
            ):
                return NetworkHealthReport(
                    overall_state=OverallHealthState.CONFLICT,
                    primary=primary_res,
                    secondary=secondary_res,
                    details="Both providers failed; chain ID validation rejected.",
                )
            return NetworkHealthReport(
                overall_state=OverallHealthState.UNAVAILABLE,
                primary=primary_res,
                secondary=secondary_res,
                details="Both primary and secondary RPC endpoints are unavailable.",
            )

        # Case 2: Exactly one provider is healthy
        if primary_ok and not secondary_ok:
            if secondary_res.health_state == ProviderHealthState.REJECTED:
                # Secondary returned a response from a different network (chain conflict)
                return NetworkHealthReport(
                    overall_state=OverallHealthState.CONFLICT,
                    primary=primary_res,
                    secondary=secondary_res,
                    details=(
                        "Primary verified BSC Mainnet, but Secondary "
                        "connected to conflicting chain."
                    ),
                )
            return NetworkHealthReport(
                overall_state=OverallHealthState.DEGRADED,
                primary=primary_res,
                secondary=secondary_res,
                details="Primary RPC healthy; Secondary RPC is unavailable.",
            )

        if secondary_ok and not primary_ok:
            if primary_res.health_state == ProviderHealthState.REJECTED:
                return NetworkHealthReport(
                    overall_state=OverallHealthState.CONFLICT,
                    primary=primary_res,
                    secondary=secondary_res,
                    details=(
                        "Secondary verified BSC Mainnet, but Primary "
                        "connected to conflicting chain."
                    ),
                )
            return NetworkHealthReport(
                overall_state=OverallHealthState.DEGRADED,
                primary=primary_res,
                secondary=secondary_res,
                details="Secondary RPC healthy; Primary RPC is unavailable.",
            )

        # Case 3: Both providers report healthy individually -> Perform Cross-Provider Consistency
        p_height = primary_res.block_height or 0
        s_height = secondary_res.block_height or 0
        height_diff = abs(p_height - s_height)
        lag_acceptable = height_diff <= self.settings.RPC_MAX_BLOCK_LAG

        if not lag_acceptable:
            reason = (
                f"Block height difference ({height_diff}) exceeds maximum allowed lag "
                f"({self.settings.RPC_MAX_BLOCK_LAG}). Primary: {p_height}, Secondary: {s_height}."
            )
            comparison = ComparisonResult(
                comparison_height=min(p_height, s_height),
                block_height_diff=height_diff,
                lag_acceptable=False,
                conflict_reason=reason,
            )
            return NetworkHealthReport(
                overall_state=OverallHealthState.CONFLICT,
                primary=primary_res,
                secondary=secondary_res,
                comparison=comparison,
                details=reason,
            )

        # Compute common comparison height
        comparison_height = max(0, min(p_height, s_height) - self.settings.RPC_COMPARISON_DEPTH)

        try:
            # Query block at common height concurrently
            p_block_coro = primary_client.get_block(comparison_height)
            s_block_coro = secondary_client.get_block(comparison_height)
            p_block, s_block = await asyncio.gather(p_block_coro, s_block_coro)

            p_hash = p_block["hash"]
            s_hash = s_block["hash"]
            hash_match = p_hash == s_hash

            if not hash_match:
                reason = (
                    f"Block hash conflict at common height {comparison_height}: "
                    f"Primary={p_hash} != Secondary={s_hash}"
                )
                comparison = ComparisonResult(
                    comparison_height=comparison_height,
                    primary_hash=p_hash,
                    secondary_hash=s_hash,
                    hash_match=False,
                    block_height_diff=height_diff,
                    lag_acceptable=True,
                    conflict_reason=reason,
                )
                return NetworkHealthReport(
                    overall_state=OverallHealthState.CONFLICT,
                    primary=primary_res,
                    secondary=secondary_res,
                    comparison=comparison,
                    details=reason,
                )

            # Both healthy, lag acceptable, and common block hash matches!
            comparison = ComparisonResult(
                comparison_height=comparison_height,
                primary_hash=p_hash,
                secondary_hash=s_hash,
                hash_match=True,
                block_height_diff=height_diff,
                lag_acceptable=True,
                conflict_reason=None,
            )
            return NetworkHealthReport(
                overall_state=OverallHealthState.READY,
                primary=primary_res,
                secondary=secondary_res,
                comparison=comparison,
                details="Both providers healthy, responsive, and cryptographically consistent.",
            )

        except Exception as err:
            reason = f"Failed to retrieve comparison block at height {comparison_height}: {err}"
            comparison = ComparisonResult(
                comparison_height=comparison_height,
                block_height_diff=height_diff,
                lag_acceptable=True,
                conflict_reason=reason,
            )
            return NetworkHealthReport(
                overall_state=OverallHealthState.CONFLICT,
                primary=primary_res,
                secondary=secondary_res,
                comparison=comparison,
                details=reason,
            )
