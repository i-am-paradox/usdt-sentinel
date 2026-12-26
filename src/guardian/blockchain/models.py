"""Data models and health state definitions for BSC RPC infrastructure."""

import re
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, Field


def sanitize_rpc_url(url: str) -> str:
    """Sanitize an RPC URL to prevent exposing credentials, basic auth, or API keys.

    Strips HTTP basic auth credentials, masks sensitive path tokens,
    and obscures query parameters.
    """
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        # Strip user:password
        netloc = parts.hostname or ""
        if parts.port:
            netloc = f"{netloc}:{parts.port}"

        # Mask path tokens that look like API keys (16+ chars with hex/alnum)
        path_segments = parts.path.split("/")
        sanitized_segments = []
        for seg in path_segments:
            if len(seg) >= 16 and re.search(r"[0-9a-fA-F]{8,}", seg):
                sanitized_segments.append("***")
            else:
                sanitized_segments.append(seg)
        sanitized_path = "/".join(sanitized_segments)

        # Mask query parameters
        if parts.query:
            q_pairs = parse_qsl(parts.query)
            sanitized_q = urlencode([(k, "***") for k, _ in q_pairs])
        else:
            sanitized_q = ""

        return urlunsplit((parts.scheme, netloc, sanitized_path, sanitized_q, ""))
    except Exception:
        return "<sanitized_url>"


_URL_IN_TEXT_RE = re.compile(r"(?:https?|wss?)://[^\s'\"<>)\]]+", re.IGNORECASE)


def sanitize_error_message(error: str | BaseException) -> str:
    """Sanitize any RPC URLs embedded in an exception or log message."""
    text = str(error)

    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        trimmed = raw.rstrip(".,;:")
        suffix = raw[len(trimmed) :]
        return f"{sanitize_rpc_url(trimmed)}{suffix}"

    return _URL_IN_TEXT_RE.sub(_replace, text)


class ProviderId(StrEnum):
    """Identifier for independent RPC endpoints."""

    PRIMARY = "primary"
    SECONDARY = "secondary"


class ProviderHealthState(StrEnum):
    """Health classification for a single RPC provider."""

    HEALTHY = "HEALTHY"
    UNHEALTHY = "UNHEALTHY"
    REJECTED = "REJECTED"
    UNAVAILABLE = "UNAVAILABLE"
    CONFIG_MISSING = "CONFIG_MISSING"


class OverallHealthState(StrEnum):
    """Aggregate health state for the multi-provider system."""

    READY = "READY"  # Both providers healthy and consistent
    DEGRADED = "DEGRADED"  # Only one trustworthy provider available
    CONFLICT = "CONFLICT"  # Providers disagree on chain ID, block hash, or lag limit
    UNAVAILABLE = "UNAVAILABLE"  # No usable provider available
    CONFIG_MISSING = "CONFIG_MISSING"  # Required RPC configuration is missing or invalid


class ProviderCheckResult(BaseModel):
    """Detailed health check result for a single RPC provider."""

    provider_id: ProviderId
    endpoint: str = Field(description="Sanitized provider endpoint URL")
    chain_id: int | None = None
    block_height: int | None = None
    latest_block_hash: str | None = None
    latency_ms: float | None = None
    health_state: ProviderHealthState
    error_code: str | None = None
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def is_healthy(self) -> bool:
        """Return True if this provider is strictly healthy."""
        return self.health_state == ProviderHealthState.HEALTHY


class ComparisonResult(BaseModel):
    """Cross-provider consistency comparison result at common block height."""

    comparison_height: int
    primary_hash: str | None = None
    secondary_hash: str | None = None
    hash_match: bool = False
    block_height_diff: int = 0
    lag_acceptable: bool = False
    conflict_reason: str | None = None


class NetworkHealthReport(BaseModel):
    """Aggregate multi-provider health report for USDT Guardian Pro."""

    overall_state: OverallHealthState
    primary: ProviderCheckResult
    secondary: ProviderCheckResult
    comparison: ComparisonResult | None = None
    details: str = ""
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def is_eligible_for_verification(self) -> bool:
        """CRITICAL SECURITY GATE: Only READY state authorizes payment verification."""
        return self.overall_state == OverallHealthState.READY
