"""Data transfer models and schemas for wallet monitoring and outbox processing."""

from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from guardian.storage.models import CursorStatus, ScanRunStatus


class MonitoringStatus(StrEnum):
    """Operational status of the wallet monitoring subsystem."""

    ACTIVE = "MONITORING_ACTIVE"
    DEGRADED = "MONITORING_DEGRADED"
    BLOCKED = "MONITORING_BLOCKED"
    UNVERIFIABLE = "UNVERIFIABLE"


class DiscoveredTransferLog(BaseModel):
    """Normalized on-chain BEP-20 transfer log candidate discovered via eth_getLogs."""

    model_config = ConfigDict(frozen=True)

    tx_hash: str
    log_index: int
    block_number: int
    block_hash: str
    contract_address: str
    from_address: str
    to_address: str
    raw_amount: int


class ScanResult(BaseModel):
    """Outcome and metrics of a single block-range scanning execution pass."""

    model_config = ConfigDict(frozen=True)

    wallet_id: UUID
    wallet_address: str
    from_block: int
    to_block: int
    status: ScanRunStatus
    monitoring_status: MonitoringStatus
    events_discovered: int = 0
    events_persisted: int = 0
    outbox_scheduled: int = 0
    error_code: str | None = None
    detail: str = ""


class MonitoringLagReport(BaseModel):
    """Health report detailing blockchain cursor synchronization lag."""

    model_config = ConfigDict(frozen=True)

    wallet_id: UUID
    wallet_address: str
    last_completed_block: int
    current_finalized_block: int
    lag_blocks: int
    is_stale: bool
    status: CursorStatus = CursorStatus.ACTIVE
