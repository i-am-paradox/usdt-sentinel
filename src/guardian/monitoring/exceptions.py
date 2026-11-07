"""Exceptions for the wallet monitoring, log discovery, and outbox delivery subsystems."""


class MonitoringError(Exception):
    """Base exception for all wallet monitoring errors."""


class MonitoringBlockedError(MonitoringError):
    """Monitoring is completely blocked (e.g. eth_getLogs unsupported by provider)."""


class MonitoringDegradedError(MonitoringError):
    """Monitoring is temporarily degraded due to RPC failure or provider discrepancy."""


class DualRPCLogDisagreementError(MonitoringDegradedError):
    """Primary and secondary RPC providers returned conflicting or inconsistent event logs."""


class FinalityBoundaryError(MonitoringError):
    """Cannot determine a safe common finalized block boundary between dual providers."""


class CursorLockBusyError(MonitoringError):
    """Wallet cursor is currently locked and being processed by another worker lease."""
