"""CLI entry point for guardian-rpc-health command."""

import argparse
import asyncio
import sys

from guardian.blockchain.models import OverallHealthState
from guardian.blockchain.monitor import RPCHealthMonitor
from guardian.core.config import get_settings


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        prog="guardian-rpc-health",
        description="Check and report BSC RPC multi-provider health and consistency.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output health report in machine-readable JSON format",
    )
    return parser.parse_args()


def format_text_report(report: dict) -> str:
    """Format human-readable health summary."""
    primary = report["primary"]
    secondary = report["secondary"]
    comparison = report.get("comparison")

    p_str = primary["health_state"]
    if primary["latency_ms"] is not None:
        p_height = primary.get("block_height") or "N/A"
        p_str += f" (Latency: {primary['latency_ms']}ms, Height: {p_height})"
    elif primary.get("error_code"):
        p_str += f" ({primary['error_code']})"

    s_str = secondary["health_state"]
    if secondary["latency_ms"] is not None:
        s_height = secondary.get("block_height") or "N/A"
        s_str += f" (Latency: {secondary['latency_ms']}ms, Height: {s_height})"
    elif secondary.get("error_code"):
        s_str += f" ({secondary['error_code']})"

    consistency_str = "N/A"
    if comparison:
        if comparison["hash_match"]:
            consistency_str = f"MATCH (Block {comparison['comparison_height']})"
        else:
            consistency_str = (
                f"MISMATCH (Diff: {comparison['block_height_diff']} blocks, "
                f"Reason: {comparison.get('conflict_reason')})"
            )

    lines = [
        "==================================================",
        "           USDT GUARDIAN — RPC HEALTH             ",
        "==================================================",
        "Network:           BSC Mainnet",
        "Expected Chain ID: 56",
        "",
        f"PRIMARY:   {p_str}",
        f"SECONDARY: {s_str}",
        "",
        f"Block Consistency: {consistency_str}",
        f"Overall Status:    {report['overall_state']}",
    ]
    if report.get("details"):
        lines.append(f"Details:           {report['details']}")
    lines.append("==================================================")
    return "\n".join(lines)


def get_exit_code(state: OverallHealthState) -> int:
    """Determine CLI exit code based on overall health state."""
    if state == OverallHealthState.READY:
        return 0
    if state == OverallHealthState.DEGRADED:
        return 1
    if state in (OverallHealthState.CONFLICT, OverallHealthState.UNAVAILABLE):
        return 2
    if state == OverallHealthState.CONFIG_MISSING:
        return 3
    return 2


async def run_cli() -> int:
    """Execute health check and return exit code."""
    args = parse_args()
    settings = get_settings()
    monitor = RPCHealthMonitor(settings)

    report = await monitor.check_health()
    report_dict = report.model_dump(mode="json")

    if args.json:
        import json

        print(json.dumps(report_dict, indent=2))
    else:
        print(format_text_report(report_dict))

    return get_exit_code(report.overall_state)


def main() -> None:
    """CLI script entry point."""
    try:
        exit_code = asyncio.run(run_cli())
        sys.exit(exit_code)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
