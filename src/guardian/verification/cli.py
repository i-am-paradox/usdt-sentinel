"""Local CLI tool for verifying genuine BSC USDT transactions using real on-chain evidence."""

import argparse
import asyncio
import json
import logging
import sys
from decimal import Decimal
from typing import Any

from guardian.verification.models import DecisionStatus
from guardian.verification.parser import VerificationInputError
from guardian.verification.service import TransactionVerificationEngine

# Configure silent default logging for clean CLI output unless --debug is passed
logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
logger = logging.getLogger("guardian-verify")


def create_parser() -> argparse.ArgumentParser:
    """Create command-line argument parser for guardian-verify."""
    parser = argparse.ArgumentParser(
        prog="guardian-verify",
        description="Verify genuine BSC USDT payments with real on-chain dual-RPC evidence.",
    )
    parser.add_argument(
        "--tx",
        required=True,
        help="0x transaction hash (64 hex characters) or official BscScan URL.",
    )
    parser.add_argument(
        "--receiver",
        default=None,
        help=(
            "Target BSC receiving wallet address "
            "(optional; if omitted, checks transfers to any receiver)."
        ),
    )
    parser.add_argument(
        "--amount",
        type=Decimal,
        default=None,
        help="Expected payment amount in USDT (e.g. 18.00). Strict exact match.",
    )
    parser.add_argument(
        "--log-index",
        type=int,
        default=None,
        help="Optional receipt log index to disambiguate a specific transfer event.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output raw structured JSON result instead of formatted text.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug log output.",
    )
    return parser


def format_text_output(result: Any) -> str:
    """Format verification result into clean human-readable text."""
    status_str = (
        str(result.transaction_status) if result.transaction_status is not None else "PENDING"
    )
    block_num_str = str(result.block_number) if result.block_number is not None else "N/A"
    block_hash_str = str(result.block_hash) if result.block_hash is not None else "N/A"

    lines = [
        "==================================================================",
        "             USDT GUARDIAN PRO — TRANSACTION VERIFICATION         ",
        "==================================================================",
        f"Decision Status : {result.decision_status}",
        f"Reason Code     : {result.reason_code}",
        f"Transaction Hash: {result.transaction_hash}",
        f"Chain ID        : {result.chain_id} (BSC Mainnet)",
        f"On-Chain Status : {status_str}",
        f"Block Number    : {block_num_str}",
        f"Block Hash      : {block_hash_str}",
        f"Token Contract  : {result.approved_token_contract}",
        f"RPC Agreement   : {'YES' if result.rpc_agreement else 'NO'}",
        f"Verified At     : {result.verified_at.isoformat()}",
    ]

    if result.matching_transfers:
        lines.append("------------------------------------------------------------------")
        lines.append(f"Matching Transfers ({len(result.matching_transfers)} found):")
        for idx, t in enumerate(result.matching_transfers, start=1):
            lines.append(f"  [{idx}] Log Index: {t.log_index}")
            lines.append(f"      From     : {t.from_address}")
            lines.append(f"      To       : {t.to_address}")
            lines.append(f"      Amount   : {t.amount_usdt} USDT (raw: {t.raw_amount})")
    elif result.receiver:
        lines.append(f"Target Receiver : {result.receiver}")

    if result.evidence:
        lines.append("------------------------------------------------------------------")
        lines.append("Evidence References:")
        for k, v in result.evidence.items():
            lines.append(f"  {k}: {v}")

    lines.append("==================================================================")
    if result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY:
        lines.append("[!] MATCH CONFIRMED ON-CHAIN. AWAITING BLOCK FINALITY (PHASE 4).")
    lines.append("==================================================================")
    return "\n".join(lines)


def get_exit_code(status: DecisionStatus) -> int:
    """Map decision status to standard CLI exit code."""
    match status:
        case DecisionStatus.MATCH_AWAITING_FINALITY:
            return 0
        case DecisionStatus.PENDING:
            return 1
        case DecisionStatus.NO_MATCH:
            return 2
        case DecisionStatus.AMBIGUOUS:
            return 3
        case DecisionStatus.FAILED_TRANSACTION:
            return 4
        case DecisionStatus.UNVERIFIABLE:
            return 5
        case _:
            return 1


async def _run(args: argparse.Namespace) -> int:
    """Async main routine."""
    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    try:
        async with TransactionVerificationEngine() as engine:
            result = await engine.verify(
                tx_hash=args.tx,
                expected_receiver=args.receiver,
                expected_amount_usdt=args.amount,
                expected_log_index=args.log_index,
            )

        if args.json_output:
            print(json.dumps(result.model_dump(mode="json"), indent=2))
        else:
            print(format_text_output(result))

        return get_exit_code(result.decision_status)

    except (VerificationInputError, ValueError, TypeError) as err:
        err_msg = f"Validation Error: {err}"
        if args.json_output:
            print(json.dumps({"error": err_msg, "code": "VALIDATION_ERROR"}, indent=2))
        else:
            print(f"[ERROR] {err_msg}", file=sys.stderr)
        return 6
    except Exception as err:
        err_msg = f"Internal Verification Failure: {err}"
        if args.json_output:
            print(json.dumps({"error": err_msg, "code": "INTERNAL_ERROR"}, indent=2))
        else:
            print(f"[ERROR] {err_msg}", file=sys.stderr)
        return 7


def main() -> None:
    """Entry point for guardian-verify CLI command."""
    parser = create_parser()
    args = parser.parse_args()
    code = asyncio.run(_run(args))
    sys.exit(code)


if __name__ == "__main__":
    main()
