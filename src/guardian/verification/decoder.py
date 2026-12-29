"""Deterministic decoding and cryptographic validation of BEP-20 Transfer receipt logs."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from web3 import Web3

from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    TRANSFER_EVENT_TOPIC0,
)
from guardian.verification.models import DecodedTransfer
from guardian.verification.parser import base_units_to_usdt


@dataclass(frozen=True)
class UnapprovedTokenTransfer:
    """Transfer event emitted by a non-approved token contract."""

    contract_address: str
    log_index: int
    topics: list[Any]
    data: Any


@dataclass(frozen=True)
class LogDecodingResult:
    """Outcome of parsing receipt logs for approved USDT transfer events."""

    transfers: list[DecodedTransfer]
    has_invalid_usdt_log: bool
    unrelated_logs_count: int
    invalid_log_details: list[str]
    unapproved_transfers: list[UnapprovedTokenTransfer] = field(default_factory=list)


def to_hex_str(val: Any) -> str:
    """Normalize bytes, HexBytes, or hex string into a lowercase 0x-prefixed string."""
    if val is None or isinstance(val, bool):
        return ""
    if isinstance(val, (bytes, bytearray)):
        return "0x" + bytes(val).hex()
    if hasattr(val, "hex") and callable(val.hex):
        h = str(val.hex()).strip()
    elif isinstance(val, str):
        h = val.strip()
    else:
        return ""
    if not h:
        return ""
    if not h.lower().startswith("0x"):
        h = f"0x{h}"
    return h.lower()


def parse_non_negative_int(value: Any) -> int | None:
    """Parse a non-negative integer while rejecting booleans and invalid inputs."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        s = value.strip()
        if not s or s.startswith(("+", "-")) or "_" in s:
            return None
        try:
            if s.lower().startswith("0x"):
                if len(s) <= 2:
                    return None
                parsed = int(s, 16)
            elif s.isascii() and s.isdigit():
                parsed = int(s, 10)
            else:
                return None
        except ValueError:
            return None
        return parsed if parsed >= 0 else None
    return None


def decode_transfer_logs(
    raw_logs: list[dict[str, Any]],
    expected_tx_hash: str,
) -> LogDecodingResult:
    """Decode and validate BEP-20 Transfer logs strictly against approved contract.

    Security & Anti-Fraud Invariants:
    1. Contract Address: MUST strictly match canonical APPROVED_USDT_CONTRACT.
       Tokens with identical symbols, names, or decimals from any other contract are ignored.
    2. Event Signature: Topic0 MUST match keccak256("Transfer(address,address,uint256)").
    3. Structural Integrity:
       - Exactly 3 topics (event signature, indexed from, indexed to).
       - Indexed address topics must be 32 bytes with standard 12-byte zero padding.
       - Event data must be exactly 32 bytes containing an unsigned 256-bit integer.
    4. Transaction & Index Integrity:
       - Log transaction hash must match requested transaction.
       - Log index must be unique and non-negative.
    """
    valid_transfers: list[DecodedTransfer] = []
    unapproved_transfers: list[UnapprovedTokenTransfer] = []
    has_invalid_usdt_log = False
    unrelated_logs_count = 0
    invalid_log_details: list[str] = []
    seen_log_indices: set[int] = set()

    normalized_approved_contract = Web3.to_checksum_address(APPROVED_USDT_CONTRACT)
    normalized_expected_tx = expected_tx_hash.lower()

    if not isinstance(raw_logs, (list, tuple)):
        return LogDecodingResult(
            transfers=[],
            has_invalid_usdt_log=False,
            unrelated_logs_count=0,
            invalid_log_details=[],
            unapproved_transfers=[],
        )

    for idx, log in enumerate(raw_logs):
        if not isinstance(log, Mapping):
            unrelated_logs_count += 1
            continue
        log_addr = log.get("address")
        if not log_addr:
            unrelated_logs_count += 1
            continue

        try:
            checksum_addr = Web3.to_checksum_address(log_addr)
        except Exception:
            # Not an EVM address or malformed
            unrelated_logs_count += 1
            continue

        raw_topics = log.get("topics")
        topics = list(raw_topics) if isinstance(raw_topics, (list, tuple)) else []
        first_topic = to_hex_str(topics[0]) if topics else ""

        # Check if log is from an unapproved token contract
        if checksum_addr != normalized_approved_contract:
            if first_topic == TRANSFER_EVENT_TOPIC0.lower():
                raw_log_idx = log.get("logIndex")
                parsed_unapproved_idx = (
                    idx if raw_log_idx is None else parse_non_negative_int(raw_log_idx)
                )
                if parsed_unapproved_idx is not None:
                    unapproved_transfers.append(
                        UnapprovedTokenTransfer(
                            contract_address=checksum_addr,
                            log_index=parsed_unapproved_idx,
                            topics=topics,
                            data=log.get("data"),
                        )
                    )
            unrelated_logs_count += 1
            continue

        # Log is emitted by the canonical USDT contract.
        if not topics:
            unrelated_logs_count += 1
            continue

        if first_topic != TRANSFER_EVENT_TOPIC0.lower():
            # Other event on approved USDT contract (e.g. Approval)
            unrelated_logs_count += 1
            continue

        # Here we have a claimed Transfer event on the approved USDT contract.
        # Check rule 3: Exactly three topics exist.
        if len(topics) != 3:
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Expected 3 topics, got {len(topics)}")
            continue

        # Check rule 4: Indexed topics must be 32 bytes (66 hex chars) with 12 zero-byte prefix.
        topic1 = to_hex_str(topics[1])
        topic2 = to_hex_str(topics[2])

        if not (topic1.startswith("0x") and len(topic1) == 66 and topic1[2:26] == "0" * 24):
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Topic1 not 32-byte zero-padded address")
            continue

        if not (topic2.startswith("0x") and len(topic2) == 66 and topic2[2:26] == "0" * 24):
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Topic2 not 32-byte zero-padded address")
            continue

        from_raw = f"0x{topic1[26:66]}"
        to_raw = f"0x{topic2[26:66]}"

        if not (Web3.is_address(from_raw) and Web3.is_address(to_raw)):
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Extracted sender/receiver address is invalid")
            continue

        from_address = Web3.to_checksum_address(from_raw)
        to_address = Web3.to_checksum_address(to_raw)

        # Check rule 5: Event data must be exactly 32 bytes (66 hex chars).
        data_raw = to_hex_str(log.get("data"))
        if not (data_raw.startswith("0x") and len(data_raw) == 66):
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Data length invalid (expected 32 bytes)")
            continue

        try:
            raw_amount = int(data_raw, 16)
        except ValueError:
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Data payload not valid unsigned integer")
            continue

        if raw_amount < 0:
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Negative raw amount")
            continue

        # Check rule 7: Log transaction hash matches requested transaction.
        log_tx_hash = to_hex_str(log.get("transactionHash"))
        if log_tx_hash and log_tx_hash != normalized_expected_tx:
            has_invalid_usdt_log = True
            invalid_log_details.append(
                f"Log {idx}: Tx hash mismatch '{log_tx_hash}' vs '{normalized_expected_tx}'"
            )
            continue

        # Check rule 8: Log index is valid and unique within receipt.
        raw_log_index = log.get("logIndex")
        log_index = idx if raw_log_index is None else parse_non_negative_int(raw_log_index)

        if log_index is None:
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Invalid logIndex '{raw_log_index}'")
            continue

        if log_index in seen_log_indices:
            has_invalid_usdt_log = True
            invalid_log_details.append(f"Log {idx}: Duplicate logIndex '{log_index}'")
            continue
        seen_log_indices.add(log_index)

        raw_block_num = log.get("blockNumber")
        if raw_block_num is None:
            block_num = 0
        else:
            parsed_block_num = parse_non_negative_int(raw_block_num)
            if parsed_block_num is None:
                has_invalid_usdt_log = True
                invalid_log_details.append(f"Log {idx}: Invalid blockNumber '{raw_block_num}'")
                continue
            block_num = parsed_block_num
        block_hash = to_hex_str(log.get("blockHash"))

        # Build valid DecodedTransfer
        transfer = DecodedTransfer(
            transaction_hash=normalized_expected_tx,
            log_index=log_index,
            contract_address=normalized_approved_contract,
            from_address=from_address,
            to_address=to_address,
            raw_amount=raw_amount,
            amount_usdt=base_units_to_usdt(raw_amount),
            block_number=block_num,
            block_hash=block_hash,
        )
        valid_transfers.append(transfer)

    return LogDecodingResult(
        transfers=valid_transfers,
        has_invalid_usdt_log=has_invalid_usdt_log,
        unrelated_logs_count=unrelated_logs_count,
        invalid_log_details=invalid_log_details,
        unapproved_transfers=unapproved_transfers,
    )
