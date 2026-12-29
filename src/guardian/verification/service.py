"""Transaction verification engine validating genuine BSC USDT payments with dual-RPC consensus."""

import asyncio
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.models import ProviderId
from guardian.config import Settings, get_settings
from guardian.domain.constants import (
    BSC_MAINNET_CHAIN_ID,
)
from guardian.security.address_poisoning import get_address_poisoning_warning
from guardian.verification.decoder import (
    decode_transfer_logs,
    parse_non_negative_int,
    to_hex_str,
)
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationRequest,
    VerificationResult,
)
from guardian.verification.parser import (
    InputType,
    VerificationInputError,
    classify_and_parse_input,
    parse_receiver_address,
    usdt_to_base_units,
)

logger = logging.getLogger("guardian.verification.service")

_HEX_HASH_RE = re.compile(r"^0x[0-9a-f]{64}$")


def _normalize_hex_hash(val: Any) -> str:
    """Return lowercase 0x-prefixed 32-byte hex hash or empty string if invalid."""
    h = to_hex_str(val)
    return h if _HEX_HASH_RE.match(h) else ""


def _compare_receipt_logs(logs_a: list[dict[str, Any]], logs_b: list[dict[str, Any]]) -> bool:
    """Compare log entries across two RPC provider receipts for consensus."""
    if not isinstance(logs_a, (list, tuple)) or not isinstance(logs_b, (list, tuple)):
        return False
    if len(logs_a) != len(logs_b):
        return False
    for la, lb in zip(logs_a, logs_b, strict=True):
        if not isinstance(la, Mapping) or not isinstance(lb, Mapping):
            return False
        if to_hex_str(la.get("address")) != to_hex_str(lb.get("address")):
            return False
        topics_a = la.get("topics")
        topics_b = lb.get("topics")
        if not isinstance(topics_a, (list, tuple)) or not isinstance(topics_b, (list, tuple)):
            return False
        if [to_hex_str(t) for t in topics_a] != [to_hex_str(t) for t in topics_b]:
            return False
        if to_hex_str(la.get("data")) != to_hex_str(lb.get("data")):
            return False
        idx_a_raw = la.get("logIndex")
        idx_b_raw = lb.get("logIndex")
        if idx_a_raw is None and idx_b_raw is None:
            continue
        idx_a = parse_non_negative_int(idx_a_raw)
        idx_b = parse_non_negative_int(idx_b_raw)
        if idx_a is None or idx_b is None or idx_a != idx_b:
            return False
    return True


class TransactionVerificationEngine:
    """Reliable, read-only BSC USDT transaction verification engine.

    Strict Invariants:
    1. Verification Boundary: Preliminary event matching; block finality is evaluated independently.
    2. Multi-Provider Consensus: Requires independent receipt agreement from both RPC providers.
    3. Official Contract Only: Validates canonical BSC-USD contract (0x55d398326f...).
    4. Anti-Fraud: Rejects fake tokens, zero-value transfers, and unresolvable multiple events.
    5. High-Precision Math: Uses integer base units (18 decimals) and Decimal; float is prohibited.
    """

    def __init__(
        self,
        provider_primary: BSCProviderClient | Any | None = None,
        provider_secondary: BSCProviderClient | Any | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.provider_primary = provider_primary or BSCProviderClient(
            endpoint_url=self.settings.BSC_RPC_PRIMARY,
            provider_id=ProviderId.PRIMARY,
            expected_chain_id=self.settings.BSC_CHAIN_ID,
            timeout_seconds=self.settings.RPC_TIMEOUT_SECONDS,
            max_attempts=self.settings.RPC_MAX_ATTEMPTS,
        )
        self.provider_secondary = provider_secondary or BSCProviderClient(
            endpoint_url=self.settings.BSC_RPC_SECONDARY,
            provider_id=ProviderId.SECONDARY,
            expected_chain_id=self.settings.BSC_CHAIN_ID,
            timeout_seconds=self.settings.RPC_TIMEOUT_SECONDS,
            max_attempts=self.settings.RPC_MAX_ATTEMPTS,
        )

    async def verify_request(self, request: VerificationRequest) -> VerificationResult:
        """Execute verification for a typed VerificationRequest."""
        return await self.verify(
            tx_hash=request.tx_hash,
            expected_receiver=request.expected_receiver,
            expected_amount_usdt=request.expected_amount_usdt,
            expected_log_index=request.expected_log_index,
        )

    async def verify(
        self,
        tx_hash: str,
        expected_receiver: str | None = None,
        expected_amount_usdt: Decimal | str | int | None = None,
        expected_log_index: int | None = None,
    ) -> VerificationResult:
        """Verify on-chain evidence for a genuine BSC USDT transaction.

        Step-by-step workflow:
        1. Validate inputs (hash / BscScan URL, receiving wallet address, expected amount).
        2. Concurrently query chain ID and receipt from both healthy RPC providers.
        3. Enforce consensus and agreement across providers.
        4. Check on-chain receipt status (1 = success, 0 = reverted).
        5. Cryptographically decode Transfer logs strictly on the canonical USDT contract.
        6. Validate recipient wallet, non-zero amount, and expected amount.
        7. Detect ambiguous multiple transfers and return deterministic result.
        """
        try:
            input_type, clean_tx_hash = classify_and_parse_input(tx_hash)
            if input_type != InputType.TRANSACTION_HASH:
                raise VerificationInputError(
                    f"Invalid transaction hash format. Expected 64-hex TXID, got "
                    f"{input_type.value}."
                )
            clean_receiver: str | None = None
            if expected_receiver is not None:
                clean_receiver = parse_receiver_address(expected_receiver)
            expected_base_units: int | None = None
            parsed_expected_usdt: Decimal | None = None
            if expected_amount_usdt is not None:
                expected_base_units = usdt_to_base_units(expected_amount_usdt)
                parsed_expected_usdt = Decimal(str(expected_amount_usdt))
        except (VerificationInputError, ValueError, TypeError) as err:
            logger.warning("Input validation failed: %s", err)
            raise

        gather_results = await asyncio.gather(
            self.provider_primary.get_chain_id(),
            self.provider_secondary.get_chain_id(),
            self.provider_primary.get_transaction_receipt(clean_tx_hash),
            self.provider_secondary.get_transaction_receipt(clean_tx_hash),
            return_exceptions=True,
        )
        res_chain_a: Any = gather_results[0]
        res_chain_b: Any = gather_results[1]
        res_receipt_a: Any = gather_results[2]
        res_receipt_b: Any = gather_results[3]

        evidence: dict[str, Any] = {
            "provider_primary": self.provider_primary.sanitized_url,
            "provider_secondary": self.provider_secondary.sanitized_url,
        }

        if (
            isinstance(res_chain_a, BaseException)
            or isinstance(res_chain_b, BaseException)
            or isinstance(res_receipt_a, BaseException)
            or isinstance(res_receipt_b, BaseException)
        ):
            logger.warning(
                "One or both RPC providers encountered an error: p1=%s, p2=%s, r1=%s, r2=%s",
                type(res_chain_a).__name__ if isinstance(res_chain_a, BaseException) else "OK",
                type(res_chain_b).__name__ if isinstance(res_chain_b, BaseException) else "OK",
                type(res_receipt_a).__name__ if isinstance(res_receipt_a, BaseException) else "OK",
                type(res_receipt_b).__name__ if isinstance(res_receipt_b, BaseException) else "OK",
            )
            evidence["error_details"] = "One or both RPC providers were unavailable or timed out."
            return VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_UNAVAILABLE,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=False,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        # Validate Chain ID on both providers
        if res_chain_a != BSC_MAINNET_CHAIN_ID or res_chain_b != BSC_MAINNET_CHAIN_ID:
            evidence["chain_id_primary"] = res_chain_a
            evidence["chain_id_secondary"] = res_chain_b
            return VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_CONFLICT,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=False,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        if (res_receipt_a is not None and not isinstance(res_receipt_a, Mapping)) or (
            res_receipt_b is not None and not isinstance(res_receipt_b, Mapping)
        ):
            evidence["malformed_receipt_response"] = True
            return VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_CONFLICT,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=False,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        receipt_a: Mapping[str, Any] | None = res_receipt_a
        receipt_b: Mapping[str, Any] | None = res_receipt_b

        if receipt_a is None and receipt_b is None:
            # Transaction is still pending / unmined
            evidence["receipt_found"] = False
            return VerificationResult(
                decision_status=DecisionStatus.PENDING,
                reason_code=ReasonCode.RECEIPT_UNAVAILABLE,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=True,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        if (receipt_a is None) != (receipt_b is None):
            # One provider returned receipt, the other didn't (propagation lag or conflict)
            evidence["receipt_primary_found"] = receipt_a is not None
            evidence["receipt_secondary_found"] = receipt_b is not None
            return VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_CONFLICT,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=False,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )
        if receipt_a is None or receipt_b is None:
            return VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RECEIPT_UNAVAILABLE,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=False,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        # Record receipt details in evidence
        evidence.update(
            {
                "primary_block_number": receipt_a.get("blockNumber"),
                "secondary_block_number": receipt_b.get("blockNumber"),
                "primary_block_hash": receipt_a.get("blockHash"),
                "secondary_block_hash": receipt_b.get("blockHash"),
                "primary_status": receipt_a.get("status"),
                "secondary_status": receipt_b.get("status"),
            }
        )

        tx_hash_a = _normalize_hex_hash(receipt_a.get("transactionHash"))
        tx_hash_b = _normalize_hex_hash(receipt_b.get("transactionHash"))
        block_hash_a = _normalize_hex_hash(receipt_a.get("blockHash"))
        block_hash_b = _normalize_hex_hash(receipt_b.get("blockHash"))
        block_num_a = parse_non_negative_int(receipt_a.get("blockNumber"))
        block_num_b = parse_non_negative_int(receipt_b.get("blockNumber"))
        tx_status_a = parse_non_negative_int(receipt_a.get("status"))
        tx_status_b = parse_non_negative_int(receipt_b.get("status"))
        logs_a = receipt_a.get("logs")
        logs_b = receipt_b.get("logs")
        if logs_a is None:
            logs_a = []
        if logs_b is None:
            logs_b = []

        if (
            not tx_hash_a
            or tx_hash_a != tx_hash_b
            or tx_hash_a != clean_tx_hash
            or tx_status_a not in (0, 1)
            or tx_status_a != tx_status_b
            or block_num_a is None
            or block_num_a != block_num_b
            or not block_hash_a
            or block_hash_a != block_hash_b
            or not _compare_receipt_logs(logs_a, logs_b)
        ):
            return VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_CONFLICT,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                rpc_agreement=False,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        block_number: int = block_num_a
        block_hash: str = block_hash_a
        tx_status: int = tx_status_a

        if tx_status == 0:
            evidence["revert_reason"] = "Transaction reverted on chain (status 0)"
            return VerificationResult(
                decision_status=DecisionStatus.FAILED_TRANSACTION,
                reason_code=ReasonCode.TRANSACTION_FAILED_ON_CHAIN,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                transaction_status=0,
                block_number=block_number,
                block_hash=block_hash,
                sender=receipt_a.get("from"),
                receiver=receipt_a.get("to"),
                rpc_agreement=True,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        decoding = decode_transfer_logs(logs_a, clean_tx_hash)

        evidence["unrelated_logs_ignored"] = decoding.unrelated_logs_count
        evidence["valid_usdt_transfers_count"] = len(decoding.transfers)
        evidence["unapproved_transfers_count"] = len(decoding.unapproved_transfers)

        all_valid_transfers = decoding.transfers
        is_payment_mode = clean_receiver is not None or expected_base_units is not None

        # If an invalid log on canonical USDT contract was detected and no valid transfers found
        if not all_valid_transfers:
            reason = (
                ReasonCode.INVALID_LOG
                if decoding.has_invalid_usdt_log
                else ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER
            )
            if len(decoding.unapproved_transfers) == 0 and not decoding.has_invalid_usdt_log:
                evidence["no_supported_transfer"] = True

            return VerificationResult(
                decision_status=DecisionStatus.NO_MATCH,
                reason_code=reason,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                transaction_status=1,
                block_number=block_number,
                block_hash=block_hash,
                sender=receipt_a.get("from"),
                receiver=receipt_a.get("to"),
                rpc_agreement=True,
                all_transfers=[],
                is_payment_mode=is_payment_mode,
                unapproved_transfers_count=len(decoding.unapproved_transfers),
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        if clean_receiver is not None:
            receiver_matches: list[DecodedTransfer] = [
                t for t in all_valid_transfers if t.to_address == clean_receiver
            ]
            if not receiver_matches:
                # Check for address poisoning vanity lookalike
                warning = None
                for t in all_valid_transfers:
                    w = get_address_poisoning_warning(clean_receiver, t.to_address)
                    if w:
                        warning = w
                        break

                return VerificationResult(
                    decision_status=DecisionStatus.NO_MATCH,
                    reason_code=ReasonCode.WRONG_RECEIVER,
                    chain_id=BSC_MAINNET_CHAIN_ID,
                    transaction_hash=clean_tx_hash,
                    transaction_status=1,
                    block_number=block_number,
                    block_hash=block_hash,
                    receiver=clean_receiver,
                    all_transfers=all_valid_transfers,
                    is_payment_mode=True,
                    payment_recipient_matched=False,
                    address_poisoning_warning=warning,
                    unapproved_transfers_count=len(decoding.unapproved_transfers),
                    rpc_agreement=True,
                    evidence=evidence,
                    verified_at=datetime.now(UTC),
                )
        else:
            receiver_matches = all_valid_transfers

        non_zero_matches = [t for t in receiver_matches if t.raw_amount > 0]
        if not non_zero_matches:
            return VerificationResult(
                decision_status=DecisionStatus.NO_MATCH,
                reason_code=ReasonCode.ZERO_VALUE,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                transaction_status=1,
                block_number=block_number,
                block_hash=block_hash,
                receiver=clean_receiver,
                all_transfers=all_valid_transfers,
                is_payment_mode=is_payment_mode,
                payment_recipient_matched=clean_receiver is not None,
                unapproved_transfers_count=len(decoding.unapproved_transfers),
                rpc_agreement=True,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        if expected_base_units is not None:
            amount_matches = [t for t in non_zero_matches if t.raw_amount == expected_base_units]
            if not amount_matches:
                return VerificationResult(
                    decision_status=DecisionStatus.NO_MATCH,
                    reason_code=ReasonCode.AMOUNT_MISMATCH,
                    chain_id=BSC_MAINNET_CHAIN_ID,
                    transaction_hash=clean_tx_hash,
                    transaction_status=1,
                    block_number=block_number,
                    block_hash=block_hash,
                    receiver=clean_receiver,
                    amount_usdt=parsed_expected_usdt,
                    all_transfers=all_valid_transfers,
                    is_payment_mode=True,
                    payment_recipient_matched=clean_receiver is not None,
                    payment_amount_matched=False,
                    unapproved_transfers_count=len(decoding.unapproved_transfers),
                    rpc_agreement=True,
                    evidence=evidence,
                    verified_at=datetime.now(UTC),
                )
            candidates = amount_matches
        else:
            candidates = non_zero_matches

        if expected_log_index is not None:
            indexed_matches = [t for t in candidates if t.log_index == expected_log_index]
            if not indexed_matches:
                return VerificationResult(
                    decision_status=DecisionStatus.NO_MATCH,
                    reason_code=ReasonCode.LOG_INDEX_NOT_FOUND,
                    chain_id=BSC_MAINNET_CHAIN_ID,
                    transaction_hash=clean_tx_hash,
                    transaction_status=1,
                    block_number=block_number,
                    block_hash=block_hash,
                    receiver=clean_receiver,
                    all_transfers=all_valid_transfers,
                    is_payment_mode=is_payment_mode,
                    payment_recipient_matched=clean_receiver is not None,
                    payment_amount_matched=expected_base_units is not None,
                    unapproved_transfers_count=len(decoding.unapproved_transfers),
                    rpc_agreement=True,
                    evidence=evidence,
                    verified_at=datetime.now(UTC),
                )
            matched = indexed_matches[0]
            return VerificationResult(
                decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
                reason_code=ReasonCode.MATCH_FOUND,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                transaction_status=1,
                block_number=block_number,
                block_hash=block_hash,
                matching_transfers=[matched],
                all_transfers=all_valid_transfers,
                sender=matched.from_address,
                receiver=matched.to_address,
                raw_amount=matched.raw_amount,
                amount_usdt=matched.amount_usdt,
                is_payment_mode=is_payment_mode,
                payment_recipient_matched=True if clean_receiver else None,
                payment_amount_matched=True if expected_base_units else None,
                unapproved_transfers_count=len(decoding.unapproved_transfers),
                rpc_agreement=True,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        if len(candidates) == 1:
            matched = candidates[0]
            return VerificationResult(
                decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
                reason_code=ReasonCode.MATCH_FOUND,
                chain_id=BSC_MAINNET_CHAIN_ID,
                transaction_hash=clean_tx_hash,
                transaction_status=1,
                block_number=block_number,
                block_hash=block_hash,
                matching_transfers=[matched],
                all_transfers=all_valid_transfers,
                sender=matched.from_address,
                receiver=matched.to_address,
                raw_amount=matched.raw_amount,
                amount_usdt=matched.amount_usdt,
                is_payment_mode=is_payment_mode,
                payment_recipient_matched=True if clean_receiver else None,
                payment_amount_matched=True if expected_base_units else None,
                unapproved_transfers_count=len(decoding.unapproved_transfers),
                rpc_agreement=True,
                evidence=evidence,
                verified_at=datetime.now(UTC),
            )

        # Multiple indistinguishable matching events exist -> fail closed with AMBIGUOUS
        return VerificationResult(
            decision_status=DecisionStatus.AMBIGUOUS,
            reason_code=ReasonCode.AMBIGUOUS_TRANSFERS,
            chain_id=BSC_MAINNET_CHAIN_ID,
            transaction_hash=clean_tx_hash,
            transaction_status=1,
            block_number=block_number,
            block_hash=block_hash,
            matching_transfers=candidates,
            all_transfers=all_valid_transfers,
            receiver=clean_receiver,
            is_payment_mode=is_payment_mode,
            unapproved_transfers_count=len(decoding.unapproved_transfers),
            rpc_agreement=True,
            evidence=evidence,
            verified_at=datetime.now(UTC),
        )

    async def close(self) -> None:
        """Close provider HTTP sessions and clean up resources."""
        await asyncio.gather(
            self.provider_primary.close(),
            self.provider_secondary.close(),
            return_exceptions=True,
        )

    async def __aenter__(self) -> "TransactionVerificationEngine":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()
