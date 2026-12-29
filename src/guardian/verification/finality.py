"""Block depth confirmation, finality verification, and immutable evidence generation."""

import asyncio
import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.models import sanitize_rpc_url
from guardian.config import Settings, get_settings
from guardian.domain.constants import (
    DEFAULT_CONFIRMATION_BLOCKS,
)
from guardian.verification.decoder import parse_non_negative_int, to_hex_str
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationResult,
)
from guardian.verification.parser import InputType, classify_and_parse_input
from guardian.verification.service import TransactionVerificationEngine

FINALITY_ALGORITHM_VERSION = "v2.0.0-bep126"

_URL_IN_TEXT_RE = re.compile(r"(?:https?|wss?)://[^\s'\"<>]+", re.IGNORECASE)


def _sanitize_error_message(err: BaseException | str) -> str:
    """Scrub embedded RPC URLs and query credentials from error text."""
    return _URL_IN_TEXT_RE.sub(lambda m: sanitize_rpc_url(m.group(0)), str(err))


class FinalityStatus(StrEnum):
    """Status classification for on-chain block confirmation depth."""

    FINALIZED = "FINALIZED"
    AWAITING_FINALITY = "AWAITING_FINALITY"
    REORG_DETECTED = "REORG_DETECTED"
    UNVERIFIABLE = "UNVERIFIABLE"
    NOT_MATCHED = "NOT_MATCHED"


def generate_evidence_digest(payload: dict[str, Any]) -> str:
    """Generate deterministic SHA-256 digest from canonical JSON representation of evidence."""
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


class FinalizedEvidence(BaseModel):
    """Immutable, cryptographically digested blockchain finality evidence."""

    model_config = ConfigDict(frozen=True)

    verification_run_id: UUID = Field(default_factory=uuid4)
    verification_status: FinalityStatus
    finalized_block_number: int | None = None
    finalized_block_hash: str | None = None
    confirmations: int = 0
    required_confirmations: int = DEFAULT_CONFIRMATION_BLOCKS
    block_timestamp: datetime | None = None
    verification_algorithm_version: str = FINALITY_ALGORITHM_VERSION
    provider_evidence: dict[str, Any] = Field(default_factory=dict)
    evidence_digest: str
    verified_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FinalizedVerificationResult(BaseModel):
    """Complete finalized payment verification result pairing event matching with finality proof."""

    model_config = ConfigDict(frozen=True)

    verification_result: VerificationResult
    finality_evidence: FinalizedEvidence

    @property
    def is_finalized(self) -> bool:
        """True only if transaction matched, dual-RPC agreed, and depth reached finality."""
        return (
            self.verification_result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
            and self.verification_result.rpc_agreement is True
            and self.verification_result.transaction_status != 0
            and len(self.verification_result.matching_transfers) >= 1
            and self.finality_evidence.verification_status == FinalityStatus.FINALIZED
        )

    @property
    def primary_matched_transfer(self) -> DecodedTransfer | None:
        """Return the unique matching transfer event if present."""
        if len(self.verification_result.matching_transfers) == 1:
            return self.verification_result.matching_transfers[0]
        return None

    @property
    def final_status(self) -> DecisionStatus:
        """Deterministic, research-hardened fraud and settlement classification."""
        v_res = self.verification_result
        f_evi = self.finality_evidence

        if (
            v_res.decision_status == DecisionStatus.UNVERIFIABLE
            or f_evi.verification_status == FinalityStatus.UNVERIFIABLE
            or not v_res.rpc_agreement
        ):
            return DecisionStatus.UNVERIFIABLE

        if (
            v_res.decision_status == DecisionStatus.FAILED_TRANSACTION
            or v_res.transaction_status == 0
        ):
            return DecisionStatus.FAILED_TRANSACTION

        if (
            v_res.decision_status == DecisionStatus.TRANSACTION_NOT_FOUND
            or v_res.reason_code == ReasonCode.TRANSACTION_NOT_FOUND
        ):
            return DecisionStatus.TRANSACTION_NOT_FOUND

        if v_res.reason_code == ReasonCode.COUNTERFEIT_TOKEN_DETECTED:
            return DecisionStatus.COUNTERFEIT_TOKEN_DETECTED

        if v_res.reason_code == ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER:
            return DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER

        if v_res.reason_code == ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER:
            if v_res.unapproved_transfers_count > 0:
                return DecisionStatus.COUNTERFEIT_TOKEN_DETECTED
            if v_res.evidence.get("no_supported_transfer") is True:
                return DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
            # Default fallback for manually mocked test objects without evidence
            return DecisionStatus.COUNTERFEIT_TOKEN_DETECTED

        if v_res.reason_code == ReasonCode.ZERO_VALUE:
            return DecisionStatus.ZERO_VALUE

        if v_res.reason_code == ReasonCode.WRONG_RECEIVER:
            return DecisionStatus.WRONG_RECEIVER

        if v_res.reason_code == ReasonCode.AMOUNT_MISMATCH:
            return DecisionStatus.AMOUNT_MISMATCH

        if v_res.decision_status == DecisionStatus.AMBIGUOUS:
            return DecisionStatus.AMBIGUOUS

        if f_evi.verification_status == FinalityStatus.AWAITING_FINALITY:
            return DecisionStatus.AWAITING_FINALITY

        if f_evi.verification_status == FinalityStatus.REORG_DETECTED:
            return DecisionStatus.UNVERIFIABLE

        if self.is_finalized:
            if v_res.is_payment_mode:
                return DecisionStatus.PAYMENT_MATCH_CONFIRMED
            return DecisionStatus.GENUINE_TRANSFER_FINALIZED

        return DecisionStatus.UNVERIFIABLE

    @property
    def final_reason_code(self) -> ReasonCode:
        """Deterministic authoritative reason code paired with final_status."""
        status = self.final_status
        if status == DecisionStatus.GENUINE_TRANSFER_FINALIZED:
            return ReasonCode.GENUINE_TRANSFER_FINALIZED
        if status == DecisionStatus.PAYMENT_MATCH_CONFIRMED:
            return ReasonCode.PAYMENT_MATCH_CONFIRMED
        if status == DecisionStatus.AWAITING_FINALITY:
            return ReasonCode.AWAITING_FINALITY
        if status == DecisionStatus.COUNTERFEIT_TOKEN_DETECTED:
            return ReasonCode.COUNTERFEIT_TOKEN_DETECTED
        if status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER:
            return ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER
        if status == DecisionStatus.ALREADY_ALLOCATED:
            return ReasonCode.ALREADY_ALLOCATED
        if status == DecisionStatus.WRONG_RECEIVER:
            return ReasonCode.WRONG_RECEIVER
        if status == DecisionStatus.AMOUNT_MISMATCH:
            return ReasonCode.AMOUNT_MISMATCH
        if status == DecisionStatus.ZERO_VALUE:
            return ReasonCode.ZERO_VALUE
        if status == DecisionStatus.FAILED_TRANSACTION:
            return ReasonCode.TRANSACTION_FAILED_ON_CHAIN
        if status == DecisionStatus.TRANSACTION_NOT_FOUND:
            return ReasonCode.TRANSACTION_NOT_FOUND
        if status == DecisionStatus.AMBIGUOUS:
            return ReasonCode.AMBIGUOUS_TRANSFERS
        if status == DecisionStatus.UNVERIFIABLE:
            if self.finality_evidence.verification_status == FinalityStatus.REORG_DETECTED:
                return ReasonCode.RPC_CONFLICT
            if self.verification_result.reason_code in (
                ReasonCode.RPC_CONFLICT,
                ReasonCode.RPC_UNAVAILABLE,
                ReasonCode.RECEIPT_UNAVAILABLE,
            ):
                return self.verification_result.reason_code
            return ReasonCode.RPC_CONFLICT
        return self.verification_result.reason_code

    @property
    def verdict_headline(self) -> str:
        """Deterministic verdict headline derived strictly from final_status and finality."""
        status = self.final_status
        if self.is_finalized and status in (
            DecisionStatus.GENUINE_TRANSFER_FINALIZED,
            DecisionStatus.PAYMENT_MATCH_CONFIRMED,
        ):
            if (
                self.verification_result.is_payment_mode
                and self.verification_result.payment_recipient_matched
            ):
                return "✅ PAYMENT MATCH CONFIRMED"
            return "✅ GENUINE USDT VERIFIED — Not a Fake/Flash Token"
        if status == DecisionStatus.TRANSACTION_NOT_FOUND:
            return "❓ TRANSACTION NOT FOUND"
        if status == DecisionStatus.AWAITING_FINALITY:
            return "⚠️ AWAITING FINALITY (VERIFICATION PENDING)"
        if status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER:
            return "⚠️ NO SUPPORTED TOKEN TRANSFER"
        if status == DecisionStatus.COUNTERFEIT_TOKEN_DETECTED:
            return "❌ FAKE TOKEN DETECTED"
        if status == DecisionStatus.WRONG_RECEIVER:
            return "⚠️ RECIPIENT MISMATCH (WRONG RECEIVER)"
        if status == DecisionStatus.AMOUNT_MISMATCH:
            return "⚠️ AMOUNT MISMATCH"
        if status == DecisionStatus.ZERO_VALUE:
            return "⚠️ ZERO VALUE TRANSFER"
        if status == DecisionStatus.FAILED_TRANSACTION:
            return "❌ FAILED (Reverted)"
        if status == DecisionStatus.UNVERIFIABLE:
            return "❌ UNVERIFIABLE"
        if status == DecisionStatus.AMBIGUOUS:
            return "⚠️ AMBIGUOUS"
        if status == DecisionStatus.ALREADY_ALLOCATED:
            return "⚠️ ALREADY ALLOCATED"
        return f"ℹ️ {status}"

    @property
    def verdict_detail(self) -> str:
        """Deterministic detail explanation derived strictly from final_status."""
        status = self.final_status
        if self.is_finalized and status in (
            DecisionStatus.GENUINE_TRANSFER_FINALIZED,
            DecisionStatus.PAYMENT_MATCH_CONFIRMED,
        ):
            if (
                self.verification_result.is_payment_mode
                and self.verification_result.payment_recipient_matched
            ):
                return "Genuine token transfer matches required recipient and amount"
            return (
                "GENUINE TOKEN TRANSFER VERIFIED: Not a counterfeit token contract "
                "(VERIFIED ON-CHAIN)"
            )
        if status == DecisionStatus.TRANSACTION_NOT_FOUND:
            return "Transaction was not found on the queried blockchain network"
        if status == DecisionStatus.AWAITING_FINALITY:
            return "Mined on BSC, awaiting canonical validator finality"
        if status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER:
            return "No qualifying Binance-Peg BSC-USD transfer found in this transaction"
        if status == DecisionStatus.COUNTERFEIT_TOKEN_DETECTED:
            return "Counterfeit or unauthorized token contract (WRONG TOKEN)"
        if status == DecisionStatus.WRONG_RECEIVER:
            return "Payment receiver address does not match target"
        if status == DecisionStatus.AMOUNT_MISMATCH:
            return "Transfer amount differs from requirement"
        if status == DecisionStatus.ZERO_VALUE:
            return "Zero-value event cannot satisfy positive payment"
        if status == DecisionStatus.FAILED_TRANSACTION:
            return "Transaction execution failed on blockchain"
        if status == DecisionStatus.UNVERIFIABLE:
            return "Unable to verify transaction across providers"
        if status == DecisionStatus.AMBIGUOUS:
            return "Multiple transfers detected in single transaction"
        if status == DecisionStatus.ALREADY_ALLOCATED:
            return "Transfer event already allocated to an invoice"
        return "Status unclassified"


class FinalityEngine:
    """Evaluates block depth confirmation against dual RPC providers to ensure reorg safety."""

    def __init__(
        self,
        verification_engine: TransactionVerificationEngine | None = None,
        provider_primary: BSCProviderClient | Any | None = None,
        provider_secondary: BSCProviderClient | Any | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.verification_engine = verification_engine or TransactionVerificationEngine(
            provider_primary=provider_primary,
            provider_secondary=provider_secondary,
            settings=self.settings,
        )
        self.provider_primary = self.verification_engine.provider_primary
        self.provider_secondary = self.verification_engine.provider_secondary
        self.required_confirmations = self.settings.CONFIRMATION_BLOCKS_REQUIRED
        self._concurrency_semaphore = asyncio.Semaphore(10)
        self._finalized_cache: OrderedDict[tuple[int, str, str], FinalizedVerificationResult] = (
            OrderedDict()
        )
        self._cache_max_size: int = 1000

    def clear_cache(self) -> None:
        """Clear the in-memory finalized transaction cache (for testing/maintenance)."""
        self._finalized_cache.clear()

    async def verify_and_finalize(
        self,
        tx_hash: str,
        expected_receiver: str | None = None,
        expected_amount_usdt: Decimal | str | int | None = None,
        expected_log_index: int | None = None,
        required_confirmations: int | None = None,
    ) -> FinalizedVerificationResult:
        """Run complete event matching and cryptographic finality validation with safe caching."""
        req_confs = required_confirmations or self.required_confirmations

        # Safe caching for generic finalized transactions (chain_id, tx_hash, algorithm_version)
        is_generic = (
            expected_receiver is None
            and expected_amount_usdt is None
            and expected_log_index is None
        )
        clean_tx = tx_hash.strip().lower() if isinstance(tx_hash, str) else ""
        try:
            input_type, parsed_val = classify_and_parse_input(tx_hash)
            if input_type == InputType.TRANSACTION_HASH:
                clean_tx = parsed_val.lower()
        except Exception:
            pass
        cache_key = (56, clean_tx, FINALITY_ALGORITHM_VERSION)

        if is_generic and cache_key in self._finalized_cache:
            cached = self._finalized_cache[cache_key]
            self._finalized_cache.move_to_end(cache_key)
            return cached

        async with self._concurrency_semaphore:
            v_res = await self.verification_engine.verify(
                tx_hash=tx_hash,
                expected_receiver=expected_receiver,
                expected_amount_usdt=expected_amount_usdt,
                expected_log_index=expected_log_index,
            )

        # If not matched awaiting finality, finality cannot be established
        if v_res.decision_status != DecisionStatus.MATCH_AWAITING_FINALITY:
            evidence_dict = {
                "decision_status": str(v_res.decision_status),
                "reason_code": str(v_res.reason_code),
                "tx_hash": v_res.transaction_hash,
            }
            evidence = FinalizedEvidence(
                verification_status=(
                    FinalityStatus.UNVERIFIABLE
                    if v_res.decision_status == DecisionStatus.UNVERIFIABLE
                    else FinalityStatus.NOT_MATCHED
                ),
                required_confirmations=req_confs,
                provider_evidence=evidence_dict,
                evidence_digest=generate_evidence_digest(evidence_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        tx_block_num = v_res.block_number
        tx_block_hash = v_res.block_hash
        if tx_block_num is None or tx_block_hash is None:
            err_dict = {"error": "Missing block number or hash in verification result"}
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                required_confirmations=req_confs,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        try:
            head_a, head_b, finalized_a, finalized_b, tx_block_a, tx_block_b = await asyncio.gather(
                self.provider_primary.get_block("latest"),
                self.provider_secondary.get_block("latest"),
                self.provider_primary.get_block("finalized"),
                self.provider_secondary.get_block("finalized"),
                self.provider_primary.get_block(tx_block_num),
                self.provider_secondary.get_block(tx_block_num),
            )
        except Exception as err:
            err_dict = {
                "error": f"Failed querying provider block headers or finality: {_sanitize_error_message(err)}"
            }
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                required_confirmations=req_confs,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        if (
            not isinstance(head_a, Mapping)
            or not isinstance(head_b, Mapping)
            or not isinstance(finalized_a, Mapping)
            or not isinstance(finalized_b, Mapping)
            or not isinstance(tx_block_a, Mapping)
            or not isinstance(tx_block_b, Mapping)
            or "number" not in head_a
            or "number" not in head_b
            or "hash" not in tx_block_a
            or "hash" not in tx_block_b
        ):
            err_dict = {
                "error": (
                    "Incomplete or malformed block headers returned by one or both RPC providers"
                ),
            }
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                required_confirmations=req_confs,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        head_num_a = parse_non_negative_int(head_a.get("number"))
        head_num_b = parse_non_negative_int(head_b.get("number"))
        finalized_num_a = parse_non_negative_int(finalized_a.get("number"))
        finalized_num_b = parse_non_negative_int(finalized_b.get("number"))
        if (
            head_num_a is None
            or head_num_b is None
            or finalized_num_a is None
            or finalized_num_b is None
            or finalized_num_a <= 0
            or finalized_num_b <= 0
        ):
            err_dict = {
                "error": "Finality API returned invalid or missing block numbers",
                "finalized_a": str(finalized_a.get("number")),
                "finalized_b": str(finalized_b.get("number")),
            }
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                required_confirmations=req_confs,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        # If both providers report the exact same finalized block number, verify hash agreement
        if finalized_num_a == finalized_num_b:
            hash_fin_a = to_hex_str(finalized_a.get("hash"))
            hash_fin_b = to_hex_str(finalized_b.get("hash"))
            if hash_fin_a and hash_fin_b and hash_fin_a != hash_fin_b:
                fork_dict = {
                    "finalized_fork_detected": True,
                    "finalized_block_number": finalized_num_a,
                    "provider_a_hash": hash_fin_a,
                    "provider_b_hash": hash_fin_b,
                }
                evidence = FinalizedEvidence(
                    verification_status=FinalityStatus.REORG_DETECTED,
                    finalized_block_number=tx_block_num,
                    finalized_block_hash=tx_block_hash,
                    required_confirmations=req_confs,
                    provider_evidence=fork_dict,
                    evidence_digest=generate_evidence_digest(fork_dict),
                )
                return FinalizedVerificationResult(
                    verification_result=v_res,
                    finality_evidence=evidence,
                )

        # If providers diverge by more than 50 blocks on finalized height, mark unverifiable
        if abs(finalized_num_a - finalized_num_b) > 50:
            divergence_dict: dict[str, Any] = {
                "error": "Dual RPC providers divergent on finalized block height (>50 blocks)",
                "finalized_a": finalized_num_a,
                "finalized_b": finalized_num_b,
            }
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                required_confirmations=req_confs,
                provider_evidence=divergence_dict,
                evidence_digest=generate_evidence_digest(divergence_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        # Canonical finalized height is the conservative minimum between both providers
        finalized_height = min(finalized_num_a, finalized_num_b)

        # Reorg detection at tx_block_num — verify hash matches receipt on both
        norm_tx_block_hash = to_hex_str(tx_block_hash)
        hash_at_tx_a = to_hex_str(tx_block_a.get("hash"))
        hash_at_tx_b = to_hex_str(tx_block_b.get("hash"))

        if (
            not norm_tx_block_hash
            or hash_at_tx_a != norm_tx_block_hash
            or hash_at_tx_b != norm_tx_block_hash
        ):
            reorg_dict = {
                "reorg_detected": True,
                "receipt_block_hash": norm_tx_block_hash or tx_block_hash,
                "provider_a_block_hash": hash_at_tx_a,
                "provider_b_block_hash": hash_at_tx_b,
            }
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.REORG_DETECTED,
                finalized_block_number=tx_block_num,
                finalized_block_hash=norm_tx_block_hash or tx_block_hash,
                required_confirmations=req_confs,
                provider_evidence=reorg_dict,
                evidence_digest=generate_evidence_digest(reorg_dict),
            )
            return FinalizedVerificationResult(
                verification_result=v_res,
                finality_evidence=evidence,
            )

        # Condition A: tx block in finalized canonical chain (tx_block <= finalized_height)
        is_canonical_finalized = tx_block_num <= finalized_height

        # Condition B: Confirmation depth calculation (defense-in-depth)
        latest_height = min(head_num_a, head_num_b)
        confirmations = max(0, latest_height - tx_block_num + 1)

        block_timestamp_raw = tx_block_a.get("timestamp")
        if (
            isinstance(block_timestamp_raw, (int, float))
            and not isinstance(block_timestamp_raw, bool)
            and block_timestamp_raw >= 0
        ):
            block_timestamp = datetime.fromtimestamp(block_timestamp_raw, tz=UTC)
        else:
            block_timestamp = datetime.now(UTC)

        provider_evidence = {
            "primary_endpoint": self.provider_primary.sanitized_url,
            "secondary_endpoint": self.provider_secondary.sanitized_url,
            "primary_latest_block": head_num_a,
            "secondary_latest_block": head_num_b,
            "primary_finalized_block": finalized_num_a,
            "secondary_finalized_block": finalized_num_b,
            "canonical_finalized_block": finalized_height,
            "tx_block_number": tx_block_num,
            "tx_block_hash": norm_tx_block_hash,
            "confirmations": confirmations,
            "required_confirmations": req_confs,
            "is_canonical_finalized": is_canonical_finalized,
            "block_timestamp": block_timestamp.isoformat(),
        }
        digest = generate_evidence_digest(provider_evidence)

        # Requires both canonical validator finality and minimum confirmation depth
        if not is_canonical_finalized or confirmations < req_confs:
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.AWAITING_FINALITY,
                finalized_block_number=tx_block_num,
                finalized_block_hash=norm_tx_block_hash,
                confirmations=confirmations,
                required_confirmations=req_confs,
                block_timestamp=block_timestamp,
                provider_evidence=provider_evidence,
                evidence_digest=digest,
            )
        else:
            evidence = FinalizedEvidence(
                verification_status=FinalityStatus.FINALIZED,
                finalized_block_number=tx_block_num,
                finalized_block_hash=norm_tx_block_hash,
                confirmations=confirmations,
                required_confirmations=req_confs,
                block_timestamp=block_timestamp,
                provider_evidence=provider_evidence,
                evidence_digest=digest,
            )

        final_res = FinalizedVerificationResult(
            verification_result=v_res,
            finality_evidence=evidence,
        )

        if is_generic and final_res.is_finalized:
            if len(self._finalized_cache) >= self._cache_max_size:
                self._finalized_cache.popitem(last=False)
            self._finalized_cache[cache_key] = final_res

        return final_res

    async def close(self) -> None:
        """Close verification engine and provider sessions."""
        await self.verification_engine.close()

    async def __aenter__(self) -> "FinalityEngine":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()
