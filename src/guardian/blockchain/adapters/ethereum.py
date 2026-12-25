"""Ethereum Mainnet (ERC-20 USDT) Network Adapter with dual-RPC consensus and PoS finality."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import httpx
from web3 import Web3

from guardian.blockchain.adapters.base import (
    LookupOutcome,
    NetworkAdapter,
    TransactionLookupResult,
)
from guardian.blockchain.balance import BalanceResult
from guardian.blockchain.models import (
    ProviderCheckResult,
    ProviderHealthState,
    ProviderId,
    sanitize_rpc_url,
)
from guardian.core.config import Settings, get_settings
from guardian.domain.networks import (
    ETH_CHAIN_ID,
    ETH_USDT_CONTRACT,
    ETH_USDT_DECIMALS,
    NETWORK_CONFIGS,
    TRANSFER_EVENT_TOPIC0,
    NetworkConfig,
    SupportedNetwork,
    is_valid_evm_address,
    is_valid_tx_hash,
    normalize_tx_hash,
)
from guardian.verification.finality import (
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
    generate_evidence_digest,
)
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationResult,
)

logger = logging.getLogger("guardian.blockchain.adapters.ethereum")

# ERC-20 balanceOf(address) selector: keccak256("balanceOf(address)")[:4]
BALANCE_OF_SELECTOR = "0x70a08231"
ETH_FINALITY_ALGORITHM_VERSION = "v1.0.0-eth-pos"
_URL_RE = re.compile(r"https?://[^\s'\",;)}>]+")


def _parse_hex_int(value: Any) -> int | None:
    """Parse a non-negative integer from an RPC hex string or int, rejecting booleans."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        raw = value.strip()
        if not raw or raw.lower() == "0x":
            return None
        try:
            parsed = int(raw, 16)
        except ValueError:
            return None
        return parsed if parsed >= 0 else None
    return None


def _sanitize_error(err: Exception, *urls: str) -> str:
    """Strip credentials and query secrets from RPC exception messages."""
    msg = str(err)
    for raw_url in urls:
        cleaned = raw_url.strip()
        if cleaned:
            safe = sanitize_rpc_url(cleaned)
            msg = msg.replace(cleaned, safe)
            msg = msg.replace(cleaned.rstrip("/"), safe)
    return _URL_RE.sub(lambda match: sanitize_rpc_url(match.group(0)), msg)


class EthereumAdapter(NetworkAdapter):
    """Production adapter for Ethereum Mainnet (Chain ID 1) ERC-20 Tether USD₮."""

    def __init__(
        self,
        settings: Settings | None = None,
        primary_client: httpx.AsyncClient | None = None,
        secondary_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._primary_url = self.settings.ETH_RPC_PRIMARY.strip()
        self._secondary_url = self.settings.ETH_RPC_SECONDARY.strip()
        self._timeout = self.settings.RPC_TIMEOUT_SECONDS

        # Reusable async HTTP clients
        self._client_primary = primary_client or httpx.AsyncClient(timeout=self._timeout)
        self._client_secondary = secondary_client or (
            httpx.AsyncClient(timeout=self._timeout) if self._secondary_url else None
        )

    @property
    def network_id(self) -> SupportedNetwork:
        return SupportedNetwork.ETHEREUM

    @property
    def config(self) -> NetworkConfig:
        return NETWORK_CONFIGS[SupportedNetwork.ETHEREUM]

    @property
    def is_enabled(self) -> bool:
        return bool(self.settings.ETH_ENABLED and self._primary_url)

    def validate_address(self, address: str) -> bool:
        return is_valid_evm_address(address)

    def normalize_address(self, address: str) -> str:
        return Web3.to_checksum_address(address.strip())

    def validate_tx_format(self, tx_hash: str) -> bool:
        return is_valid_tx_hash(tx_hash)

    def normalize_tx_hash(self, tx_hash: str) -> str:
        return normalize_tx_hash(tx_hash, SupportedNetwork.ETHEREUM)

    async def _rpc_call(
        self,
        client: httpx.AsyncClient,
        url: str,
        method: str,
        params: list[Any],
    ) -> Any:
        """Execute a raw JSON-RPC call over HTTP POST with error handling."""
        if not url:
            raise ValueError("Ethereum RPC URL is not configured")
        safe_url = sanitize_rpc_url(url)
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1,
        }
        try:
            res = await client.post(url, json=payload)
            res.raise_for_status()
            data = res.json()
        except Exception as err:
            raise RuntimeError(_sanitize_error(err, url)) from err
        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected non-dict RPC response from {safe_url}")
        if "error" in data:
            err_obj = data["error"] if isinstance(data["error"], dict) else {}
            msg = f"RPC Error {err_obj.get('code')}: {err_obj.get('message')}"
            raise RuntimeError(msg)
        return data.get("result")

    async def lookup_transaction(self, tx_hash: str) -> TransactionLookupResult:
        if not self.validate_tx_format(tx_hash):
            return TransactionLookupResult(
                network=SupportedNetwork.ETHEREUM,
                outcome=LookupOutcome.INVALID_FORMAT,
                tx_hash=tx_hash,
                detail="Transaction hash format does not match 32-byte hex",
            )

        clean_tx = self.normalize_tx_hash(tx_hash)
        if not self.is_enabled:
            return TransactionLookupResult(
                network=SupportedNetwork.ETHEREUM,
                outcome=LookupOutcome.UNAVAILABLE,
                tx_hash=clean_tx,
                detail="Ethereum adapter is disabled via configuration",
            )

        try:
            receipt = await self._rpc_call(
                self._client_primary,
                self._primary_url,
                "eth_getTransactionReceipt",
                [clean_tx],
            )
            if receipt and isinstance(receipt, dict) and "blockNumber" in receipt:
                blk_num = _parse_hex_int(receipt.get("blockNumber"))
                return TransactionLookupResult(
                    network=SupportedNetwork.ETHEREUM,
                    outcome=LookupOutcome.FOUND,
                    tx_hash=clean_tx,
                    block_number=blk_num,
                )

            # Fallback: check transaction object in mempool / unmined
            tx_obj = await self._rpc_call(
                self._client_primary,
                self._primary_url,
                "eth_getTransactionByHash",
                [clean_tx],
            )
            if tx_obj and isinstance(tx_obj, dict):
                blk_num = _parse_hex_int(tx_obj.get("blockNumber"))
                return TransactionLookupResult(
                    network=SupportedNetwork.ETHEREUM,
                    outcome=LookupOutcome.FOUND,
                    tx_hash=clean_tx,
                    block_number=blk_num,
                )

            return TransactionLookupResult(
                network=SupportedNetwork.ETHEREUM,
                outcome=LookupOutcome.NOT_FOUND,
                tx_hash=clean_tx,
            )
        except Exception as err:
            safe_err = _sanitize_error(err, self._primary_url)
            logger.warning("Ethereum transaction lookup error for %s: %s", clean_tx, safe_err)
            return TransactionLookupResult(
                network=SupportedNetwork.ETHEREUM,
                outcome=LookupOutcome.UNAVAILABLE,
                tx_hash=clean_tx,
                detail=safe_err,
            )

    def _decode_receipt_transfers(
        self, receipt: dict[str, Any]
    ) -> tuple[list[DecodedTransfer], int, int]:
        """Decode ERC-20 Transfer logs from Ethereum transaction receipt.

        Returns:
            (eligible_usdt_transfers, unapproved_transfers_count, zero_count)
        """
        raw_logs = receipt.get("logs")
        if not isinstance(raw_logs, list):
            return [], 0, 0

        canonical_usdt = ETH_USDT_CONTRACT.lower()
        eligible_transfers: list[DecodedTransfer] = []
        unapproved_transfers_count = 0
        zero_count = 0

        clean_tx = str(receipt.get("transactionHash") or "")
        tx_block_num = _parse_hex_int(receipt.get("blockNumber")) or 0
        tx_block_hash = str(receipt.get("blockHash") or "")

        for idx, log in enumerate(raw_logs):
            if not isinstance(log, dict):
                continue
            emitter = str(log.get("address") or "").lower()
            topics = log.get("topics")
            if not isinstance(topics, list) or not topics or not isinstance(topics[0], str):
                continue

            if topics[0].lower() == TRANSFER_EVENT_TOPIC0.lower():
                if emitter != canonical_usdt:
                    unapproved_transfers_count += 1
                    continue

                if (
                    len(topics) < 3
                    or not isinstance(topics[1], str)
                    or not isinstance(topics[2], str)
                ):
                    continue

                sender_hex = topics[1].removeprefix("0x")
                receiver_hex = topics[2].removeprefix("0x")
                if len(sender_hex) < 40 or len(receiver_hex) < 40:
                    logger.warning("Skipping malformed Ethereum Transfer log topics at idx %d", idx)
                    continue

                raw_data = log.get("data", "0x")
                if not isinstance(raw_data, str):
                    logger.warning("Skipping non-string Ethereum Transfer log data at idx %d", idx)
                    continue

                try:
                    sender_addr = Web3.to_checksum_address("0x" + sender_hex[-40:])
                    receiver_addr = Web3.to_checksum_address("0x" + receiver_hex[-40:])
                    data_clean = raw_data.strip()
                    raw_val = 0 if data_clean in ("", "0x") else int(data_clean, 16)
                    if raw_val < 0:
                        raise ValueError("negative Transfer data")
                except ValueError:
                    logger.warning("Skipping malformed Ethereum Transfer log at idx %d", idx)
                    continue

                if raw_val == 0:
                    zero_count += 1
                    continue

                amount_dec = Decimal(raw_val) / Decimal(10**ETH_USDT_DECIMALS)
                parsed_log_idx = _parse_hex_int(log.get("logIndex"))
                log_idx = parsed_log_idx if parsed_log_idx is not None else idx

                decoded = DecodedTransfer(
                    contract_address=Web3.to_checksum_address(ETH_USDT_CONTRACT),
                    from_address=sender_addr,
                    to_address=receiver_addr,
                    raw_amount=raw_val,
                    amount_usdt=amount_dec,
                    log_index=log_idx,
                    transaction_hash=clean_tx,
                    block_number=tx_block_num,
                    block_hash=tx_block_hash,
                )
                eligible_transfers.append(decoded)

        return eligible_transfers, unapproved_transfers_count, zero_count

    @staticmethod
    def _compare_receipt_logs(logs_a: list[dict[str, Any]], logs_b: list[dict[str, Any]]) -> bool:
        """Verify byte-for-byte topic and data equivalence across dual-provider receipts."""
        if not isinstance(logs_a, list) or not isinstance(logs_b, list):
            return False
        if len(logs_a) != len(logs_b):
            return False
        for la, lb in zip(logs_a, logs_b, strict=True):
            if not isinstance(la, dict) or not isinstance(lb, dict):
                return False
            if str(la.get("address") or "").lower() != str(lb.get("address") or "").lower():
                return False
            topics_a_raw = la.get("topics")
            topics_b_raw = lb.get("topics")
            if not isinstance(topics_a_raw, list) or not isinstance(topics_b_raw, list):
                return False
            topics_a = [str(t).lower() for t in topics_a_raw]
            topics_b = [str(t).lower() for t in topics_b_raw]
            if topics_a != topics_b:
                return False
            data_a = str(la.get("data") or "0x").lower()
            data_b = str(lb.get("data") or "0x").lower()
            if data_a != data_b:
                return False
        return True

    async def verify_transaction(
        self,
        tx_hash: str,
        expected_receiver: str | None = None,
        expected_amount_usdt: Decimal | str | int | None = None,
        expected_log_index: int | None = None,
    ) -> FinalizedVerificationResult:
        """Verify on-chain evidence for genuine Ethereum ERC-20 USDT transfer."""
        clean_tx = self.normalize_tx_hash(tx_hash)
        norm_expected_receiver = (
            self.normalize_address(expected_receiver) if expected_receiver else None
        )
        exp_amount_dec = (
            Decimal(str(expected_amount_usdt)) if expected_amount_usdt is not None else None
        )

        if not self._primary_url:
            err_dict = {"error": "Primary Ethereum RPC endpoint is not configured"}
            v_res = VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_UNAVAILABLE,
                chain_id=ETH_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=False,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        try:
            receipt, tx_obj = await asyncio.gather(
                self._rpc_call(
                    self._client_primary, self._primary_url, "eth_getTransactionReceipt", [clean_tx]
                ),
                self._rpc_call(
                    self._client_primary, self._primary_url, "eth_getTransactionByHash", [clean_tx]
                ),
            )
        except Exception as err:
            safe_err = _sanitize_error(err, self._primary_url)
            err_dict = {"error": f"Failed querying primary Ethereum RPC: {safe_err}"}
            v_res = VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_UNAVAILABLE,
                chain_id=ETH_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=False,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        if not receipt:
            if tx_obj and isinstance(tx_obj, dict):
                v_res = VerificationResult(
                    decision_status=DecisionStatus.PENDING,
                    reason_code=ReasonCode.AWAITING_FINALITY,
                    chain_id=ETH_CHAIN_ID,
                    transaction_hash=clean_tx,
                    rpc_agreement=True,
                )
                f_evi = FinalizedEvidence(
                    verification_status=FinalityStatus.AWAITING_FINALITY,
                    provider_evidence={"status": "pending_mempool"},
                    evidence_digest=generate_evidence_digest({"status": "pending_mempool"}),
                )
                return FinalizedVerificationResult(
                    verification_result=v_res, finality_evidence=f_evi
                )

            err_dict = {"error": f"Transaction {clean_tx} not found on Ethereum"}
            v_res = VerificationResult(
                decision_status=DecisionStatus.NO_MATCH,
                reason_code=ReasonCode.TRANSACTION_NOT_FOUND,
                chain_id=ETH_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=True,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.NOT_MATCHED,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        if not isinstance(receipt, dict):
            err_dict = {"error": "Malformed non-object Ethereum transaction receipt"}
            v_res = VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_UNAVAILABLE,
                chain_id=ETH_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=False,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        # Check execution status (1 = success, 0 = reverted); fail closed if null/malformed
        status_val = _parse_hex_int(receipt.get("status"))
        tx_block_num = _parse_hex_int(receipt.get("blockNumber"))
        raw_block_hash = receipt.get("blockHash")
        tx_block_hash = raw_block_hash.strip() if isinstance(raw_block_hash, str) else ""

        if status_val not in (0, 1) or tx_block_num is None:
            err_dict = {"error": "Malformed Ethereum receipt: invalid status or blockNumber"}
            v_res = VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_UNAVAILABLE,
                chain_id=ETH_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=False,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        if status_val == 0:
            v_res = VerificationResult(
                decision_status=DecisionStatus.FAILED_TRANSACTION,
                reason_code=ReasonCode.TRANSACTION_FAILED_ON_CHAIN,
                chain_id=ETH_CHAIN_ID,
                transaction_hash=clean_tx,
                transaction_status=0,
                block_number=tx_block_num,
                block_hash=tx_block_hash,
                rpc_agreement=True,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.NOT_MATCHED,
                evidence_digest=generate_evidence_digest({"status": 0}),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        all_usdt_transfers, unapproved_transfers_count, zero_count = self._decode_receipt_transfers(
            receipt
        )
        matching_transfers: list[DecodedTransfer] = []

        for decoded in all_usdt_transfers:
            matches_receiver = (
                norm_expected_receiver is None
                or decoded.to_address.lower() == norm_expected_receiver.lower()
            )
            matches_amount = exp_amount_dec is None or decoded.amount_usdt == exp_amount_dec
            matches_log = expected_log_index is None or decoded.log_index == expected_log_index

            if matches_receiver and matches_amount and matches_log and decoded.raw_amount > 0:
                matching_transfers.append(decoded)

        if not all_usdt_transfers:
            if zero_count > 0:
                d_status = DecisionStatus.ZERO_VALUE
                r_code = ReasonCode.ZERO_VALUE
            elif unapproved_transfers_count > 0:
                # Arbitrary third-party token transfers do not establish USDT impersonation.
                d_status = DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
                r_code = ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER
            else:
                d_status = DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
                r_code = ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER
        elif not matching_transfers:
            if norm_expected_receiver and any(
                t.to_address.lower() != norm_expected_receiver.lower() for t in all_usdt_transfers
            ):
                d_status = DecisionStatus.WRONG_RECEIVER
                r_code = ReasonCode.WRONG_RECEIVER
            elif exp_amount_dec and any(
                t.amount_usdt != exp_amount_dec for t in all_usdt_transfers
            ):
                d_status = DecisionStatus.AMOUNT_MISMATCH
                r_code = ReasonCode.AMOUNT_MISMATCH
            else:
                d_status = DecisionStatus.NO_MATCH
                r_code = ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER
        elif len(matching_transfers) > 1:
            d_status = DecisionStatus.AMBIGUOUS
            r_code = ReasonCode.AMBIGUOUS_TRANSFERS
        else:
            d_status = DecisionStatus.MATCH_AWAITING_FINALITY
            r_code = ReasonCode.MATCH_FOUND

        # Query latest block and finalized block header for Casper PoS finality
        try:
            head_block, fin_block, tx_block = await asyncio.gather(
                self._rpc_call(
                    self._client_primary,
                    self._primary_url,
                    "eth_getBlockByNumber",
                    ["latest", False],
                ),
                self._rpc_call(
                    self._client_primary,
                    self._primary_url,
                    "eth_getBlockByNumber",
                    ["finalized", False],
                ),
                self._rpc_call(
                    self._client_primary,
                    self._primary_url,
                    "eth_getBlockByNumber",
                    [hex(tx_block_num), False],
                ),
            )
        except Exception as err:
            logger.warning(
                "Failed querying Ethereum finality headers: %s",
                _sanitize_error(err, self._primary_url),
            )
            head_block = None
            fin_block = None
            tx_block = None

        if (
            not isinstance(head_block, dict)
            or not isinstance(fin_block, dict)
            or not isinstance(tx_block, dict)
        ):
            f_status = FinalityStatus.UNVERIFIABLE
            confs = 0
            finalized_num = None
            finalized_hash = None
        else:
            head_num = _parse_hex_int(head_block.get("number"))
            finalized_num = _parse_hex_int(fin_block.get("number"))
            raw_fin_hash = fin_block.get("hash")
            finalized_hash = raw_fin_hash.strip() if isinstance(raw_fin_hash, str) else ""
            raw_canon_hash = tx_block.get("hash")
            tx_block_canonical_hash = (
                raw_canon_hash.strip() if isinstance(raw_canon_hash, str) else ""
            )

            if (
                head_num is None
                or finalized_num is None
                or not tx_block_canonical_hash
                or not tx_block_hash
            ):
                f_status = FinalityStatus.UNVERIFIABLE
                confs = 0
                finalized_num = None
                finalized_hash = None
            else:
                confs = max(0, head_num - tx_block_num + 1)

                # Canonical chain check: block hash in canonical chain must match receipt block hash
                is_canonical = tx_block_canonical_hash.lower() == tx_block_hash.lower()

                if not is_canonical:
                    f_status = FinalityStatus.REORG_DETECTED
                elif tx_block_num <= finalized_num:
                    f_status = FinalityStatus.FINALIZED
                else:
                    f_status = FinalityStatus.AWAITING_FINALITY

        # Secondary provider consensus check:
        # Zero-trust requirement: An independent, distinct secondary RPC must be configured, available,
        # and agree on blockNumber, status, blockHash, and receipt logs.
        # If missing, identical to primary, unavailable, or mismatched, fail closed (never allow GENUINE from one provider alone).
        consensus_failure_reason: ReasonCode | None = None
        norm_prim = self._primary_url.strip().rstrip("/").lower()
        norm_sec = self._secondary_url.strip().rstrip("/").lower()
        is_independent_secondary = bool(
            self._secondary_url and self._client_secondary and (norm_sec != norm_prim)
        )
        if not is_independent_secondary:
            logger.warning(
                "Independent secondary Ethereum RPC is missing or identical to primary; failing closed for %s",
                clean_tx,
            )
            rpc_agreement = False
            consensus_failure_reason = ReasonCode.RPC_UNAVAILABLE
        else:
            try:
                rec_b = await self._rpc_call(
                    self._client_secondary,
                    self._secondary_url,
                    "eth_getTransactionReceipt",
                    [clean_tx],
                )
                if not rec_b or not isinstance(rec_b, dict):
                    logger.warning("Secondary Ethereum provider missing receipt for %s", clean_tx)
                    rpc_agreement = False
                    consensus_failure_reason = ReasonCode.RPC_UNAVAILABLE
                else:
                    b_status = _parse_hex_int(rec_b.get("status"))
                    b_block = _parse_hex_int(rec_b.get("blockNumber"))
                    raw_b_hash = rec_b.get("blockHash")
                    b_hash = raw_b_hash.strip() if isinstance(raw_b_hash, str) else ""
                    logs_a = receipt.get("logs")
                    logs_b = rec_b.get("logs")
                    if (
                        b_status is None
                        or b_block is None
                        or not b_hash
                        or not tx_block_hash
                        or not isinstance(logs_a, list)
                        or not isinstance(logs_b, list)
                        or b_status != status_val
                        or b_block != tx_block_num
                        or b_hash.lower() != tx_block_hash.lower()
                        or not self._compare_receipt_logs(logs_a, logs_b)
                    ):
                        logger.warning(
                            "Ethereum provider consensus mismatch for %s: "
                            "status(%s vs %s), block(%s vs %s), hash(%s vs %s)",
                            clean_tx,
                            status_val,
                            b_status,
                            tx_block_num,
                            b_block,
                            tx_block_hash,
                            b_hash,
                        )
                        rpc_agreement = False
                        consensus_failure_reason = ReasonCode.RPC_CONFLICT
                    else:
                        rpc_agreement = True
            except Exception as err:
                logger.warning(
                    "Secondary Ethereum provider check failed: %s",
                    _sanitize_error(err, self._secondary_url),
                )
                rpc_agreement = False
                consensus_failure_reason = ReasonCode.RPC_UNAVAILABLE

        # Fail-closed enforcement: Never allow a GENUINE verdict from one provider alone
        if not rpc_agreement:
            if d_status == DecisionStatus.MATCH_AWAITING_FINALITY:
                d_status = DecisionStatus.UNVERIFIABLE
                r_code = consensus_failure_reason or ReasonCode.RPC_UNAVAILABLE
                f_status = FinalityStatus.UNVERIFIABLE

        evidence_payload = {
            "network": "ethereum",
            "chain_id": ETH_CHAIN_ID,
            "tx_hash": clean_tx,
            "block_number": tx_block_num,
            "finalized_block_number": finalized_num,
            "confirmations": confs,
            "finality_status": str(f_status),
            "algorithm": ETH_FINALITY_ALGORITHM_VERSION,
            "consensus_verified": rpc_agreement,
            "consensus_failure_reason": str(consensus_failure_reason)
            if consensus_failure_reason
            else None,
        }

        tx_from = receipt.get("from")
        tx_to = receipt.get("to")
        fallback_sender = None
        fallback_receiver = None
        if tx_from and isinstance(tx_from, str) and tx_from.startswith("0x"):
            try:
                fallback_sender = Web3.to_checksum_address(tx_from)
            except Exception:
                fallback_sender = tx_from
        if tx_to and isinstance(tx_to, str) and tx_to.startswith("0x"):
            try:
                fallback_receiver = Web3.to_checksum_address(tx_to)
            except Exception:
                fallback_receiver = tx_to

        v_res = VerificationResult(
            decision_status=d_status,
            reason_code=r_code,
            chain_id=ETH_CHAIN_ID,
            transaction_hash=clean_tx,
            transaction_status=status_val,
            block_number=tx_block_num,
            block_hash=tx_block_hash,
            approved_token_contract=Web3.to_checksum_address(ETH_USDT_CONTRACT),
            matching_transfers=matching_transfers,
            all_transfers=all_usdt_transfers,
            sender=matching_transfers[0].from_address if matching_transfers else fallback_sender,
            receiver=matching_transfers[0].to_address if matching_transfers else fallback_receiver,
            raw_amount=matching_transfers[0].raw_amount if matching_transfers else None,
            amount_usdt=matching_transfers[0].amount_usdt if matching_transfers else None,
            rpc_agreement=rpc_agreement,
            unapproved_transfers_count=unapproved_transfers_count,
        )

        f_evi = FinalizedEvidence(
            verification_status=f_status,
            finalized_block_number=finalized_num,
            finalized_block_hash=finalized_hash,
            confirmations=confs,
            required_confirmations=self.settings.ETH_CONFIRMATION_BLOCKS_REQUIRED,
            verification_algorithm_version=ETH_FINALITY_ALGORITHM_VERSION,
            provider_evidence=evidence_payload,
            evidence_digest=generate_evidence_digest(evidence_payload),
        )

        return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    async def get_balance(self, wallet_address: str) -> BalanceResult:
        """Query ERC-20 Tether USD₮ balance of an EVM wallet address."""
        now = datetime.now(UTC)
        norm_addr = self.normalize_address(wallet_address)
        if not self._primary_url:
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_addr,
                token_contract=Web3.to_checksum_address(ETH_USDT_CONTRACT),
                network=SupportedNetwork.ETHEREUM,
                observed_at=now,
                detail="ETH_RPC_PRIMARY is not configured",
            )
        calldata = BALANCE_OF_SELECTOR + norm_addr[2:].lower().zfill(64)

        try:
            call_param = {
                "to": ETH_USDT_CONTRACT,
                "data": calldata,
            }
            res_hex = await self._rpc_call(
                self._client_primary,
                self._primary_url,
                "eth_call",
                [call_param, "latest"],
            )
            if res_hex in (None, "", "0x"):
                raw_int = 0
            else:
                parsed_balance = _parse_hex_int(res_hex)
                if parsed_balance is None:
                    raise RuntimeError("Invalid eth_call balance response")
                raw_int = parsed_balance
            amount_dec = Decimal(raw_int) / Decimal(10**ETH_USDT_DECIMALS)

            # Query current block number for evidence
            blk_hex = await self._rpc_call(
                self._client_primary, self._primary_url, "eth_blockNumber", []
            )
            blk_num = _parse_hex_int(blk_hex)

            return BalanceResult(
                status="CONSISTENT",
                wallet_address=norm_addr,
                token_contract=Web3.to_checksum_address(ETH_USDT_CONTRACT),
                network=SupportedNetwork.ETHEREUM,
                balance_usdt=amount_dec,
                raw_amount=raw_int,
                block_number=blk_num,
                observed_at=now,
                detail="Verified on Ethereum Mainnet",
            )
        except Exception as err:
            safe_err = _sanitize_error(err, self._primary_url)
            logger.warning("Ethereum balance query error for %s: %s", norm_addr, safe_err)
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_addr,
                token_contract=Web3.to_checksum_address(ETH_USDT_CONTRACT),
                network=SupportedNetwork.ETHEREUM,
                observed_at=now,
                detail=f"RPC Error: {safe_err}",
            )

    async def health_check(self) -> ProviderCheckResult:
        """Check Ethereum RPC endpoint health and chain ID."""
        safe_endpoint = sanitize_rpc_url(self._primary_url)
        if not self._primary_url:
            return ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                endpoint="",
                health_state=ProviderHealthState.CONFIG_MISSING,
                error_code="ETH_RPC_PRIMARY is not configured",
            )

        start = datetime.now(UTC)
        try:
            cid_hex = await self._rpc_call(
                self._client_primary, self._primary_url, "eth_chainId", []
            )
            cid = _parse_hex_int(cid_hex)
            if cid is None:
                return ProviderCheckResult(
                    provider_id=ProviderId.PRIMARY,
                    endpoint=safe_endpoint,
                    health_state=ProviderHealthState.UNAVAILABLE,
                    error_code="Malformed eth_chainId response",
                )
            if cid != ETH_CHAIN_ID:
                return ProviderCheckResult(
                    provider_id=ProviderId.PRIMARY,
                    endpoint=safe_endpoint,
                    health_state=ProviderHealthState.UNHEALTHY,
                    error_code=f"Mismatched Chain ID: {cid} (expected {ETH_CHAIN_ID})",
                )
            blk_hex = await self._rpc_call(
                self._client_primary, self._primary_url, "eth_blockNumber", []
            )
            blk_num = _parse_hex_int(blk_hex)
            if blk_num is None:
                return ProviderCheckResult(
                    provider_id=ProviderId.PRIMARY,
                    endpoint=safe_endpoint,
                    health_state=ProviderHealthState.UNAVAILABLE,
                    error_code="Malformed eth_blockNumber response",
                )
            latency = (datetime.now(UTC) - start).total_seconds()
            return ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                endpoint=safe_endpoint,
                health_state=ProviderHealthState.HEALTHY,
                block_height=blk_num,
                chain_id=cid,
                latency_ms=latency * 1000,
            )
        except Exception as err:
            return ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                endpoint=safe_endpoint,
                health_state=ProviderHealthState.UNAVAILABLE,
                error_code=_sanitize_error(err, self._primary_url),
            )
