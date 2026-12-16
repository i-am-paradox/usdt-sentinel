"""TRON Mainnet (TRC-20 USDT) Network Adapter.

Supports dual-provider consensus and solidified state verification.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from urllib.parse import urlsplit

import httpx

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
from guardian.blockchain.resilience import (
    ProviderRateLimitError,
    ResilientProviderExecutor,
    parse_retry_after,
)
from guardian.core.config import Settings, get_settings
from guardian.domain.networks import (
    NETWORK_CONFIGS,
    TRON_CHAIN_ID,
    TRON_TRANSFER_TOPIC0_HEX,
    TRON_USDT_CONTRACT_B58,
    TRON_USDT_CONTRACT_HEX,
    TRON_USDT_DECIMALS,
    NetworkConfig,
    SupportedNetwork,
    is_valid_tron_address,
    is_valid_tx_hash,
    normalize_tx_hash,
    tron_base58_to_hex,
    tron_hex_to_base58,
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

logger = logging.getLogger("guardian.blockchain.adapters.tron")

TRON_FINALITY_ALGORITHM_VERSION = "v1.0.0-tron-solidity"
BALANCE_OF_SELECTOR = "balanceOf(address)"


class TronAdapter(NetworkAdapter):
    """Production adapter for TRON Mainnet TRC-20 Tether USD₮."""

    def __init__(
        self,
        settings: Settings | None = None,
        primary_client: httpx.AsyncClient | None = None,
        secondary_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()

        def _clean_url(url: str) -> str:
            u = url.strip().rstrip("/")
            for subpath in (
                "/wallet/gettransactioninfobyid",
                "/walletsolidity/gettransactioninfobyid",
                "/wallet/gettransactionbyid",
                "/walletsolidity/getnowblock",
                "/wallet/getnowblock",
                "/wallet/triggerconstantcontract",
                "/walletsolidity",
                "/wallet",
            ):
                if u.endswith(subpath):
                    u = u[: -len(subpath)].rstrip("/")
            return u

        self._primary_url = _clean_url(self.settings.TRON_API_PRIMARY)
        self._secondary_url = (
            _clean_url(self.settings.TRON_API_SECONDARY) if self.settings.TRON_API_SECONDARY else ""
        )
        self._timeout = self.settings.RPC_TIMEOUT_SECONDS

        self._client_primary = primary_client or httpx.AsyncClient(timeout=self._timeout)
        self._client_secondary = secondary_client or (
            httpx.AsyncClient(timeout=self._timeout) if self._secondary_url else None
        )
        concurrency_limit = getattr(self.settings, "TRON_MAX_CONCURRENT_REQUESTS", 2)
        self._provider_semaphore = asyncio.Semaphore(concurrency_limit)

        # Per-provider resilience executors: token bucket budget, bounded queue, circuit breaker & Retry-After
        self._executor_primary = ResilientProviderExecutor(
            provider_name="tron_primary",
            max_rps=2.0,
            burst_capacity=concurrency_limit,
            max_queue_depth=12,
            failure_threshold=3,
            recovery_timeout=6.0,
        )
        self._executor_secondary = (
            ResilientProviderExecutor(
                provider_name="tron_secondary",
                max_rps=3.0,
                burst_capacity=3,
                max_queue_depth=12,
                failure_threshold=3,
                recovery_timeout=6.0,
            )
            if self._secondary_url
            else None
        )

    @property
    def network_id(self) -> SupportedNetwork:
        return SupportedNetwork.TRON

    @property
    def config(self) -> NetworkConfig:
        return NETWORK_CONFIGS[SupportedNetwork.TRON]

    @property
    def is_enabled(self) -> bool:
        return bool(self.settings.TRON_ENABLED and self._primary_url)

    def validate_address(self, address: str) -> bool:
        return is_valid_tron_address(address)

    def normalize_address(self, address: str) -> str:
        clean = address.strip()
        if clean.startswith("41") and len(clean) == 42:
            return tron_hex_to_base58(clean)
        # Check and return validated Base58
        if is_valid_tron_address(clean):
            # Re-encoding guarantees canonical Base58Check representation
            hex_repr = tron_base58_to_hex(clean)
            return tron_hex_to_base58(hex_repr)
        msg = f"Invalid TRON address: {address}"
        raise ValueError(msg)

    def validate_tx_format(self, tx_hash: str) -> bool:
        return is_valid_tx_hash(tx_hash)

    def normalize_tx_hash(self, tx_hash: str) -> str:
        return normalize_tx_hash(tx_hash, SupportedNetwork.TRON)

    async def _api_call(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a TRON JSON HTTP API call with standard error handling."""
        url = f"{base_url}/{path.lstrip('/')}"
        safe_url = sanitize_rpc_url(url)
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        api_key = getattr(self.settings, "TRON_PRO_API_KEY", None)
        host = (urlsplit(base_url).hostname or "").lower()
        if (
            api_key
            and isinstance(api_key, str)
            and (host == "trongrid.io" or host.endswith(".trongrid.io"))
        ):
            headers["TRON-PRO-API-KEY"] = api_key

        if payload is not None:
            res = await client.post(url, json=payload, headers=headers)
        else:
            res = await client.get(url, headers=headers)

        if res.status_code == 429:
            retry_header = res.headers.get("Retry-After")
            retry_sec = parse_retry_after(retry_header, default_seconds=1.5)
            msg = f"TRON API rate limit exceeded (HTTP 429) from {safe_url}"
            raise ProviderRateLimitError(provider_name="tron", retry_after=retry_sec, message=msg)

        res.raise_for_status()
        data = res.json()
        if not isinstance(data, dict):
            msg = f"Unexpected non-dict response from {safe_url}: {data}"
            raise RuntimeError(msg)
        if "Error" in data:
            err_str = str(data.get("Error"))
            if "rate exceeded" in err_str or "allowed_rps" in err_str:
                msg = f"TRON API rate limit exceeded (allowed_rps) from {safe_url}: {err_str}"
                raise ProviderRateLimitError(provider_name="tron", retry_after=1.5, message=msg)
            else:
                msg = f"TRON API error from {safe_url}: {err_str}"
                raise RuntimeError(msg)
        return data

    async def _resilient_api_call(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute TRON API call on primary provider with automatic failover to secondary, guarded by circuit breaker and rate budget."""
        try:
            return await self._executor_primary.execute(
                lambda: self._api_call(
                    self._client_primary,
                    self._primary_url,
                    path,
                    payload,
                )
            )
        except Exception as primary_err:
            if self._executor_secondary and self._client_secondary and self._secondary_url:
                logger.info(
                    "Primary TRON API failed (%s), failing over to resilient secondary provider (%s)",
                    primary_err,
                    sanitize_rpc_url(self._secondary_url),
                )
                return await self._executor_secondary.execute(
                    lambda: self._api_call(
                        self._client_secondary,
                        self._secondary_url,
                        path,
                        payload,
                    )
                )
            raise

    async def _fetch_tx_info_and_body(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        executor: ResilientProviderExecutor | None,
        tx_hash: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Fetch transaction info and transaction body through a provider's resilient executor."""

        async def _call_info() -> dict[str, Any]:
            return await self._api_call(
                client,
                base_url,
                "/wallet/gettransactioninfobyid",
                {"value": tx_hash},
            )

        async def _call_body() -> dict[str, Any]:
            return await self._api_call(
                client,
                base_url,
                "/wallet/gettransactionbyid",
                {"value": tx_hash},
            )

        if executor:
            return await asyncio.gather(
                executor.execute(_call_info),
                executor.execute(_call_body),
            )
        return await asyncio.gather(_call_info(), _call_body())

    async def _fetch_initial_transaction_resilient(
        self, tx_hash: str
    ) -> tuple[dict[str, Any], dict[str, Any], str]:
        """Fetch TRON transaction info and body through bounded provider resilience with 429 and error failover.

        Returns:
            (info, tx_obj, primary_source) where primary_source is 'primary' or 'secondary'.
        """
        norm_prim = self._primary_url.strip().rstrip("/").lower()
        norm_sec = self._secondary_url.strip().rstrip("/").lower()
        is_independent_secondary = bool(
            self._secondary_url and self._client_secondary and (norm_sec != norm_prim)
        )

        try:
            info, tx_obj = await self._fetch_tx_info_and_body(
                self._client_primary,
                self._primary_url,
                self._executor_primary,
                tx_hash,
            )
            return info, tx_obj, "primary"
        except Exception as primary_err:
            logger.warning(
                "Primary TRON provider request failed (%s: %s). Assessing resilient failover...",
                type(primary_err).__name__,
                primary_err,
            )
            if is_independent_secondary and self._client_secondary:
                logger.info(
                    "Failing over initial TRON query for %s to secondary provider (%s)",
                    tx_hash,
                    sanitize_rpc_url(self._secondary_url),
                )
                try:
                    info, tx_obj = await self._fetch_tx_info_and_body(
                        self._client_secondary,
                        self._secondary_url,
                        self._executor_secondary,
                        tx_hash,
                    )
                    return info, tx_obj, "secondary"
                except Exception as secondary_err:
                    logger.error(
                        "Secondary TRON provider also failed during failover for %s: %s",
                        tx_hash,
                        secondary_err,
                    )
                    raise
            raise

    async def lookup_transaction(self, tx_hash: str) -> TransactionLookupResult:
        """Check if transaction exists on TRON with bounded timeout."""
        if not self.validate_tx_format(tx_hash):
            return TransactionLookupResult(
                network=SupportedNetwork.TRON,
                outcome=LookupOutcome.INVALID_FORMAT,
                tx_hash=tx_hash,
                detail="Transaction hash does not match 32-byte hex format",
            )

        clean_tx = self.normalize_tx_hash(tx_hash)
        if not self.is_enabled:
            return TransactionLookupResult(
                network=SupportedNetwork.TRON,
                outcome=LookupOutcome.UNAVAILABLE,
                tx_hash=clean_tx,
                detail="TRON adapter is disabled via configuration",
            )

        try:
            # Query transaction info (receipt) with resilient fallback
            info = await self._resilient_api_call(
                "/wallet/gettransactioninfobyid",
                {"value": clean_tx},
            )
            if info and ("id" in info or "blockNumber" in info):
                blk = info.get("blockNumber")
                return TransactionLookupResult(
                    network=SupportedNetwork.TRON,
                    outcome=LookupOutcome.FOUND,
                    tx_hash=clean_tx,
                    block_number=blk if isinstance(blk, int) else None,
                )

            # Check transaction body if receipt not yet generated
            tx_obj = await self._resilient_api_call(
                "/wallet/gettransactionbyid",
                {"value": clean_tx},
            )
            if tx_obj and "txID" in tx_obj:
                return TransactionLookupResult(
                    network=SupportedNetwork.TRON,
                    outcome=LookupOutcome.FOUND,
                    tx_hash=clean_tx,
                    block_number=None,
                    detail="Transaction in mempool/unconfirmed block",
                )

            return TransactionLookupResult(
                network=SupportedNetwork.TRON,
                outcome=LookupOutcome.NOT_FOUND,
                tx_hash=clean_tx,
            )
        except Exception as err:
            logger.warning("TRON transaction lookup error for %s: %s", clean_tx, err)
            return TransactionLookupResult(
                network=SupportedNetwork.TRON,
                outcome=LookupOutcome.UNAVAILABLE,
                tx_hash=clean_tx,
                detail=str(err),
            )

    @staticmethod
    def _normalize_tron_log_address(raw_addr: Any) -> str:
        """Normalize TRON log emitter hex address (strip 0x, ensure 41 prefix on 20-byte hex)."""
        addr = str(raw_addr or "").strip().lower().removeprefix("0x")
        if len(addr) == 40:
            return "41" + addr
        return addr

    def _decode_tron_transfers(
        self, info: dict[str, Any]
    ) -> tuple[list[DecodedTransfer], int, int]:
        """Decode TRC-20 Transfer logs from TRON transaction info.

        Returns:
            (eligible_transfers, unapproved_transfers_count, zero_count)
        """
        raw_logs_field = info.get("log")
        raw_logs = raw_logs_field if isinstance(raw_logs_field, list) else []
        clean_tx = str(info.get("id", ""))
        raw_blk = info.get("blockNumber", 0)
        tx_block_num = raw_blk if isinstance(raw_blk, int) and not isinstance(raw_blk, bool) else 0

        canonical_contract_hex = TRON_USDT_CONTRACT_HEX.lower()
        t0_hex = TRON_TRANSFER_TOPIC0_HEX.lower()

        eligible_transfers: list[DecodedTransfer] = []
        unapproved_transfers_count = 0
        zero_count = 0

        for idx, log_item in enumerate(raw_logs):
            if not isinstance(log_item, dict):
                continue
            emitter_hex = self._normalize_tron_log_address(log_item.get("address", ""))

            topics = log_item.get("topics") or []
            data_hex = str(log_item.get("data", ""))

            if topics:
                top0 = str(topics[0]).strip().lower().removeprefix("0x")
                if top0 == t0_hex:
                    if emitter_hex != canonical_contract_hex:
                        unapproved_transfers_count += 1
                        continue

                    if len(topics) >= 3:
                        sender_raw = str(topics[1]).strip().removeprefix("0x")[-40:]
                        receiver_raw = str(topics[2]).strip().removeprefix("0x")[-40:]
                        clean_data = data_hex.strip().removeprefix("0x")

                        try:
                            sender_b58 = tron_hex_to_base58("41" + sender_raw)
                            receiver_b58 = tron_hex_to_base58("41" + receiver_raw)
                            raw_val = int(clean_data, 16) if clean_data else 0
                        except ValueError as err:
                            logger.warning(
                                "Skipping malformed TRC-20 Transfer log #%d in %s: %s",
                                idx,
                                clean_tx,
                                err,
                            )
                            continue

                        if raw_val == 0:
                            zero_count += 1
                            continue

                        amount_dec = Decimal(raw_val) / Decimal(10**TRON_USDT_DECIMALS)

                        decoded = DecodedTransfer(
                            contract_address=TRON_USDT_CONTRACT_B58,
                            from_address=sender_b58,
                            to_address=receiver_b58,
                            raw_amount=raw_val,
                            amount_usdt=amount_dec,
                            log_index=idx,
                            transaction_hash=clean_tx,
                            block_number=tx_block_num,
                            block_hash="",
                        )
                        eligible_transfers.append(decoded)

        return eligible_transfers, unapproved_transfers_count, zero_count

    @classmethod
    def _compare_tron_logs(cls, logs_a: list[dict[str, Any]], logs_b: list[dict[str, Any]]) -> bool:
        """Verify contract, topic, and data equivalence between TRON provider transaction logs."""
        if len(logs_a) != len(logs_b):
            return False
        for la, lb in zip(logs_a, logs_b, strict=True):
            if cls._normalize_tron_log_address(
                la.get("address", "")
            ) != cls._normalize_tron_log_address(lb.get("address", "")):
                return False
            topics_a = [str(t).strip().lower().removeprefix("0x") for t in (la.get("topics") or [])]
            topics_b = [str(t).strip().lower().removeprefix("0x") for t in (lb.get("topics") or [])]
            if topics_a != topics_b:
                return False
            data_a = str(la.get("data", "")).strip().lower().removeprefix("0x")
            data_b = str(lb.get("data", "")).strip().lower().removeprefix("0x")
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
        """Execute full on-chain verification, log decoding, and solidified state assessment."""
        clean_tx = self.normalize_tx_hash(tx_hash)
        norm_expected_receiver: str | None = None
        if expected_receiver:
            norm_expected_receiver = self.normalize_address(expected_receiver)

        exp_amount_dec: Decimal | None = None
        if expected_amount_usdt is not None:
            exp_amount_dec = (
                expected_amount_usdt
                if isinstance(expected_amount_usdt, Decimal)
                else Decimal(str(expected_amount_usdt))
            )

        try:
            info, tx_obj, initial_source = await self._fetch_initial_transaction_resilient(clean_tx)
        except Exception as err:
            err_dict = {"error": f"Failed querying TRON API via bounded resilience: {err}"}
            v_res = VerificationResult(
                decision_status=DecisionStatus.UNVERIFIABLE,
                reason_code=ReasonCode.RPC_UNAVAILABLE,
                chain_id=TRON_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=False,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.UNVERIFIABLE,
                provider_evidence=err_dict,
                evidence_digest=generate_evidence_digest(err_dict),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        # Check if transaction exists at all
        if not info or ("id" not in info and "blockNumber" not in info):
            if not tx_obj or "txID" not in tx_obj:
                err_dict = {"error": f"Transaction {clean_tx} not found on TRON"}
                v_res = VerificationResult(
                    decision_status=DecisionStatus.NO_MATCH,
                    reason_code=ReasonCode.TRANSACTION_NOT_FOUND,
                    chain_id=TRON_CHAIN_ID,
                    transaction_hash=clean_tx,
                    rpc_agreement=True,
                )
                f_evi = FinalizedEvidence(
                    verification_status=FinalityStatus.NOT_MATCHED,
                    provider_evidence=err_dict,
                    evidence_digest=generate_evidence_digest(err_dict),
                )
                return FinalizedVerificationResult(
                    verification_result=v_res,
                    finality_evidence=f_evi,
                )

        tx_block_num = info.get("blockNumber")
        if not isinstance(tx_block_num, int) or isinstance(tx_block_num, bool):
            # Transaction is in broadcast/pending mempool state
            v_res = VerificationResult(
                decision_status=DecisionStatus.PENDING,
                reason_code=ReasonCode.AWAITING_FINALITY,
                chain_id=TRON_CHAIN_ID,
                transaction_hash=clean_tx,
                rpc_agreement=True,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.AWAITING_FINALITY,
                provider_evidence={"status": "pending_mempool"},
                evidence_digest=generate_evidence_digest({"status": "pending_mempool"}),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        raw_receipt = info.get("receipt")
        receipt = raw_receipt if isinstance(raw_receipt, dict) else {}
        receipt_result = receipt.get("result", "SUCCESS")  # TRON omits result when SUCCESS
        contract_ret = ""
        ret_list = tx_obj.get("ret") if isinstance(tx_obj, dict) else None
        if isinstance(ret_list, list) and len(ret_list) > 0 and isinstance(ret_list[0], dict):
            contract_ret = ret_list[0].get("contractRet", "SUCCESS")

        is_execution_success = (receipt_result == "SUCCESS") and (contract_ret in ("SUCCESS", ""))

        if not is_execution_success:
            v_res = VerificationResult(
                decision_status=DecisionStatus.FAILED_TRANSACTION,
                reason_code=ReasonCode.TRANSACTION_FAILED_ON_CHAIN,
                chain_id=TRON_CHAIN_ID,
                transaction_hash=clean_tx,
                transaction_status=0,
                block_number=tx_block_num,
                rpc_agreement=True,
            )
            f_evi = FinalizedEvidence(
                verification_status=FinalityStatus.NOT_MATCHED,
                provider_evidence={"receipt_result": receipt_result, "contract_ret": contract_ret},
                evidence_digest=generate_evidence_digest({"status": "failed"}),
            )
            return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

        all_usdt_transfers, unapproved_transfers_count, zero_count = self._decode_tron_transfers(
            info
        )
        matching_transfers: list[DecodedTransfer] = []

        for decoded in all_usdt_transfers:
            matches_receiver = (
                norm_expected_receiver is None or decoded.to_address == norm_expected_receiver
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
                t.to_address != norm_expected_receiver for t in all_usdt_transfers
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

        # Solidified state verification: confirmed by >= 19 Super Representatives on Solidity node
        solidified_info: dict[str, Any] | None = None
        solidified_head: dict[str, Any] | None = None
        fullnode_head: dict[str, Any] | None = None

        try:
            solidified_info, solidified_head, fullnode_head = await asyncio.gather(
                self._resilient_api_call(
                    "/walletsolidity/gettransactioninfobyid",
                    {"value": clean_tx},
                ),
                self._resilient_api_call(
                    "/walletsolidity/getnowblock",
                ),
                self._resilient_api_call(
                    "/wallet/getnowblock",
                ),
            )
        except Exception as err:
            logger.warning("Failed querying TRON solidity node headers: %s", err)

        head_header = fullnode_head.get("block_header") if isinstance(fullnode_head, dict) else None
        head_raw = head_header.get("raw_data") if isinstance(head_header, dict) else None
        head_num = head_raw.get("number") if isinstance(head_raw, dict) else None

        sol_header = (
            solidified_head.get("block_header") if isinstance(solidified_head, dict) else None
        )
        sol_raw = sol_header.get("raw_data") if isinstance(sol_header, dict) else None
        solidified_num = sol_raw.get("number") if isinstance(sol_raw, dict) else None

        if (
            not isinstance(head_num, int)
            or isinstance(head_num, bool)
            or head_num <= 0
            or not isinstance(solidified_num, int)
            or isinstance(solidified_num, bool)
            or solidified_num <= 0
        ):
            f_status = FinalityStatus.UNVERIFIABLE
            confs = 0
            solidified_num = None
            solidified_hash = None
        else:
            solidified_hash = str(solidified_head.get("blockID", ""))

            confs = max(0, head_num - tx_block_num + 1)

            # Verified presence in Solidity node
            is_in_solidity = bool(
                solidified_info and ("id" in solidified_info or "blockNumber" in solidified_info)
            )

            if is_in_solidity and (tx_block_num <= solidified_num):
                f_status = FinalityStatus.FINALIZED
            else:
                f_status = FinalityStatus.AWAITING_FINALITY

        # Independent dual-provider consensus check:
        # Zero-trust requirement: An independent, distinct secondary provider must be configured, available,
        # and agree on blockNumber, execution result, and event logs.
        # If missing, identical to primary, unavailable, or mismatched, fail closed (never allow GENUINE from one provider alone).
        consensus_failure_reason: ReasonCode | None = None
        norm_prim = self._primary_url.strip().rstrip("/").lower()
        norm_sec = self._secondary_url.strip().rstrip("/").lower()
        is_independent_secondary = bool(
            self._secondary_url and self._client_secondary and (norm_sec != norm_prim)
        )

        if not is_independent_secondary:
            logger.warning(
                "Independent secondary TRON provider is missing or identical to primary; failing closed for %s",
                clean_tx,
            )
            rpc_agreement = False
            consensus_failure_reason = ReasonCode.RPC_UNAVAILABLE
        else:
            # Independent provider is whichever provider did NOT serve the initial transaction data
            if initial_source == "primary":
                consensus_client = self._client_secondary
                consensus_url = self._secondary_url
                consensus_executor = self._executor_secondary
            else:
                consensus_client = self._client_primary
                consensus_url = self._primary_url
                consensus_executor = self._executor_primary

            try:
                if consensus_executor:
                    sec_info = await consensus_executor.execute(
                        lambda: self._api_call(
                            consensus_client,
                            consensus_url,
                            "/walletsolidity/gettransactioninfobyid",
                            {"value": clean_tx},
                        )
                    )
                else:
                    sec_info = await self._api_call(
                        consensus_client,
                        consensus_url,
                        "/walletsolidity/gettransactioninfobyid",
                        {"value": clean_tx},
                    )
                if not sec_info or ("id" not in sec_info and "blockNumber" not in sec_info):
                    logger.warning(
                        "Consensus TRON provider (%s) missing transaction %s",
                        sanitize_rpc_url(consensus_url),
                        clean_tx,
                    )
                    rpc_agreement = False
                    consensus_failure_reason = ReasonCode.RPC_UNAVAILABLE
                else:
                    sec_blk = sec_info.get("blockNumber")
                    raw_sec_receipt = sec_info.get("receipt")
                    sec_receipt = raw_sec_receipt if isinstance(raw_sec_receipt, dict) else {}
                    sec_receipt_res = sec_receipt.get("result", "SUCCESS")
                    raw_sec_logs = sec_info.get("log")
                    sec_logs = raw_sec_logs if isinstance(raw_sec_logs, list) else []
                    raw_prim_logs = info.get("log")
                    prim_logs = raw_prim_logs if isinstance(raw_prim_logs, list) else []
                    if (
                        sec_blk != tx_block_num
                        or sec_receipt_res != receipt_result
                        or not self._compare_tron_logs(prim_logs, sec_logs)
                    ):
                        logger.warning(
                            "TRON provider consensus mismatch for %s: "
                            "block(%s vs %s), result(%s vs %s)",
                            clean_tx,
                            tx_block_num,
                            sec_blk,
                            receipt_result,
                            sec_receipt_res,
                        )
                        rpc_agreement = False
                        consensus_failure_reason = ReasonCode.RPC_CONFLICT
                    else:
                        rpc_agreement = True
            except Exception as err:
                logger.warning(
                    "Consensus TRON provider (%s) verification check failed: %s",
                    sanitize_rpc_url(consensus_url),
                    err,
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
            "network": "tron",
            "chain_id": TRON_CHAIN_ID,
            "tx_hash": clean_tx,
            "block_number": tx_block_num,
            "solidified_block_number": solidified_num,
            "confirmations": confs,
            "finality_status": str(f_status),
            "algorithm": TRON_FINALITY_ALGORITHM_VERSION,
            "initial_source": initial_source,
            "consensus_agreement": rpc_agreement,
            "consensus_failure_reason": str(consensus_failure_reason)
            if consensus_failure_reason
            else None,
        }

        fallback_sender = None
        fallback_receiver = None
        if tx_obj and isinstance(tx_obj, dict):
            raw_data = tx_obj.get("raw_data")
            contract_list = raw_data.get("contract") if isinstance(raw_data, dict) else None
            if (
                isinstance(contract_list, list)
                and len(contract_list) > 0
                and isinstance(contract_list[0], dict)
            ):
                param = contract_list[0].get("parameter")
                val_dict = param.get("value") if isinstance(param, dict) else None
                if isinstance(val_dict, dict):
                    raw_owner = val_dict.get("owner_address")
                    raw_to = val_dict.get("to_address") or val_dict.get("contract_address")
                    if raw_owner and isinstance(raw_owner, str):
                        if raw_owner.startswith("T"):
                            fallback_sender = raw_owner
                        else:
                            try:
                                fallback_sender = tron_hex_to_base58(raw_owner)
                            except ValueError:
                                fallback_sender = None
                    if raw_to and isinstance(raw_to, str):
                        if raw_to.startswith("T"):
                            fallback_receiver = raw_to
                        else:
                            try:
                                fallback_receiver = tron_hex_to_base58(raw_to)
                            except ValueError:
                                fallback_receiver = None

        v_res = VerificationResult(
            decision_status=d_status,
            reason_code=r_code,
            chain_id=TRON_CHAIN_ID,
            transaction_hash=clean_tx,
            transaction_status=1 if is_execution_success else 0,
            block_number=tx_block_num,
            approved_token_contract=TRON_USDT_CONTRACT_B58,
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
            finalized_block_number=solidified_num,
            finalized_block_hash=solidified_hash,
            confirmations=confs,
            required_confirmations=self.settings.TRON_CONFIRMATION_BLOCKS_REQUIRED,
            verification_algorithm_version=TRON_FINALITY_ALGORITHM_VERSION,
            provider_evidence=evidence_payload,
            evidence_digest=generate_evidence_digest(evidence_payload),
        )

        return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evi)

    async def get_balance(self, wallet_address: str) -> BalanceResult:
        """Query TRC-20 Tether USD₮ balance of a TRON wallet address."""
        now = datetime.now(UTC)
        norm_b58 = self.normalize_address(wallet_address)
        hex_addr = tron_base58_to_hex(norm_b58)
        clean_20 = hex_addr[2:] if hex_addr.startswith("41") else hex_addr
        param_64 = clean_20.zfill(64)

        try:
            payload = {
                "owner_address": hex_addr,
                "contract_address": TRON_USDT_CONTRACT_HEX,
                "function_selector": BALANCE_OF_SELECTOR,
                "parameter": param_64,
                "visible": False,
            }
            res_data = await self._resilient_api_call(
                "/wallet/triggerconstantcontract",
                payload,
            )
            constant_res = res_data.get("constant_result", [])
            raw_int = int(constant_res[0], 16) if constant_res else 0
            amount_dec = Decimal(raw_int) / Decimal(10**TRON_USDT_DECIMALS)

            # Query current head block for evidence
            now_blk = await self._resilient_api_call(
                "/wallet/getnowblock",
            )
            blk_num = now_blk.get("block_header", {}).get("raw_data", {}).get("number")

            return BalanceResult(
                status="CONSISTENT",
                wallet_address=norm_b58,
                token_contract=TRON_USDT_CONTRACT_B58,
                network=SupportedNetwork.TRON,
                balance_usdt=amount_dec,
                raw_amount=raw_int,
                block_number=blk_num if isinstance(blk_num, int) else None,
                observed_at=now,
                detail="Verified on TRON Mainnet",
            )
        except Exception as err:
            logger.warning("TRON balance query error for %s: %s", norm_b58, err)
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_b58,
                token_contract=TRON_USDT_CONTRACT_B58,
                network=SupportedNetwork.TRON,
                observed_at=now,
                detail=f"TRON RPC error: {err}",
            )

    async def health_check(self) -> ProviderCheckResult:
        """Check availability and response time of primary TRON API."""
        start = time.monotonic()
        safe_endpoint = sanitize_rpc_url(self._primary_url)
        try:
            res = await self._api_call(
                self._client_primary,
                self._primary_url,
                "/wallet/getnowblock",
            )
            latency = (time.monotonic() - start) * 1000
            blk_header = res.get("block_header") if isinstance(res, dict) else None
            blk_raw = blk_header.get("raw_data") if isinstance(blk_header, dict) else None
            blk = blk_raw.get("number", 0) if isinstance(blk_raw, dict) else 0
            return ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                health_state=ProviderHealthState.HEALTHY,
                endpoint=safe_endpoint,
                block_height=blk,
                latency_ms=round(latency, 2),
            )
        except Exception as err:
            latency = (time.monotonic() - start) * 1000
            return ProviderCheckResult(
                provider_id=ProviderId.PRIMARY,
                health_state=ProviderHealthState.UNAVAILABLE,
                endpoint=safe_endpoint,
                latency_ms=round(latency, 2),
                error_code=str(err),
            )
