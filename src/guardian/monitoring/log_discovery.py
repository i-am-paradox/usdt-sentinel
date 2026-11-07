"""Dual-RPC log discovery engine with adaptive range batching and consensus verification."""

import asyncio
import logging
from typing import Any

from web3 import Web3

from guardian.blockchain.client import (
    BSCProviderClient,
    LogQueryLimitExceededError,
    LogQueryUnsupportedError,
)
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    TRANSFER_EVENT_TOPIC0,
)
from guardian.monitoring.exceptions import (
    DualRPCLogDisagreementError,
    MonitoringBlockedError,
    MonitoringDegradedError,
)
from guardian.monitoring.models import DiscoveredTransferLog

logger = logging.getLogger("guardian.monitoring.log_discovery")


def address_to_topic(addr: str) -> str:
    """Pad an EVM address to standard 32-byte zero-padded topic hex."""
    clean = addr.lower().removeprefix("0x")
    if len(clean) != 40:
        msg = f"Invalid EVM address length for topic encoding: '{addr}'"
        raise ValueError(msg)
    return "0x" + "0" * 24 + clean


class DualRPCLogDiscovery:
    """Queries and cross-verifies BEP-20 event logs across two independent RPC providers."""

    def __init__(
        self,
        provider_primary: BSCProviderClient,
        provider_secondary: BSCProviderClient,
        token_contract: str = APPROVED_USDT_CONTRACT,
        min_batch_size: int = 5,
    ) -> None:
        self.provider_primary = provider_primary
        self.provider_secondary = provider_secondary
        self.token_contract = Web3.to_checksum_address(token_contract)
        self.min_batch_size = min_batch_size

    async def _query_single_provider(
        self,
        provider: BSCProviderClient,
        wallet_address: str,
        from_block: int,
        to_block: int,
    ) -> list[dict[str, Any]]:
        """Query a single provider with adaptive range subdivision on limit exceeded errors."""
        topics = [
            TRANSFER_EVENT_TOPIC0,
            None,  # Any sender (topic1)
            address_to_topic(wallet_address),  # Indexed recipient (topic2)
        ]

        try:
            return await provider.get_logs(
                from_block=from_block,
                to_block=to_block,
                address=self.token_contract,
                topics=topics,
            )
        except LogQueryUnsupportedError as err:
            logger.error(
                "Provider %s does not support eth_getLogs: %s",
                provider.provider_id.value,
                err,
            )
            raise MonitoringBlockedError(
                f"Provider {provider.provider_id.value} does not support eth_getLogs: {err}"
            ) from err
        except LogQueryLimitExceededError as err:
            range_len = to_block - from_block + 1
            if range_len > self.min_batch_size:
                mid = from_block + (range_len // 2) - 1
                logger.warning(
                    "Log range limit exceeded on %s for [%d, %d] (len=%d). "
                    "Adaptively bisecting into [%d, %d] and [%d, %d].",
                    provider.provider_id.value,
                    from_block,
                    to_block,
                    range_len,
                    from_block,
                    mid,
                    mid + 1,
                    to_block,
                )
                left_logs = await self._query_single_provider(
                    provider, wallet_address, from_block, mid
                )
                right_logs = await self._query_single_provider(
                    provider, wallet_address, mid + 1, to_block
                )
                return left_logs + right_logs
            logger.error(
                "Provider %s log limit exceeded and range [%d, %d] cannot be split further (%d)",
                provider.provider_id.value,
                from_block,
                to_block,
                self.min_batch_size,
            )
            raise MonitoringDegradedError(
                f"Range limit exceeded on {provider.provider_id.value} at minimal batch: {err}"
            ) from err
        except Exception as err:
            logger.warning(
                "Query failed on %s for [%d, %d]: %s",
                provider.provider_id.value,
                from_block,
                to_block,
                err,
            )
            raise MonitoringDegradedError(
                f"Query failed on provider {provider.provider_id.value}: {err}"
            ) from err

    async def discover_logs(
        self,
        wallet_address: str,
        from_block: int,
        to_block: int,
    ) -> list[DiscoveredTransferLog]:
        """Query logs concurrently from both providers and enforce exact consensus agreement."""
        if from_block > to_block:
            msg = f"Invalid block range: from_block ({from_block}) > to_block ({to_block})"
            raise ValueError(msg)

        clean_wallet = Web3.to_checksum_address(wallet_address)

        # Query both providers concurrently
        gathered_results = await asyncio.gather(
            self._query_single_provider(self.provider_primary, clean_wallet, from_block, to_block),
            self._query_single_provider(
                self.provider_secondary, clean_wallet, from_block, to_block
            ),
            return_exceptions=True,
        )
        res_p1: list[dict[str, Any]] | BaseException = gathered_results[0]
        res_p2: list[dict[str, Any]] | BaseException = gathered_results[1]

        if isinstance(res_p1, MonitoringBlockedError):
            raise res_p1
        if isinstance(res_p2, MonitoringBlockedError):
            raise res_p2

        if isinstance(res_p1, BaseException) or isinstance(res_p2, BaseException):
            err_p1 = str(res_p1) if isinstance(res_p1, BaseException) else "OK"
            err_p2 = str(res_p2) if isinstance(res_p2, BaseException) else "OK"
            logger.warning("Dual-RPC query failure: primary=%s, secondary=%s", err_p1, err_p2)
            raise MonitoringDegradedError(
                f"Dual-RPC log query failed: primary={err_p1}, secondary={err_p2}"
            )

        logs_p1: list[dict[str, Any]] = res_p1
        logs_p2: list[dict[str, Any]] = res_p2

        # Verify exact agreement between both providers
        if len(logs_p1) != len(logs_p2):
            logger.error(
                "Dual-RPC log count mismatch for [%d, %d]: primary=%d, secondary=%d",
                from_block,
                to_block,
                len(logs_p1),
                len(logs_p2),
            )
            raise DualRPCLogDisagreementError(
                f"Provider log count mismatch: primary returned {len(logs_p1)}, "
                f"secondary returned {len(logs_p2)}"
            )

        # Index logs by (tx_hash, log_index)
        def _get_key(item: dict[str, Any]) -> tuple[str, int]:
            return (str(item.get("transactionHash", "")).lower(), int(item.get("logIndex", 0)))

        map_p1 = {_get_key(item): item for item in logs_p1}
        map_p2 = {_get_key(item): item for item in logs_p2}

        if set(map_p1.keys()) != set(map_p2.keys()):
            logger.error(
                "Dual-RPC log identity mismatch for [%d, %d]: primary_keys=%s, secondary_keys=%s",
                from_block,
                to_block,
                list(map_p1.keys()),
                list(map_p2.keys()),
            )
            raise DualRPCLogDisagreementError("Provider log identity keys mismatch")

        # Compare detailed contents of each log
        discovered: list[DiscoveredTransferLog] = []
        for key, log_a in map_p1.items():
            log_b = map_p2[key]
            hash_a = str(log_a.get("blockHash", "")).lower()
            hash_b = str(log_b.get("blockHash", "")).lower()
            data_a = str(log_a.get("data", "")).lower()
            data_b = str(log_b.get("data", "")).lower()
            if (
                log_a.get("blockNumber") != log_b.get("blockNumber")
                or hash_a != hash_b
                or data_a != data_b
                or log_a.get("topics") != log_b.get("topics")
            ):
                logger.error(
                    "Dual-RPC log content discrepancy for key %s: A=%s vs B=%s",
                    key,
                    log_a,
                    log_b,
                )
                raise DualRPCLogDisagreementError(
                    f"Provider log content mismatch for tx {key[0]} index {key[1]}"
                )

            # Extract fields for DiscoveredTransferLog
            topics = log_a.get("topics", [])
            if len(topics) < 3:
                continue

            topic1 = str(topics[1]).lower()
            topic2 = str(topics[2]).lower()
            if not (topic1.startswith("0x") and len(topic1) == 66 and topic1[2:26] == "0" * 24):
                continue
            if not (topic2.startswith("0x") and len(topic2) == 66 and topic2[2:26] == "0" * 24):
                continue

            from_addr_raw = f"0x{topic1[26:66]}"
            to_addr_raw = f"0x{topic2[26:66]}"
            if not (Web3.is_address(from_addr_raw) and Web3.is_address(to_addr_raw)):
                continue

            from_addr = Web3.to_checksum_address(from_addr_raw)
            to_addr = Web3.to_checksum_address(to_addr_raw)

            data_str = str(log_a.get("data", "0x")).lower()
            try:
                raw_amt = int(data_str, 16)
            except ValueError:
                continue

            if raw_amt <= 0:
                continue

            discovered.append(
                DiscoveredTransferLog(
                    tx_hash=str(log_a.get("transactionHash", "")).lower(),
                    log_index=int(log_a.get("logIndex", 0)),
                    block_number=int(log_a.get("blockNumber", 0)),
                    block_hash=str(log_a.get("blockHash", "")).lower(),
                    contract_address=self.token_contract,
                    from_address=from_addr,
                    to_address=to_addr,
                    raw_amount=raw_amt,
                )
            )

        # Sort discovered logs deterministically by block number then log index
        discovered.sort(key=lambda x: (x.block_number, x.log_index))
        return discovered
