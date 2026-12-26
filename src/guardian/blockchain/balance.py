"""Dual-RPC consensus balance service for approved BSC USDT."""

import asyncio
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict
from web3 import Web3

from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.models import sanitize_error_message
from guardian.core.config import Settings, get_settings
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
)
from guardian.domain.networks import SupportedNetwork
from guardian.verification.parser import base_units_to_usdt, parse_receiver_address

logger = logging.getLogger("guardian.blockchain.balance")

# ERC-20 / BEP-20 balanceOf(address) selector: keccak256("balanceOf(address)")[:4]
BALANCE_OF_SELECTOR = "0x70a08231"


class BalanceResult(BaseModel):
    """Result of dual-RPC token balance query."""

    model_config = ConfigDict(frozen=True)

    status: str  # "CONSISTENT" | "UNVERIFIABLE"
    wallet_address: str
    token_contract: str
    network: SupportedNetwork | None = None
    balance_usdt: Decimal | None = None
    raw_amount: int | None = None
    block_number: int | None = None
    block_hash: str | None = None
    is_eip1898: bool = False
    observed_at: datetime
    detail: str = ""
    primary_raw: int | None = None
    secondary_raw: int | None = None


class BalanceService:
    """Read-only balance service querying BSC-USD token balance across dual RPCs."""

    def __init__(
        self,
        provider_primary: BSCProviderClient | Any | None = None,
        provider_secondary: BSCProviderClient | Any | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.provider_primary = provider_primary or BSCProviderClient(
            endpoint_url=self.settings.BSC_RPC_PRIMARY or self.settings.BSC_RPC_URL,
            timeout_seconds=self.settings.RPC_TIMEOUT_SECONDS,
            max_attempts=self.settings.RPC_MAX_ATTEMPTS,
        )
        self.provider_secondary = provider_secondary or BSCProviderClient(
            endpoint_url=self.settings.BSC_RPC_SECONDARY or self.settings.BSC_RPC_URL,
            timeout_seconds=self.settings.RPC_TIMEOUT_SECONDS,
            max_attempts=self.settings.RPC_MAX_ATTEMPTS,
        )

    def _encode_balance_of_calldata(self, address: str) -> str:
        """Encode ERC-20 balanceOf(address) call data."""
        clean_addr = address.lower()
        if clean_addr.startswith("0x"):
            clean_addr = clean_addr[2:]
        padded = clean_addr.zfill(64)
        return f"{BALANCE_OF_SELECTOR}{padded}"

    def _is_valid_block_number(self, value: Any) -> bool:
        """Return True when value is a non-boolean, non-negative integer block height."""
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0

    def _extract_block_hash(self, header: Any) -> str | None:
        """Normalize a block header hash from dict/Mapping/HexBytes/str representations."""
        if not isinstance(header, Mapping):
            return None
        raw_hash = header.get("hash")
        if raw_hash is None or isinstance(raw_hash, bool):
            return None
        if isinstance(raw_hash, (bytes, bytearray)) or hasattr(raw_hash, "hex"):
            hash_str = raw_hash.hex()
        elif isinstance(raw_hash, str):
            hash_str = raw_hash.strip()
        else:
            return None
        if not hash_str:
            return None
        if not hash_str.lower().startswith("0x"):
            hash_str = f"0x{hash_str}"
        normalized = hash_str.lower()
        if not re.fullmatch(r"0x[0-9a-f]{64}", normalized):
            return None
        return normalized

    def _parse_uint256(self, hex_data: Any) -> int:
        """Parse 32-byte unsigned hex or bytes eth_call response to non-negative integer."""
        if isinstance(hex_data, (bool, float)) or hex_data is None:
            raise ValueError(f"Invalid uint256 response type: {type(hex_data).__name__}")
        if isinstance(hex_data, (bytes, bytearray)):
            if len(hex_data) > 32:
                raise ValueError(f"uint256 byte payload exceeds 32 bytes: {len(hex_data)}")
            return int.from_bytes(hex_data, "big")
        if not isinstance(hex_data, str):
            raise ValueError(f"Invalid uint256 response type: {type(hex_data).__name__}")

        clean = hex_data.strip()
        if clean.startswith(("0x", "0X")):
            digits = clean[2:]
            if not digits:
                return 0
        else:
            digits = clean
            if not digits:
                return 0

        if len(digits) > 64 or not re.fullmatch(r"[0-9a-fA-F]+", digits):
            raise ValueError(f"Malformed uint256 hex payload: {hex_data!r}")
        return int(digits, 16)

    async def get_wallet_usdt_balance(
        self,
        wallet_address: str,
    ) -> BalanceResult:
        """Query and cross-verify USDT token balance across dual RPC providers at same block."""
        now = datetime.now(UTC)
        norm_wallet = parse_receiver_address(wallet_address)
        calldata = self._encode_balance_of_calldata(norm_wallet)
        contract = Web3.to_checksum_address(APPROVED_USDT_CONTRACT)

        try:
            block_a = await self.provider_primary.get_block_number()
            block_b = await self.provider_secondary.get_block_number()
        except Exception as err:
            safe_err = sanitize_error_message(err)
            logger.warning("Failed querying block numbers for balance check: %s", safe_err)
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_wallet,
                token_contract=contract,
                network=SupportedNetwork.BSC,
                observed_at=now,
                detail=f"RPC provider unavailable while establishing canonical block: {safe_err}",
            )

        if not self._is_valid_block_number(block_a) or not self._is_valid_block_number(block_b):
            logger.warning(
                "Invalid block numbers returned for balance check: primary=%r secondary=%r",
                block_a,
                block_b,
            )
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_wallet,
                token_contract=contract,
                network=SupportedNetwork.BSC,
                observed_at=now,
                detail="RPC provider returned invalid block number while establishing canonical block.",
            )

        canonical_block = min(block_a, block_b)
        canonical_block_hash: str | None = None
        is_eip1898 = False

        if hasattr(self.provider_primary, "get_block") and hasattr(
            self.provider_secondary, "get_block"
        ):
            try:
                hdr_a, hdr_b = await asyncio.gather(
                    self.provider_primary.get_block(canonical_block),
                    self.provider_secondary.get_block(canonical_block),
                )
                hash_a = self._extract_block_hash(hdr_a)
                hash_b = self._extract_block_hash(hdr_b)
                if not hash_a or not hash_b:
                    return BalanceResult(
                        status="UNVERIFIABLE",
                        wallet_address=norm_wallet,
                        token_contract=contract,
                        network=SupportedNetwork.BSC,
                        block_number=canonical_block,
                        observed_at=now,
                        detail="Incomplete block header evidence from one or both RPC providers.",
                    )
                if hash_a != hash_b:
                    logger.error(
                        "Block hash conflict at height %d: %s vs %s",
                        canonical_block,
                        hash_a,
                        hash_b,
                    )
                    return BalanceResult(
                        status="UNVERIFIABLE",
                        wallet_address=norm_wallet,
                        token_contract=contract,
                        network=SupportedNetwork.BSC,
                        block_number=canonical_block,
                        observed_at=now,
                        detail=(
                            f"Consensus failure: RPC providers returned conflicting block hashes "
                            f"at height {canonical_block} (reorg/fork detected)."
                        ),
                    )
                canonical_block_hash = hash_a
            except Exception as err:
                safe_err = sanitize_error_message(err)
                logger.warning("Could not fetch block headers for hash consensus: %s", safe_err)
                return BalanceResult(
                    status="UNVERIFIABLE",
                    wallet_address=norm_wallet,
                    token_contract=contract,
                    network=SupportedNetwork.BSC,
                    block_number=canonical_block,
                    observed_at=now,
                    detail=f"RPC provider error fetching block headers for consensus: {safe_err}",
                )

        try:
            if canonical_block_hash:
                try:
                    res_a_hex = await self.provider_primary.eth_call(
                        to_address=contract,
                        data=calldata,
                        block_identifier={"blockHash": canonical_block_hash},
                    )
                    res_b_hex = await self.provider_secondary.eth_call(
                        to_address=contract,
                        data=calldata,
                        block_identifier={"blockHash": canonical_block_hash},
                    )
                    is_eip1898 = True
                except Exception:
                    # EIP-1898 dict block identifier not supported by provider; fall back to
                    # integer height with pre/post block-hash validation.
                    res_a_hex = await self.provider_primary.eth_call(
                        to_address=contract,
                        data=calldata,
                        block_identifier=canonical_block,
                    )
                    res_b_hex = await self.provider_secondary.eth_call(
                        to_address=contract,
                        data=calldata,
                        block_identifier=canonical_block,
                    )
                    if hasattr(self.provider_primary, "get_block") and hasattr(
                        self.provider_secondary, "get_block"
                    ):
                        post_a, post_b = await asyncio.gather(
                            self.provider_primary.get_block(canonical_block),
                            self.provider_secondary.get_block(canonical_block),
                        )
                        post_hash_a = self._extract_block_hash(post_a)
                        post_hash_b = self._extract_block_hash(post_b)
                        if (
                            post_hash_a != canonical_block_hash
                            or post_hash_b != canonical_block_hash
                        ):
                            return BalanceResult(
                                status="UNVERIFIABLE",
                                wallet_address=norm_wallet,
                                token_contract=contract,
                                network=SupportedNetwork.BSC,
                                block_number=canonical_block,
                                observed_at=now,
                                detail="Reorganization detected during balance query fallback.",
                            )
            else:
                res_a_hex = await self.provider_primary.eth_call(
                    to_address=contract,
                    data=calldata,
                    block_identifier=canonical_block,
                )
                res_b_hex = await self.provider_secondary.eth_call(
                    to_address=contract,
                    data=calldata,
                    block_identifier=canonical_block,
                )

            raw_a = self._parse_uint256(res_a_hex)
            raw_b = self._parse_uint256(res_b_hex)
        except Exception as err:
            safe_err = sanitize_error_message(err)
            logger.warning("Failed querying balanceOf from providers: %s", safe_err)
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_wallet,
                token_contract=contract,
                network=SupportedNetwork.BSC,
                block_number=canonical_block,
                block_hash=canonical_block_hash,
                observed_at=now,
                detail=f"RPC provider error during balanceOf call: {safe_err}",
            )

        if raw_a != raw_b:
            logger.error(
                "RPC providers returned conflicting token balances at block %d: %d vs %d",
                canonical_block,
                raw_a,
                raw_b,
            )
            return BalanceResult(
                status="UNVERIFIABLE",
                wallet_address=norm_wallet,
                token_contract=contract,
                network=SupportedNetwork.BSC,
                block_number=canonical_block,
                block_hash=canonical_block_hash,
                observed_at=now,
                detail=(
                    f"Consensus failure: Primary reported {raw_a} base units, "
                    f"Secondary reported {raw_b} base units."
                ),
                primary_raw=raw_a,
                secondary_raw=raw_b,
            )

        balance_dec = base_units_to_usdt(raw_a)
        return BalanceResult(
            status="CONSISTENT",
            wallet_address=norm_wallet,
            token_contract=contract,
            network=SupportedNetwork.BSC,
            balance_usdt=balance_dec,
            raw_amount=raw_a,
            block_number=canonical_block,
            block_hash=canonical_block_hash,
            is_eip1898=is_eip1898,
            observed_at=now,
            detail="Dual-RPC consensus established on token balance.",
            primary_raw=raw_a,
            secondary_raw=raw_b,
        )
