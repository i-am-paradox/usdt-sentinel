"""Multi-chain domain definitions, canonical token contracts, and address utilities.

Supported Networks:
1. BNB Smart Chain (BSC): Chain ID 56, Binance-Peg BSC-USD (18 decimals)
2. Ethereum Mainnet: Chain ID 1, Tether USD₮ ERC-20 (6 decimals)
3. TRON Mainnet: Chain ID 728126428, Tether USD₮ TRC-20 (6 decimals)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from web3 import Web3

# -----------------------------------------------------------------------------
# Base58 Alphabet & Constants for TRON
# -----------------------------------------------------------------------------
BASE58_ALPHABET: Final[str] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
TRON_ADDRESS_PREFIX_BYTE: Final[bytes] = b"\x41"


class SupportedNetwork(StrEnum):
    """Supported USDT blockchain networks."""

    BSC = "bsc"
    ETHEREUM = "ethereum"
    TRON = "tron"


# Canonical Chain IDs (EIP-155 compliant)
BSC_CHAIN_ID: Final[int] = 56
ETH_CHAIN_ID: Final[int] = 1
TRON_CHAIN_ID: Final[int] = 728126428  # Official TRON Mainnet EIP-155 Chain ID

# Canonical Token Contracts
BSC_USDT_CONTRACT: Final[str] = "0x55d398326f99059fF775485246999027B3197955"
ETH_USDT_CONTRACT: Final[str] = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
TRON_USDT_CONTRACT_B58: Final[str] = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
TRON_USDT_CONTRACT_HEX: Final[str] = "41a614f803b6fd780986a42c78ec9c7f77e6ded13c"

# Decimals
BSC_USDT_DECIMALS: Final[int] = 18
ETH_USDT_DECIMALS: Final[int] = 6
TRON_USDT_DECIMALS: Final[int] = 6

# Transfer Event Topics (keccak256("Transfer(address,address,uint256)"))
TRANSFER_EVENT_TOPIC0: Final[str] = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)
TRON_TRANSFER_TOPIC0_HEX: Final[str] = (
    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)


@dataclass(frozen=True)
class NetworkConfig:
    """Network specification and verification rules."""

    network_id: SupportedNetwork
    chain_id: int
    display_name: str
    token_name: str
    token_symbol: str
    token_contract: str
    token_contract_display: str
    decimals: int
    confirmation_blocks_required: int
    explorer_tx_url: str


NETWORK_CONFIGS: Final[dict[SupportedNetwork, NetworkConfig]] = {
    SupportedNetwork.BSC: NetworkConfig(
        network_id=SupportedNetwork.BSC,
        chain_id=BSC_CHAIN_ID,
        display_name="BNB Smart Chain",
        token_name="Binance-Peg BSC-USD",
        token_symbol="USDT",
        token_contract=BSC_USDT_CONTRACT,
        token_contract_display="0x55d3...7955",
        decimals=BSC_USDT_DECIMALS,
        confirmation_blocks_required=15,
        explorer_tx_url="https://bscscan.com/tx/",
    ),
    SupportedNetwork.ETHEREUM: NetworkConfig(
        network_id=SupportedNetwork.ETHEREUM,
        chain_id=ETH_CHAIN_ID,
        display_name="Ethereum (ERC-20)",
        token_name="Tether USD₮",
        token_symbol="USDT",
        token_contract=ETH_USDT_CONTRACT,
        token_contract_display="0xdAC1...1ec7",
        decimals=ETH_USDT_DECIMALS,
        confirmation_blocks_required=32,
        explorer_tx_url="https://etherscan.io/tx/",
    ),
    SupportedNetwork.TRON: NetworkConfig(
        network_id=SupportedNetwork.TRON,
        chain_id=TRON_CHAIN_ID,
        display_name="TRON (TRC-20)",
        token_name="Tether USD₮",
        token_symbol="USDT",
        token_contract=TRON_USDT_CONTRACT_B58,
        token_contract_display="TR7NHq...jLj6t",
        decimals=TRON_USDT_DECIMALS,
        confirmation_blocks_required=19,
        explorer_tx_url="https://tronscan.org/#/transaction/",
    ),
}


# -----------------------------------------------------------------------------
# TRON Base58Check Encoding & Decoding Utilities
# -----------------------------------------------------------------------------
def b58encode(b: bytes) -> str:
    """Encode bytes using the Bitcoin/TRON Base58 alphabet."""
    n = int.from_bytes(b, "big")
    res_chars: list[str] = []
    while n > 0:
        n, r = divmod(n, 58)
        res_chars.append(BASE58_ALPHABET[r])
    res = "".join(reversed(res_chars))
    pad = 0
    for byte in b:
        if byte == 0:
            pad += 1
        else:
            break
    return (BASE58_ALPHABET[0] * pad) + res


def b58decode(s: str) -> bytes:
    """Decode a Base58 string into bytes."""
    n = 0
    for char in s:
        idx = BASE58_ALPHABET.find(char)
        if idx < 0:
            msg = f"Invalid Base58 character '{char}' in string"
            raise ValueError(msg)
        n = n * 58 + idx
    res = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    pad = 0
    for char in s:
        if char == BASE58_ALPHABET[0]:
            pad += 1
        else:
            break
    return (b"\x00" * pad) + res


def tron_base58_to_hex(address: str) -> str:
    """Convert a 34-character TRON Base58 address (T...) to 42-character hex (41...)."""
    clean = address.strip()
    if not clean.startswith("T") or len(clean) != 34:
        msg = f"Invalid TRON address format (must start with 'T' and be 34 chars): {address}"
        raise ValueError(msg)

    raw = b58decode(clean)
    if len(raw) != 25:
        msg = f"Invalid TRON address byte length ({len(raw)} bytes, expected 25): {address}"
        raise ValueError(msg)

    data, checksum = raw[:-4], raw[-4:]
    h1 = hashlib.sha256(data).digest()
    h2 = hashlib.sha256(h1).digest()
    if h2[:4] != checksum:
        msg = f"Invalid TRON Base58Check checksum for address: {address}"
        raise ValueError(msg)

    if not data.startswith(TRON_ADDRESS_PREFIX_BYTE):
        msg = f"Invalid TRON address prefix byte (expected 0x41): {data.hex()}"
        raise ValueError(msg)

    return data.hex()


def tron_hex_to_base58(hex_addr: str) -> str:
    """Convert a 42-character hex address (41... or 0x...) to 34-character TRON Base58 address."""
    clean = hex_addr.strip().lower()
    if clean.startswith("0x"):
        clean = "41" + clean[2:]
    elif not clean.startswith("41"):
        clean = "41" + clean

    if len(clean) != 42:
        msg = f"Invalid TRON hex address length ({len(clean)} chars, expected 42): {hex_addr}"
        raise ValueError(msg)

    try:
        data = bytes.fromhex(clean)
    except ValueError as err:
        msg = f"Invalid hex string for TRON address: {hex_addr}"
        raise ValueError(msg) from err

    h1 = hashlib.sha256(data).digest()
    h2 = hashlib.sha256(h1).digest()
    return b58encode(data + h2[:4])


def is_valid_tron_address(address: str) -> bool:
    """Return True if string is a valid checksummed TRON Base58 address."""
    try:
        tron_base58_to_hex(address)
        return True
    except Exception:
        return False


def is_valid_evm_address(address: str) -> bool:
    """Return True if string is a valid EVM 42-char address (0x...)."""
    clean = address.strip()
    return Web3.is_address(clean)


def is_valid_tx_hash(tx_hash: str) -> bool:
    """Return True if string is a valid 32-byte (64 hex chars) transaction hash."""
    clean = tx_hash.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    return bool(re.fullmatch(r"[0-9a-f]{64}", clean))


def normalize_tx_hash(tx_hash: str, network: SupportedNetwork) -> str:
    """Normalize transaction hash with standard network conventions.

    EVM (BSC, Ethereum) uses '0x' prefix with lowercase hex.
    TRON natively uses 64-char lowercase hex without '0x' prefix.
    """
    clean = tx_hash.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if not bool(re.fullmatch(r"[0-9a-f]{64}", clean)):
        msg = f"Invalid transaction hash length/characters: {tx_hash}"
        raise ValueError(msg)

    if network in (SupportedNetwork.BSC, SupportedNetwork.ETHEREUM):
        return f"0x{clean}"
    # TRON standard
    return clean
