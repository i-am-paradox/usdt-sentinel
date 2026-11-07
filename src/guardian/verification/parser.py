"""Strict parsing and validation of transaction hashes, BscScan URLs, and token amounts."""

import re
from decimal import Decimal
from enum import StrEnum
from typing import Final
from urllib.parse import urlsplit

from web3 import Web3

from guardian.domain.constants import USDT_DECIMALS
from guardian.domain.networks import is_valid_tron_address

HEX_TX_HASH_REGEX: Final[re.Pattern[str]] = re.compile(r"^0x[0-9a-fA-F]{64}$")
RAW_TX_HASH_REGEX: Final[re.Pattern[str]] = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})$")
BSCSCAN_PATH_REGEX: Final[re.Pattern[str]] = re.compile(r"^/tx/(0x[0-9a-fA-F]{64})/?$")
ALLOWED_BSCSCAN_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "bscscan.com",
        "www.bscscan.com",
    }
)
ALLOWED_EXPLORER_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "bscscan.com",
        "www.bscscan.com",
        "etherscan.io",
        "www.etherscan.io",
        "tronscan.org",
        "www.tronscan.org",
    }
)
HEX_ADDRESS_REGEX: Final[re.Pattern[str]] = re.compile(r"^0x[0-9a-fA-F]{40}$")
RAW_ADDRESS_REGEX: Final[re.Pattern[str]] = re.compile(r"^(?:0x)?([0-9a-fA-F]{40})$")


class InputType(StrEnum):
    """Classification of user verification query."""

    TRANSACTION_HASH = "TRANSACTION_HASH"
    WALLET_ADDRESS = "WALLET_ADDRESS"
    INVALID = "INVALID"


class VerificationInputError(ValueError):
    """Raised when an input hash, address, or parameter fails strict validation."""


def classify_and_parse_input(raw_input: str) -> tuple[InputType, str]:
    """Automatically distinguish transaction hashes from wallet addresses using strict validation.

    Accepts:
    - Raw 64-hex transaction hash (with or without 0x prefix, case-insensitive)
    - Raw 40-hex EVM wallet address (with or without 0x prefix, case-insensitive)
    - Base58Check TRON wallet address (starting with T, 34 chars)
    - Block explorer transaction URLs (BscScan, Etherscan, Tronscan)

    Returns:
    - (InputType.TRANSACTION_HASH, normalized_0x_tx_hash)
    - (InputType.WALLET_ADDRESS, validated_address)

    Raises VerificationInputError if input is malformed or ambiguous.
    """
    if not raw_input or not isinstance(raw_input, str):
        raise VerificationInputError("Input must be a non-empty string.")

    cleaned = raw_input.strip()
    if len(cleaned) > 256:
        raise VerificationInputError("Input exceeds maximum permitted length (256 characters).")

    if cleaned.lower().startswith(("http://", "https://")) or any(
        host in cleaned.lower() for host in ("bscscan.com", "etherscan.io", "tronscan.org")
    ):
        tx = parse_tx_hash(cleaned, allow_multi_chain=True)
        return InputType.TRANSACTION_HASH, tx

    if is_valid_tron_address(cleaned):
        return InputType.WALLET_ADDRESS, cleaned

    tx_match = RAW_TX_HASH_REGEX.match(cleaned)
    if tx_match:
        return InputType.TRANSACTION_HASH, f"0x{tx_match.group(1).lower()}"

    addr_match = RAW_ADDRESS_REGEX.match(cleaned)
    if addr_match:
        addr = parse_receiver_address(cleaned)
        return InputType.WALLET_ADDRESS, addr

    hex_only = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    if all(c in "0123456789abcdefABCDEF" for c in hex_only):
        hex_len = len(hex_only)
        raise VerificationInputError(
            f"Ambiguous hexadecimal input length ({hex_len} characters). "
            "A transaction hash requires 64 hex characters (32 bytes), "
            "while an EVM wallet address requires 40 hex characters (20 bytes)."
        )

    raise VerificationInputError(
        "Invalid input format. Must be a 64-hex transaction hash (TXID) "
        "or a supported wallet address (EVM or TRON)."
    )


def parse_tx_hash(input_value: str, allow_multi_chain: bool = False) -> str:
    """Strictly parse and validate a transaction hash from hex string or block explorer URL.

    Security Rules:
    - Pure local parsing: NEVER performs HTTP requests to avoid SSRF vulnerabilities.
    - Rejects malformed hashes and unsupported block explorer domains.
    - Limits input string length to avoid memory exhaustion attacks.
    """
    if not input_value or not isinstance(input_value, str):
        raise VerificationInputError("Transaction hash or BscScan URL must be a non-empty string.")

    cleaned = input_value.strip()
    if len(cleaned) > 256:
        raise VerificationInputError(
            "Transaction input exceeds maximum permitted length (256 chars)."
        )

    # If the input looks like a URL (contains scheme or host slashes)
    if cleaned.lower().startswith(("http://", "https://")) or any(
        host in cleaned.lower() for host in ("bscscan.com", "etherscan.io", "tronscan.org")
    ):
        try:
            # Ensure URL has scheme for urlsplit if missing
            url_to_parse = cleaned if "://" in cleaned else f"https://{cleaned}"
            parts = urlsplit(url_to_parse)
        except Exception as err:
            raise VerificationInputError(f"Malformed URL: {err}") from err

        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise VerificationInputError(
                f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are permitted."
            )

        hostname = (parts.hostname or "").lower()
        allowed_hosts = ALLOWED_EXPLORER_HOSTS if allow_multi_chain else ALLOWED_BSCSCAN_HOSTS
        if hostname not in allowed_hosts:
            if not allow_multi_chain:
                raise VerificationInputError(
                    f"Unsupported explorer domain '{hostname}'. "
                    "Only official bscscan.com URLs allowed."
                )
            raise VerificationInputError(
                f"Unsupported explorer domain '{hostname}'. "
                "Only official bscscan.com, etherscan.io, and tronscan.org URLs allowed."
            )

        query_str = f"?{parts.query}" if parts.query else ""
        fragment_str = f"#{parts.fragment}" if parts.fragment else ""
        full_url_target = f"{parts.path}{query_str}{fragment_str}"

        if not allow_multi_chain:
            url_match = BSCSCAN_PATH_REGEX.match(parts.path)
            if not url_match:
                raise VerificationInputError(
                    f"Invalid BscScan transaction URL path '{parts.path}'. "
                    "Expected '/tx/0x<64-hex>'."
                )
            return url_match.group(1).lower()

        url_match = re.search(r"(?:/tx/|/transaction/)(?:0x)?([0-9a-fA-F]{64})", full_url_target)
        if not url_match:
            raise VerificationInputError(
                f"Invalid transaction URL path '{parts.path}'. "
                "Expected '/tx/0x<64-hex>' or '/transaction/<64-hex>'."
            )

        return f"0x{url_match.group(1).lower()}"

    # Direct transaction hash
    if not allow_multi_chain:
        if not HEX_TX_HASH_REGEX.match(cleaned):
            raise VerificationInputError(
                "Invalid transaction hash format. Must be 66 characters starting with '0x'."
            )
        return cleaned.lower()

    raw_match = RAW_TX_HASH_REGEX.match(cleaned)
    if not raw_match:
        raise VerificationInputError(
            "Invalid transaction hash format. Must be 64 hexadecimal characters (with optional 0x)."
        )

    return f"0x{raw_match.group(1).lower()}"


def parse_receiver_address(address_str: str) -> str:
    """Validate and normalize an EVM or TRON receiving wallet address."""
    if not address_str or not isinstance(address_str, str):
        raise VerificationInputError("Receiver address must be a non-empty string.")

    cleaned = address_str.strip()
    if is_valid_tron_address(cleaned):
        return cleaned

    addr_match = RAW_ADDRESS_REGEX.match(cleaned)
    if not addr_match:
        raise VerificationInputError(
            "Invalid address format. Must be 40 hex characters or valid TRON address."
        )

    norm_addr = f"0x{addr_match.group(1)}"
    if not Web3.is_address(norm_addr):
        raise VerificationInputError("Provided address fails EVM checksum / structure validation.")

    return Web3.to_checksum_address(norm_addr)


def usdt_to_base_units(amount: Decimal | str | int, decimals: int = USDT_DECIMALS) -> int:
    """Convert human-readable USDT into integer base units with specified decimals (default 18).

    Crucial:
    - Never uses Python float to prevent precision and rounding errors.
    - Validates that no fractional base units exist.
    """
    if isinstance(amount, float):
        raise TypeError("Float prohibited for financial calculations. Use Decimal, str, or int.")

    try:
        dec = Decimal(str(amount))
    except Exception as err:
        raise VerificationInputError(
            f"Cannot parse USDT amount '{amount}' into Decimal: {err}"
        ) from err

    if dec < Decimal(0):
        raise VerificationInputError(f"USDT amount cannot be negative: {dec}")

    multiplier = Decimal(10) ** decimals
    base_val = dec * multiplier

    if base_val % Decimal(1) != Decimal(0):
        raise VerificationInputError(
            f"USDT amount '{amount}' exceeds supported {decimals} decimal places."
        )

    return int(base_val)


def base_units_to_usdt(base_units: int, decimals: int = USDT_DECIMALS) -> Decimal:
    """Convert raw integer base units into exact Decimal USDT representation."""
    if not isinstance(base_units, int):
        raise TypeError("base_units must be an integer.")
    if base_units < 0:
        raise ValueError("base_units cannot be negative.")

    divisor = Decimal(10) ** decimals
    return Decimal(base_units) / divisor
