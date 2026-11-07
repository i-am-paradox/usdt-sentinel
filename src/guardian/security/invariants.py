"""Security invariants and policy enforcement for USDT Guardian Pro.

Core Invariants:
1. Zero Private Keys:
   The application strictly operates as a watch-only monitor. It must NEVER
   request, accept, parse, store, or handle private keys, mnemonics, or seed phrases.

2. Cryptographic On-Chain Proof Only:
   - Screenshots, images, and chat receipts are untrusted user input and can NEVER be treated
     as proof of payment.
   - Token symbols (e.g., 'USDT') are arbitrary metadata and can NEVER be treated as proof of
     genuine currency; malicious actors can deploy scam tokens with identical symbols.
   - Verification must cryptographically validate the on-chain receipt from an RPC node,
     confirming the emitting contract matches `APPROVED_USDT_CONTRACT`, the chain ID matches
     56 (BSC Mainnet), the event is a genuine Transfer event, and the recipient
     matches `WATCH_RECEIVING_WALLET`.
"""

from typing import Any, Final

FORBIDDEN_SECRET_KEYWORDS: Final[tuple[str, ...]] = (
    "private_key",
    "privkey",
    "priv_key",
    "wallet_private_key",
    "mnemonic",
    "seed_phrase",
    "secret_phrase",
    "recovery_phrase",
)

ZERO_PRIVATE_KEY_POLICY: Final[str] = (
    "SECURITY POLICY: USDT Guardian Pro is strictly a watch-only service. "
    "Private keys, seed phrases, and wallet mnemonics are forbidden and never required."
)

ANTI_FRAUD_EVIDENCE_POLICY: Final[str] = (
    "ANTI-FRAUD POLICY: Screenshots, chat messages, and token symbols are not proof of payment. "
    "Only cryptographic on-chain transaction receipts and verified BEP-20 Transfer logs from "
    "approved contract on BSC Mainnet (Chain 56) are valid."
)


class SecurityInvariantError(ValueError):
    """Raised when a core security invariant of the system is violated."""


def assert_no_private_keys(payload: dict[str, Any]) -> None:
    """Validate that a configuration or input payload contains no private keys or seed phrases.

    Args:
        payload: Dictionary of configuration keys or input parameters.

    Raises:
        SecurityInvariantError: If any forbidden secret keyword is found.
    """
    for key in payload:
        key_lower = str(key).lower()
        for forbidden in FORBIDDEN_SECRET_KEYWORDS:
            if forbidden in key_lower:
                msg = f"Forbidden secret key '{key}' detected. {ZERO_PRIVATE_KEY_POLICY}"
                raise SecurityInvariantError(msg)
