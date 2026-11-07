"""Address poisoning attack detection and defensive heuristics.

Defensive Principles (Tsuchiya et al., 2025; Guan & Li, 2025):
1. Strict 20-byte comparison: Never authenticate or approve payment based on truncated addresses.
2. Lookalike detection: Flag candidate addresses sharing prefix/suffix with target address.
3. Dust and zero-value filtering: Identify lures in transaction feeds designed to trick users.
"""

from decimal import Decimal

from web3 import Web3

DUST_THRESHOLD_USDT = Decimal("0.001")


def check_address_lookalike(
    target_address: str,
    candidate_address: str,
    prefix_len: int = 4,
    suffix_len: int = 4,
) -> bool:
    """Detect if candidate_address shares prefix and suffix with target_address.

    Address poisoning attackers generate vanity addresses that match the victim's wallet
    at the beginning and end (e.g., 0x51c5...1eb4) to trick users into copying from history.
    """
    if not target_address or not candidate_address:
        return False

    t = target_address.lower().strip()
    c = candidate_address.lower().strip()
    if t == c:
        return False  # Identical address, not a lookalike

    # Strip 0x if present
    t_clean = t[2:] if t.startswith("0x") else t
    c_clean = c[2:] if c.startswith("0x") else c

    if len(t_clean) != 40 or len(c_clean) != 40:
        return False

    same_prefix = t_clean[:prefix_len] == c_clean[:prefix_len]
    same_suffix = t_clean[-suffix_len:] == c_clean[-suffix_len:]
    return same_prefix and same_suffix


def is_dust_or_zero_transfer(amount_usdt: Decimal | str | int) -> tuple[bool, str]:
    """Classify if transfer amount is a suspected poisoning lure (zero or dust value)."""
    try:
        amt = Decimal(str(amount_usdt))
    except Exception:
        return False, "UNKNOWN"

    if amt == Decimal(0):
        return True, "ZERO_VALUE_POISONING_LURE"
    if amt < DUST_THRESHOLD_USDT:
        return True, "DUST_POISONING_LURE"
    return False, "NORMAL_VALUE"


def get_address_poisoning_warning(
    expected_address: str | None,
    actual_address: str | None,
) -> str | None:
    """Generate suspicion warning if actual address matches expected prefix/suffix but differs."""
    if not expected_address or not actual_address:
        return None

    if check_address_lookalike(expected_address, actual_address):
        c_exp = Web3.to_checksum_address(expected_address)
        c_act = Web3.to_checksum_address(actual_address)
        return (
            "⚠️ SUSPICIOUS LOOKALIKE ADDRESS DETECTED (Address Poisoning Attack Pattern):\n"
            f"• Target Address:  <code>{c_exp}</code>\n"
            f"• Actual Receiver: <code>{c_act}</code>\n"
            "Notice: The actual address shares the same beginning and ending characters "
            "as your target wallet, but differs in the middle 32 hex characters! "
            "Never copy recipient addresses from unverified transfer feeds."
        )
    return None
