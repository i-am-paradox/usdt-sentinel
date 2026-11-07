"""Payment and transaction verification engine for USDT Guardian Pro.

Provides deterministic, read-only verification of genuine Binance-Pegged USDT (BSC-USD)
transfers on BNB Smart Chain (BSC Mainnet) using dual-RPC consensus evidence.
"""

from guardian.verification.decoder import LogDecodingResult, decode_transfer_logs
from guardian.verification.finality import (
    FinalityEngine,
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
    generate_evidence_digest,
)
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationRequest,
    VerificationResult,
)
from guardian.verification.parser import (
    VerificationInputError,
    base_units_to_usdt,
    parse_receiver_address,
    parse_tx_hash,
    usdt_to_base_units,
)
from guardian.verification.service import TransactionVerificationEngine

__all__ = [
    "DecisionStatus",
    "DecodedTransfer",
    "FinalityEngine",
    "FinalityStatus",
    "FinalizedEvidence",
    "FinalizedVerificationResult",
    "LogDecodingResult",
    "ReasonCode",
    "TransactionVerificationEngine",
    "VerificationInputError",
    "VerificationRequest",
    "VerificationResult",
    "base_units_to_usdt",
    "decode_transfer_logs",
    "generate_evidence_digest",
    "parse_receiver_address",
    "parse_tx_hash",
    "usdt_to_base_units",
]
