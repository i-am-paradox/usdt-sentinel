"""Domain models, state enums, and structured payloads for transaction verification."""

from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from guardian.domain.constants import APPROVED_USDT_CONTRACT, BSC_MAINNET_CHAIN_ID


class DecisionStatus(StrEnum):
    """Deterministic verification decision states.

    Preliminary transfer matching states are evaluated independently from
    cryptographic block finality confirmation.
    """

    MATCH_AWAITING_FINALITY = "MATCH_AWAITING_FINALITY"
    PENDING = "PENDING"
    FAILED_TRANSACTION = "FAILED_TRANSACTION"
    NO_MATCH = "NO_MATCH"
    AMBIGUOUS = "AMBIGUOUS"
    UNVERIFIABLE = "UNVERIFIABLE"

    # Finalized Classification States
    GENUINE_TRANSFER_FINALIZED = "GENUINE_TRANSFER_FINALIZED"
    PAYMENT_MATCH_CONFIRMED = "PAYMENT_MATCH_CONFIRMED"
    COUNTERFEIT_TOKEN_DETECTED = "COUNTERFEIT_TOKEN_DETECTED"
    WRONG_RECEIVER = "WRONG_RECEIVER"
    AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
    ZERO_VALUE = "ZERO_VALUE"
    AWAITING_FINALITY = "AWAITING_FINALITY"
    NO_SUPPORTED_TOKEN_TRANSFER = "NO_SUPPORTED_TOKEN_TRANSFER"
    ALREADY_ALLOCATED = "ALREADY_ALLOCATED"
    TRANSACTION_NOT_FOUND = "TRANSACTION_NOT_FOUND"


class ReasonCode(StrEnum):
    """Structured, machine-readable reason codes explaining verification decisions."""

    MATCH_FOUND = "MATCH_FOUND"
    RECEIPT_UNAVAILABLE = "RECEIPT_UNAVAILABLE"
    TRANSACTION_FAILED_ON_CHAIN = "TRANSACTION_FAILED_ON_CHAIN"
    WRONG_TOKEN_OR_NO_TRANSFER = "WRONG_TOKEN_OR_NO_TRANSFER"
    WRONG_RECEIVER = "WRONG_RECEIVER"
    AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
    ZERO_VALUE = "ZERO_VALUE"
    AMBIGUOUS_TRANSFERS = "AMBIGUOUS_TRANSFERS"
    LOG_INDEX_NOT_FOUND = "LOG_INDEX_NOT_FOUND"
    RPC_CONFLICT = "RPC_CONFLICT"
    RPC_UNAVAILABLE = "RPC_UNAVAILABLE"
    INVALID_LOG = "INVALID_LOG"
    INVALID_INPUT = "INVALID_INPUT"

    # Finalized Reason Codes
    GENUINE_TRANSFER_FINALIZED = "GENUINE_TRANSFER_FINALIZED"
    PAYMENT_MATCH_CONFIRMED = "PAYMENT_MATCH_CONFIRMED"
    COUNTERFEIT_TOKEN_DETECTED = "COUNTERFEIT_TOKEN_DETECTED"
    NO_SUPPORTED_TOKEN_TRANSFER = "NO_SUPPORTED_TOKEN_TRANSFER"
    AWAITING_FINALITY = "AWAITING_FINALITY"
    ALREADY_ALLOCATED = "ALREADY_ALLOCATED"
    TRANSACTION_NOT_FOUND = "TRANSACTION_NOT_FOUND"


class DecodedTransfer(BaseModel):
    """Decoded and structurally validated BEP-20 Transfer event."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    transaction_hash: str = Field(
        description="Normalized 0x transaction hash (lowercase, 66 chars)",
        validation_alias=AliasChoices("transaction_hash", "tx_hash"),
    )
    log_index: int = Field(description="Receipt log index of the event")
    contract_address: str = Field(description="Checksummed token contract address")
    from_address: str = Field(description="Checksummed sender address")
    to_address: str = Field(description="Checksummed receiver address")
    raw_amount: int = Field(description="Unsigned 256-bit integer base units (18 decimals)")
    amount_usdt: Decimal = Field(description="Exact human-readable Decimal amount in USDT")
    block_number: int = Field(description="Block number containing this transfer")
    block_hash: str = Field(description="Block hash containing this transfer")

    @property
    def tx_hash(self) -> str:
        """Alias for transaction_hash."""
        return self.transaction_hash


class VerificationRequest(BaseModel):
    """Input parameters for transaction verification."""

    model_config = ConfigDict(frozen=True)

    tx_hash: str = Field(description="Transaction hash or BscScan URL")
    expected_receiver: str = Field(description="Target BSC receiving wallet address")
    expected_amount_usdt: Decimal | None = Field(
        default=None,
        description="Optional expected payment amount in USDT (exact equality required)",
    )
    expected_log_index: int | None = Field(
        default=None,
        description="Optional log index to disambiguate specific transfer",
    )


class VerificationResult(BaseModel):
    """Complete, typed verification result containing dual-RPC consensus evidence."""

    model_config = ConfigDict(frozen=True)

    decision_status: DecisionStatus = Field(description="Deterministic verification status")
    reason_code: ReasonCode = Field(description="Structured machine-readable reason code")
    chain_id: int = Field(
        default=BSC_MAINNET_CHAIN_ID,
        description="EVM Chain ID (BSC Mainnet = 56)",
    )
    transaction_hash: str = Field(description="Normalized 0x transaction hash")
    transaction_status: int | None = Field(
        default=None,
        description="On-chain status (1 = success, 0 = reverted, None = pending)",
    )
    block_number: int | None = Field(default=None, description="Mined block number if available")
    block_hash: str | None = Field(default=None, description="Mined block hash if available")
    approved_token_contract: str = Field(
        default=APPROVED_USDT_CONTRACT,
        description="Canonical approved BSC-USD contract address",
    )
    matching_transfers: list[DecodedTransfer] = Field(
        default_factory=list,
        description="Transfers matching receiver and amount criteria",
    )
    all_transfers: list[DecodedTransfer] = Field(
        default_factory=list,
        description="All valid BEP-20 transfers found on the approved contract",
    )
    sender: str | None = Field(default=None, description="Sender address of matching transfer")
    receiver: str | None = Field(default=None, description="Target receiver address")
    raw_amount: int | None = Field(default=None, description="Raw integer amount in base units")
    amount_usdt: Decimal | None = Field(default=None, description="Human-readable Decimal amount")
    rpc_agreement: bool = Field(
        description="Whether both independent RPC providers agreed on evidence"
    )
    evidence: dict[str, Any] = Field(
        default_factory=dict,
        description="Evidence references and comparison details from both RPC providers",
    )
    is_payment_mode: bool = Field(
        default=False,
        description=(
            "True if verification was run with expected receiver/amount (Payment Confirmation Mode)"
        ),
    )
    payment_recipient_matched: bool | None = Field(
        default=None,
        description="Whether receiver matches expected receiver in payment mode",
    )
    payment_amount_matched: bool | None = Field(
        default=None,
        description="Whether amount matches expected amount in payment mode",
    )
    address_poisoning_warning: str | None = Field(
        default=None,
        description=(
            "Explicit warning if candidate address matches prefix/suffix but "
            "differs in 20 bytes (poisoning lure)"
        ),
    )
    unapproved_transfers_count: int = Field(
        default=0,
        description="Count of BEP-20 transfer logs originating from non-approved token contracts",
    )
    verified_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when verification was executed",
    )
