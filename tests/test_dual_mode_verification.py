"""Comprehensive offline test suite for Dual-Mode TXID and Address Verification Architecture.

Covers:
1. Input Classification and Strict Parsing (raw TXID, raw address, BscScan URL, ambiguous lengths).
2. Raw TXID Verification to Any Receiver (expected_receiver=None vs specific expected_receiver).
3. Fake Tokens and Malformed Transfer Event Rejection.
4. Dual-RPC Disagreement and RPC Conflict Handling.
5. Multi-Transfer Ambiguity and Log Index Disambiguation.
6. Address Mode: Dual-RPC Balance Verification at Canonical Block and Indexed History Formatting.
7. Coverage and Risk Caveats: Never claims 100% financial safety or complete historical coverage.
8. Role-Based Access Control (RBAC): PUBLIC_ACCESS_ENABLED default false, public permissions.
9. Strict Public Rate Limiting (5 requests per 60 seconds).
10. Public Data Isolation: Zero leaked invoice status, database IDs, or internal RPC URLs.
"""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram.types import Chat, Message, User
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import (
    format_address_overview_message,
    format_public_verification_result,
)
from apps.telegram_bot.middleware.rate_limit import RateLimitMiddleware
from guardian.blockchain.balance import BalanceResult, BalanceService
from guardian.blockchain.models import ProviderId
from guardian.core.config import Settings
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    TRANSFER_EVENT_TOPIC0,
    WATCH_RECEIVING_WALLET,
)
from guardian.security.telegram_auth import (
    PermissionDeniedError,
    TelegramAuthService,
    UnauthorizedError,
)
from guardian.storage.models import TelegramUserRole
from guardian.verification.finality import (
    FinalityStatus,
    FinalizedEvidence,
    FinalizedVerificationResult,
)
from guardian.verification.models import (
    DecisionStatus,
    DecodedTransfer,
    ReasonCode,
    VerificationResult,
)
from guardian.verification.parser import (
    InputType,
    VerificationInputError,
    classify_and_parse_input,
)
from guardian.verification.service import TransactionVerificationEngine

# Constants for offline testing
SAMPLE_RAW_TXID = "a1" * 32  # 64 hex characters without 0x
SAMPLE_0X_TXID = "0x" + SAMPLE_RAW_TXID
SAMPLE_RAW_ADDR = "999999cf1046e68e36e1aa2e0e07105eddd1f08e"  # 40 hex without 0x
SAMPLE_CHECKSUM_ADDR = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
ANY_RECEIVER_ADDR = "0x8888888888888888888888888888888888888888"
SENDER_WALLET = "0x7777777777777777777777777777777777777777"
FAKE_TOKEN_CONTRACT = "0x1111111111111111111111111111111111111111"
SAMPLE_BLOCK_HASH = "0x" + "bb" * 32
BASE_18_USDT = 18 * (10**18)


def make_transfer_log(
    contract: str = APPROVED_USDT_CONTRACT,
    from_addr: str = SENDER_WALLET,
    to_addr: str = WATCH_RECEIVING_WALLET,
    raw_amount: int = BASE_18_USDT,
    log_index: int = 0,
    tx_hash: str = SAMPLE_0X_TXID,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
) -> dict[str, Any]:
    """Construct mock Transfer log."""
    return {
        "address": contract,
        "topics": [
            TRANSFER_EVENT_TOPIC0,
            f"0x{'0' * 24}{from_addr[2:].lower()}",
            f"0x{'0' * 24}{to_addr[2:].lower()}",
        ],
        "data": f"0x{raw_amount:064x}",
        "logIndex": log_index,
        "transactionHash": tx_hash.lower(),
        "blockNumber": block_number,
        "blockHash": block_hash.lower(),
    }


def make_mock_receipt(
    tx_hash: str = SAMPLE_0X_TXID,
    status: int = 1,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
    logs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Construct mock normalized transaction receipt."""
    return {
        "transactionHash": tx_hash.lower(),
        "blockNumber": block_number,
        "blockHash": block_hash.lower(),
        "status": status,
        "logs": logs or [],
        "from": SENDER_WALLET,
        "to": APPROVED_USDT_CONTRACT,
    }


class MockBSCProviderClient:
    """Deterministic offline mock provider client."""

    def __init__(
        self,
        endpoint_url: str = "https://mock-rpc-1.binance.org/",
        chain_id: int = BSC_MAINNET_CHAIN_ID,
        receipt: dict[str, Any] | None = None,
        block_number: int = 35_000_000,
        call_result: str = "0x" + f"{BASE_18_USDT:064x}",
        latest_block: dict[str, Any] | None = None,
        finalized_block: dict[str, Any] | None = None,
        exception_on_receipt: Exception | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.sanitized_url = endpoint_url
        self.provider_id = ProviderId.PRIMARY
        self.chain_id = chain_id
        self.receipt = receipt
        self.block_number = block_number
        self.call_result = call_result
        self.exception_on_receipt = exception_on_receipt
        self.latest_block = latest_block or {
            "number": block_number + 20,
            "hash": "0x" + "cc" * 32,
            "timestamp": int(datetime.now(UTC).timestamp()),
        }
        self.finalized_block = finalized_block or {
            "number": block_number + 5,
            "hash": "0x" + "dd" * 32,
            "timestamp": int(datetime.now(UTC).timestamp()),
        }

    async def get_chain_id(self) -> int:
        return self.chain_id

    async def get_block_number(self) -> int:
        return self.block_number

    async def get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        if self.exception_on_receipt:
            raise self.exception_on_receipt
        return self.receipt

    async def eth_call(
        self,
        to_address: str,
        data: str,
        block_identifier: int | str = "latest",
    ) -> str:
        return self.call_result

    async def get_block(self, identifier: int | str) -> dict[str, Any] | None:
        if identifier == "finalized":
            return self.finalized_block
        if identifier == "latest":
            return self.latest_block
        return {
            "number": identifier if isinstance(identifier, int) else self.block_number,
            "hash": SAMPLE_BLOCK_HASH,
            "timestamp": int(datetime.now(UTC).timestamp()),
        }


# =============================================================================
# 1. INPUT CLASSIFICATION & PARSING TESTS
# =============================================================================
def test_input_parser_raw_txid_without_0x() -> None:
    """Raw 64-hex TXID without 0x prefix is correctly classified and prefixed with 0x."""
    itype, clean_val = classify_and_parse_input(SAMPLE_RAW_TXID)
    assert itype == InputType.TRANSACTION_HASH
    assert clean_val == SAMPLE_0X_TXID.lower()


def test_input_parser_txid_with_0x() -> None:
    """64-hex TXID with 0x prefix is classified as TRANSACTION_HASH."""
    itype, clean_val = classify_and_parse_input(SAMPLE_0X_TXID)
    assert itype == InputType.TRANSACTION_HASH
    assert clean_val == SAMPLE_0X_TXID.lower()


def test_input_parser_raw_address_without_0x() -> None:
    """Raw 40-hex address without 0x prefix is classified and converted to checksum address."""
    itype, clean_val = classify_and_parse_input(SAMPLE_RAW_ADDR)
    assert itype == InputType.WALLET_ADDRESS
    assert clean_val == SAMPLE_CHECKSUM_ADDR


def test_input_parser_address_with_0x() -> None:
    """40-hex address with 0x prefix is classified and converted to checksum address."""
    itype, clean_val = classify_and_parse_input(SAMPLE_CHECKSUM_ADDR.lower())
    assert itype == InputType.WALLET_ADDRESS
    assert clean_val == SAMPLE_CHECKSUM_ADDR


def test_input_parser_bscscan_url() -> None:
    """BscScan URL is classified as TRANSACTION_HASH."""
    url = f"https://bscscan.com/tx/{SAMPLE_0X_TXID}"
    itype, clean_val = classify_and_parse_input(url)
    assert itype == InputType.TRANSACTION_HASH
    assert clean_val == SAMPLE_0X_TXID.lower()


def test_input_parser_ambiguous_length_rejection() -> None:
    """Hex input of ambiguous length (e.g. 50 characters) raises detailed error."""
    ambiguous_hex = "a" * 50
    with pytest.raises(VerificationInputError, match="Ambiguous hexadecimal input length"):
        classify_and_parse_input(ambiguous_hex)


def test_input_parser_invalid_characters_rejection() -> None:
    """Non-hex strings raise validation error."""
    with pytest.raises(VerificationInputError, match="Invalid input format"):
        classify_and_parse_input("0xnot_a_valid_hex_string_at_all_123456789")


def test_input_parser_empty_or_too_long() -> None:
    """Empty strings and excessively long inputs are rejected."""
    with pytest.raises(VerificationInputError, match="non-empty string"):
        classify_and_parse_input("")

    with pytest.raises(VerificationInputError, match="maximum permitted length"):
        classify_and_parse_input("a" * 300)


# =============================================================================
# 2. RAW TXID VERIFICATION TO ANY RECEIVER
# =============================================================================
@pytest.mark.asyncio
async def test_raw_txid_verify_to_any_receiver() -> None:
    """Verify genuine BSC-USDT transfer to any receiver when expected_receiver is None."""
    log = make_transfer_log(to_addr=ANY_RECEIVER_ADDR, raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(receipt=receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    # Call verify with raw TXID (without 0x) and expected_receiver=None
    result = await engine.verify(tx_hash=SAMPLE_RAW_TXID, expected_receiver=None)

    assert result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert result.reason_code == ReasonCode.MATCH_FOUND
    assert result.rpc_agreement is True
    assert len(result.matching_transfers) == 1
    transfer = result.matching_transfers[0]
    assert transfer.to_address == ANY_RECEIVER_ADDR
    assert transfer.from_address == SENDER_WALLET
    assert transfer.amount_usdt == Decimal("18")
    assert transfer.contract_address == APPROVED_USDT_CONTRACT


@pytest.mark.asyncio
async def test_txid_verify_payment_confirmation_requires_expected_receiver() -> None:
    """When confirming a specific payment, expected_receiver mismatch fails with WRONG_RECEIVER."""
    log = make_transfer_log(to_addr=ANY_RECEIVER_ADDR, raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(receipt=receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    # Expected receiver is WATCH_RECEIVING_WALLET, but transfer went to ANY_RECEIVER_ADDR
    result = await engine.verify(
        tx_hash=SAMPLE_0X_TXID,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )
    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_RECEIVER


@pytest.mark.asyncio
async def test_txid_verify_payment_confirmation_requires_expected_amount() -> None:
    """When confirming a specific payment, expected_amount mismatch fails with AMOUNT_MISMATCH."""
    log = make_transfer_log(to_addr=WATCH_RECEIVING_WALLET, raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(receipt=receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    # Expected amount is 25 USDT, but transfer was 18 USDT
    result = await engine.verify(
        tx_hash=SAMPLE_0X_TXID,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("25.00"),
    )
    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.AMOUNT_MISMATCH


# =============================================================================
# 3. FAKE TOKEN CONTRACT & MALFORMED LOGS
# =============================================================================
@pytest.mark.asyncio
async def test_fake_usdt_token_contract_rejected() -> None:
    """Transfer event emitted by an unapproved token contract is rejected."""
    fake_log = make_transfer_log(contract=FAKE_TOKEN_CONTRACT)
    receipt = make_mock_receipt(logs=[fake_log])
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(receipt=receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(tx_hash=SAMPLE_0X_TXID)

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER
    assert len(result.matching_transfers) == 0


@pytest.mark.asyncio
async def test_reverted_transaction_status_fails() -> None:
    """On-chain reverted transaction (status=0) is classified as FAILED_TRANSACTION."""
    receipt = make_mock_receipt(status=0)
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(receipt=receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(tx_hash=SAMPLE_0X_TXID)

    assert result.decision_status == DecisionStatus.FAILED_TRANSACTION
    assert result.reason_code == ReasonCode.TRANSACTION_FAILED_ON_CHAIN


# =============================================================================
# 4. DUAL-RPC DISAGREEMENT & RPC CONFLICT HANDLING
# =============================================================================
@pytest.mark.asyncio
async def test_provider_receipt_disagreement_unverifiable() -> None:
    """When RPC providers return conflicting block hashes, result is UNVERIFIABLE."""
    receipt_a = make_mock_receipt(block_hash="0x" + "11" * 32)
    receipt_b = make_mock_receipt(block_hash="0x" + "22" * 32)
    p1 = MockBSCProviderClient(receipt=receipt_a)
    p2 = MockBSCProviderClient(receipt=receipt_b)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(tx_hash=SAMPLE_0X_TXID)

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_CONFLICT
    assert result.rpc_agreement is False


@pytest.mark.asyncio
async def test_single_provider_failure_unverifiable() -> None:
    """If one provider is down, result is UNVERIFIABLE (no single-provider approval)."""
    receipt = make_mock_receipt()
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(exception_on_receipt=RuntimeError("RPC timeout"))

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(tx_hash=SAMPLE_0X_TXID)

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_UNAVAILABLE
    assert result.rpc_agreement is False


# =============================================================================
# 5. MULTI-TRANSFER AMBIGUITY & LOG INDEX DISAMBIGUATION
# =============================================================================
@pytest.mark.asyncio
async def test_multi_transfer_ambiguity_and_selection() -> None:
    """Multiple transfers in one TX return AMBIGUOUS unless expected_log_index is provided."""
    log0 = make_transfer_log(to_addr=WATCH_RECEIVING_WALLET, raw_amount=10 * (10**18), log_index=0)
    log1 = make_transfer_log(to_addr=WATCH_RECEIVING_WALLET, raw_amount=20 * (10**18), log_index=1)
    receipt = make_mock_receipt(logs=[log0, log1])
    p1 = MockBSCProviderClient(receipt=receipt)
    p2 = MockBSCProviderClient(receipt=receipt)

    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    # 1. Without expected_log_index: AMBIGUOUS
    res_ambiguous = await engine.verify(
        tx_hash=SAMPLE_0X_TXID,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )
    assert res_ambiguous.decision_status == DecisionStatus.AMBIGUOUS
    assert res_ambiguous.reason_code == ReasonCode.AMBIGUOUS_TRANSFERS

    # 2. With expected_log_index=0: isolates log 0
    res_log0 = await engine.verify(
        tx_hash=SAMPLE_0X_TXID,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_log_index=0,
    )
    assert res_log0.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert len(res_log0.matching_transfers) == 1
    assert res_log0.matching_transfers[0].amount_usdt == Decimal("10")

    # 3. With expected_log_index=1: isolates log 1
    res_log1 = await engine.verify(
        tx_hash=SAMPLE_0X_TXID,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_log_index=1,
    )
    assert res_log1.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert len(res_log1.matching_transfers) == 1
    assert res_log1.matching_transfers[0].amount_usdt == Decimal("20")


# =============================================================================
# 6. ADDRESS MODE: DUAL-RPC BALANCE & INDEXED HISTORY
# =============================================================================
@pytest.mark.asyncio
async def test_address_mode_dual_rpc_balance_consensus() -> None:
    """BalanceService queries both providers at canonical block and verifies consensus."""
    p1 = MockBSCProviderClient(block_number=35_000_100, call_result="0x" + f"{BASE_18_USDT:064x}")
    p2 = MockBSCProviderClient(block_number=35_000_105, call_result="0x" + f"{BASE_18_USDT:064x}")

    service = BalanceService(provider_primary=p1, provider_secondary=p2)
    bal = await service.get_wallet_usdt_balance(SAMPLE_CHECKSUM_ADDR)

    assert bal.status == "CONSISTENT"
    assert bal.balance_usdt == Decimal("18")
    assert bal.block_number == 35_000_100  # min(35000100, 35000105)


@pytest.mark.asyncio
async def test_address_mode_balance_conflict_unverifiable() -> None:
    """When providers report conflicting balances, result is UNVERIFIABLE."""
    p1 = MockBSCProviderClient(block_number=35_000_000, call_result="0x" + f"{BASE_18_USDT:064x}")
    p2 = MockBSCProviderClient(
        block_number=35_000_000,
        call_result="0x" + f"{BASE_18_USDT * 2:064x}",
    )

    service = BalanceService(provider_primary=p1, provider_secondary=p2)
    bal = await service.get_wallet_usdt_balance(SAMPLE_CHECKSUM_ADDR)

    assert bal.status == "UNVERIFIABLE"
    assert "Consensus failure" in bal.detail


def test_address_overview_message_coverage_caveat() -> None:
    """Address overview message includes mandatory coverage caveats."""
    bal = BalanceResult(
        status="CONSISTENT",
        wallet_address=SAMPLE_CHECKSUM_ADDR,
        token_contract=APPROVED_USDT_CONTRACT,
        balance_usdt=Decimal("18.00"),
        raw_amount=BASE_18_USDT,
        block_number=35_000_000,
        observed_at=datetime.now(UTC),
    )
    msg = format_address_overview_message(
        wallet_address=SAMPLE_CHECKSUM_ADDR,
        balance=bal,
        recent_events=[],
    )

    assert "18.00 USDT" in msg
    assert "Coverage Note:" in msg
    assert "does not guarantee complete historical archive coverage" in msg
    assert "DOES NOT prove a specific invoice payment" in msg


# =============================================================================
# 7. ROLE-BASED ACCESS CONTROL (RBAC) & PUBLIC DATA ISOLATION
# =============================================================================
@pytest.mark.asyncio
async def test_public_access_disabled_by_default() -> None:
    """PUBLIC_ACCESS_ENABLED must be False by default, denying unauthenticated access."""
    settings = Settings()
    assert settings.PUBLIC_ACCESS_ENABLED is False

    mock_exec = MagicMock()
    mock_exec.scalar_one_or_none.return_value = None
    mock_session = AsyncMock(spec=AsyncSession)
    mock_session.execute.return_value = mock_exec
    auth = TelegramAuthService(session=mock_session, settings=settings)
    role = await auth.get_user_role(telegram_id=123456789)
    assert role is None
    with pytest.raises(UnauthorizedError):
        await auth.check_permission(telegram_id=123456789, command="verify")


@pytest.mark.asyncio
async def test_public_access_role_permissions_when_enabled() -> None:
    """When PUBLIC_ACCESS_ENABLED=True, public user can only access start, help, verify."""
    settings = Settings(PUBLIC_ACCESS_ENABLED=True)
    mock_exec = MagicMock()
    mock_exec.scalar_one_or_none.return_value = None
    mock_session = AsyncMock(spec=AsyncSession)
    mock_session.execute.return_value = mock_exec
    auth = TelegramAuthService(session=mock_session, settings=settings)

    public_id = 987654321
    role = await auth.get_user_role(telegram_id=public_id)
    assert role == TelegramUserRole.PUBLIC

    # Allowed
    assert await auth.check_permission(public_id, "start") == TelegramUserRole.PUBLIC
    assert await auth.check_permission(public_id, "help") == TelegramUserRole.PUBLIC
    assert await auth.check_permission(public_id, "verify") == TelegramUserRole.PUBLIC

    # Denied (Admin / Operator commands)
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "admins")
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "health")
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "invoice")
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "allocate")
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "history")
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "pending")
    with pytest.raises(PermissionDeniedError):
        await auth.check_permission(public_id, "lag")


# =============================================================================
# 8. STRICT PUBLIC RATE LIMITING
# =============================================================================
@pytest.mark.asyncio
async def test_strict_public_rate_limiting() -> None:
    """Public users are throttled after 5 requests within the 60-second window."""
    limiter = RateLimitMiddleware(
        rate_limit_count=15,
        window_seconds=10.0,
        public_rate_limit_count=5,
        public_window_seconds=60.0,
    )

    public_user = User(id=999001, is_bot=False, first_name="PublicUser")
    mock_bot = AsyncMock()
    msg = Message(
        message_id=1,
        date=datetime.now(UTC),
        chat=Chat(id=999001, type="private"),
        from_user=public_user,
        text="/verify 0x123",
    ).as_(mock_bot)
    data: dict[str, Any] = {"user_role": TelegramUserRole.PUBLIC}

    handler_mock = AsyncMock(return_value="OK")

    # First 5 requests must pass
    for _ in range(5):
        res = await limiter(handler_mock, msg, data)
        assert res == "OK"

    assert handler_mock.call_count == 5

    # 6th request within window must be rejected
    throttled_res = await limiter(handler_mock, msg, data)
    assert throttled_res is None
    # Handler should not have been called a 6th time
    assert handler_mock.call_count == 5
    # Verification that rate limit warning reply was sent
    assert mock_bot.send_message.called or mock_bot.called


# =============================================================================
# 9. PUBLIC DATA ISOLATION & ZERO LEAKAGE
# =============================================================================
def test_public_result_zero_leakage_and_safety_notice() -> None:
    """Public report must never leak invoice allocation states, internal endpoints, or db IDs."""
    v_res = VerificationResult(
        transaction_hash=SAMPLE_0X_TXID,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        chain_id=BSC_MAINNET_CHAIN_ID,
        transaction_status=1,
        block_number=35_000_000,
        block_hash=SAMPLE_BLOCK_HASH,
        rpc_agreement=True,
        matching_transfers=[
            DecodedTransfer(
                log_index=0,
                from_address=SENDER_WALLET,
                to_address=WATCH_RECEIVING_WALLET,
                amount_usdt=Decimal("18.00"),
                raw_amount=BASE_18_USDT,
                contract_address=APPROVED_USDT_CONTRACT,
                transaction_hash=SAMPLE_0X_TXID,
                block_number=35_000_000,
                block_hash=SAMPLE_BLOCK_HASH,
            )
        ],
        evidence={
            "provider_primary": "https://secret-internal-node-alchemy.com/v2/KEY_123",
            "provider_secondary": "https://secret-internal-node-quicknode.com/KEY_456",
            "database_id": "alloc-999-uuid",
        },
    )
    f_evi = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=35_000_005,
        finalized_block_hash="0x" + "ee" * 32,
        confirmations=5,
        required_confirmations=3,
        block_timestamp=datetime.now(UTC),
        provider_evidence={"secret_key": "leaked_val"},
        evidence_digest="abc123digest",
    )
    final_res = FinalizedVerificationResult(
        verification_result=v_res,
        finality_evidence=f_evi,
    )

    public_msg = format_public_verification_result(final_res)

    # 1. Must contain public verification elements
    assert "Verdict:</b> <b>✅ GENUINE USDT" in public_msg
    assert "BNB Smart Chain (BSC)" in public_msg
    assert "18.00 USDT" in public_msg

    # 2. Must NEVER leak internal infrastructure details
    assert "secret-internal-node" not in public_msg
    assert "KEY_123" not in public_msg
    assert "KEY_456" not in public_msg
    assert "alloc-999-uuid" not in public_msg
    assert "leaked_val" not in public_msg
    assert "NOT ALLOCATED" not in public_msg
    assert "Invoice:" not in public_msg

    # 3. Must not contain lengthy Payment Notice or Risk Notice paragraphs
    assert "Payment Notice" not in public_msg
    assert "Risk Notice" not in public_msg
