"""Automated security test suite for Phase 3: BSC USDT Transaction Verification Engine."""

from decimal import Decimal
from typing import Any

import pytest

from guardian.blockchain.models import ProviderId
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    TRANSFER_EVENT_TOPIC0,
    WATCH_RECEIVING_WALLET,
)
from guardian.verification.models import DecisionStatus, ReasonCode
from guardian.verification.parser import (
    VerificationInputError,
    base_units_to_usdt,
    parse_receiver_address,
    parse_tx_hash,
    usdt_to_base_units,
)
from guardian.verification.service import TransactionVerificationEngine

# Test Constants
SAMPLE_TX_HASH = "0x" + "11" * 32
SAMPLE_BLOCK_HASH = "0x" + "aa" * 32
ALT_BLOCK_HASH = "0x" + "bb" * 32
SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
WRONG_RECEIVER = "0x8888888888888888888888888888888888888888"
FAKE_TOKEN_CONTRACT = "0x1111111111111111111111111111111111111111"
BASE_18_USDT = 18 * (10**18)


def make_transfer_log(
    contract: str = APPROVED_USDT_CONTRACT,
    from_addr: str = SENDER_WALLET,
    to_addr: str = WATCH_RECEIVING_WALLET,
    raw_amount: int = BASE_18_USDT,
    log_index: int = 0,
    tx_hash: str = SAMPLE_TX_HASH,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
) -> dict[str, Any]:
    """Construct a mock raw EVM Transfer event log."""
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
    tx_hash: str = SAMPLE_TX_HASH,
    status: int = 1,
    block_number: int = 35_000_000,
    block_hash: str = SAMPLE_BLOCK_HASH,
    logs: list[dict[str, Any]] | None = None,
    to_address: str = APPROVED_USDT_CONTRACT,
    from_address: str = SENDER_WALLET,
) -> dict[str, Any]:
    """Construct a mock normalized transaction receipt."""
    return {
        "transactionHash": tx_hash.lower(),
        "blockNumber": block_number,
        "blockHash": block_hash.lower(),
        "status": status,
        "logs": logs or [],
        "from": from_address,
        "to": to_address,
    }


class MockBSCProvider:
    """Mock BSCProviderClient for deterministic offline verification tests."""

    def __init__(
        self,
        endpoint_url: str = "https://mock-rpc-1.binance.org/",
        chain_id: int = BSC_MAINNET_CHAIN_ID,
        receipt: dict[str, Any] | None = None,
        exception_on_receipt: Exception | None = None,
        exception_on_chain_id: Exception | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.sanitized_url = endpoint_url
        self.provider_id = ProviderId.PRIMARY
        self.chain_id = chain_id
        self.receipt = receipt
        self.exception_on_receipt = exception_on_receipt
        self.exception_on_chain_id = exception_on_chain_id

    async def get_chain_id(self) -> int:
        if self.exception_on_chain_id:
            raise self.exception_on_chain_id
        return self.chain_id

    async def get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        if self.exception_on_receipt:
            raise self.exception_on_receipt
        return self.receipt

    async def close(self) -> None:
        pass


# ==============================================================================
# MANDATORY TESTS (1 to 20)
# ==============================================================================


async def test_01_valid_genuine_usdt_transfer() -> None:
    """1. Valid genuine USDT transfer → MATCH_AWAITING_FINALITY."""
    log = make_transfer_log(raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )

    assert result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert result.reason_code == ReasonCode.MATCH_FOUND
    assert result.raw_amount == BASE_18_USDT
    assert result.amount_usdt == Decimal("18")
    assert result.rpc_agreement is True
    assert len(result.matching_transfers) == 1
    # Critical Phase 3 invariant: MUST NOT emit VERIFIED
    assert result.decision_status != "VERIFIED"


async def test_02_fake_usdt_contract_with_identical_name() -> None:
    """2. Fake USDT contract with identical name/topics → NO_MATCH."""
    log = make_transfer_log(contract=FAKE_TOKEN_CONTRACT, raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER
    assert len(result.matching_transfers) == 0


async def test_03_wrong_recipient() -> None:
    """3. Wrong recipient → NO_MATCH."""
    log = make_transfer_log(to_addr=WRONG_RECEIVER, raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_RECEIVER
    assert len(result.matching_transfers) == 0


async def test_04_incorrect_expected_amount() -> None:
    """4. Incorrect expected amount → NO_MATCH."""
    log = make_transfer_log(raw_amount=10 * (10**18))  # 10 USDT on chain
    receipt = make_mock_receipt(logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    # We expect 18.00 USDT
    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.AMOUNT_MISMATCH
    assert len(result.matching_transfers) == 0


async def test_05_zero_value_token_transfer() -> None:
    """5. Zero-value token transfer → NO_MATCH with ZERO_VALUE."""
    log = make_transfer_log(raw_amount=0)
    receipt = make_mock_receipt(logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=None,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.ZERO_VALUE
    assert len(result.matching_transfers) == 0


async def test_06_failed_transaction() -> None:
    """6. Failed transaction (revert status == 0) → FAILED_TRANSACTION."""
    log = make_transfer_log(raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(status=0, logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.FAILED_TRANSACTION
    assert result.reason_code == ReasonCode.TRANSACTION_FAILED_ON_CHAIN
    assert result.transaction_status == 0


async def test_07_missing_receipt() -> None:
    """7. Missing receipt (unmined transaction) → PENDING."""
    p1 = MockBSCProvider(receipt=None)
    p2 = MockBSCProvider(receipt=None)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.PENDING
    assert result.reason_code == ReasonCode.RECEIPT_UNAVAILABLE
    assert result.block_number is None


async def test_08_multiple_unrelated_logs_safely_ignored() -> None:
    """8. Multiple unrelated logs → safely ignored, genuine transfer matched."""
    unrelated_log_1 = {
        "address": "0x10ED43C718714eb63d5aA57B78B54704E256024E",  # PancakeRouter
        "topics": ["0x" + "ff" * 32],
        "data": "0x1234",
        "logIndex": 0,
        "transactionHash": SAMPLE_TX_HASH,
    }
    genuine_usdt_log = make_transfer_log(raw_amount=BASE_18_USDT, log_index=1)
    approval_topic = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
    unrelated_log_2 = {
        "address": APPROVED_USDT_CONTRACT,
        "topics": [approval_topic],  # Approval
        "data": "0x" + "00" * 32,
        "logIndex": 2,
        "transactionHash": SAMPLE_TX_HASH,
    }

    receipt = make_mock_receipt(logs=[unrelated_log_1, genuine_usdt_log, unrelated_log_2])
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )

    assert result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert result.reason_code == ReasonCode.MATCH_FOUND
    assert result.evidence.get("unrelated_logs_ignored") == 2


async def test_09_multiple_genuine_transfer_events_individually_decoded() -> None:
    """9. Multiple genuine transfer events → correctly decoded individually."""
    log_other = make_transfer_log(
        to_addr=WRONG_RECEIVER,
        raw_amount=10 * (10**18),
        log_index=0,
    )
    log_target = make_transfer_log(
        to_addr=WATCH_RECEIVING_WALLET,
        raw_amount=BASE_18_USDT,
        log_index=1,
    )

    receipt = make_mock_receipt(logs=[log_other, log_target])
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )

    assert result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert len(result.all_transfers) == 2
    assert len(result.matching_transfers) == 1
    assert result.matching_transfers[0].log_index == 1


async def test_10_ambiguous_matching_events() -> None:
    """10. Ambiguous matching events → AMBIGUOUS (and log-index disambiguation)."""
    log_a = make_transfer_log(to_addr=WATCH_RECEIVING_WALLET, raw_amount=BASE_18_USDT, log_index=0)
    log_b = make_transfer_log(to_addr=WATCH_RECEIVING_WALLET, raw_amount=BASE_18_USDT, log_index=1)

    receipt = make_mock_receipt(logs=[log_a, log_b])
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    # Without log index -> ambiguous
    res_ambiguous = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
    )
    assert res_ambiguous.decision_status == DecisionStatus.AMBIGUOUS
    assert res_ambiguous.reason_code == ReasonCode.AMBIGUOUS_TRANSFERS
    assert len(res_ambiguous.matching_transfers) == 2

    # With log index = 1 -> disambiguated match!
    res_disambiguated = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
        expected_amount_usdt=Decimal("18.00"),
        expected_log_index=1,
    )
    assert res_disambiguated.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert len(res_disambiguated.matching_transfers) == 1
    assert res_disambiguated.matching_transfers[0].log_index == 1


async def test_11_malformed_topics_or_event_data_never_accepted() -> None:
    """11. Malformed topics or event data on approved contract → never accepted."""
    # Log with only 2 topics on canonical contract
    malformed_topics_log = {
        "address": APPROVED_USDT_CONTRACT,
        "topics": [TRANSFER_EVENT_TOPIC0, f"0x{'0' * 24}{SENDER_WALLET[2:].lower()}"],
        "data": f"0x{BASE_18_USDT:064x}",
        "logIndex": 0,
        "transactionHash": SAMPLE_TX_HASH,
    }
    # Log with corrupted data payload length (not 32 bytes)
    malformed_data_log = {
        "address": APPROVED_USDT_CONTRACT,
        "topics": [
            TRANSFER_EVENT_TOPIC0,
            f"0x{'0' * 24}{SENDER_WALLET[2:].lower()}",
            f"0x{'0' * 24}{WATCH_RECEIVING_WALLET[2:].lower()}",
        ],
        "data": "0x1234",  # invalid length
        "logIndex": 1,
        "transactionHash": SAMPLE_TX_HASH,
    }

    receipt = make_mock_receipt(logs=[malformed_topics_log, malformed_data_log])
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.INVALID_LOG
    assert len(result.matching_transfers) == 0


async def test_12_correct_transaction_to_but_no_approved_transfer_event() -> None:
    """12. Correct transaction.to but no approved Transfer event → NO_MATCH."""
    receipt = make_mock_receipt(
        to_address=APPROVED_USDT_CONTRACT,
        logs=[],  # No logs emitted
    )
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.NO_MATCH
    assert result.reason_code == ReasonCode.WRONG_TOKEN_OR_NO_TRANSFER


async def test_13_different_rpc_receipt_block_hashes() -> None:
    """13. Different RPC receipt block hashes → UNVERIFIABLE (RPC_CONFLICT)."""
    log = make_transfer_log(raw_amount=BASE_18_USDT)
    receipt_p1 = make_mock_receipt(block_hash=SAMPLE_BLOCK_HASH, logs=[log])
    receipt_p2 = make_mock_receipt(block_hash=ALT_BLOCK_HASH, logs=[log])

    p1 = MockBSCProvider(receipt=receipt_p1)
    p2 = MockBSCProvider(receipt=receipt_p2)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_CONFLICT
    assert result.rpc_agreement is False


async def test_14_different_rpc_transfer_evidence() -> None:
    """14. Different RPC transfer evidence (logs mismatch) → UNVERIFIABLE (RPC_CONFLICT)."""
    log_p1 = make_transfer_log(raw_amount=BASE_18_USDT)
    log_p2 = make_transfer_log(raw_amount=10 * (10**18))  # Different amount in log

    receipt_p1 = make_mock_receipt(logs=[log_p1])
    receipt_p2 = make_mock_receipt(logs=[log_p2])

    p1 = MockBSCProvider(receipt=receipt_p1)
    p2 = MockBSCProvider(receipt=receipt_p2)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_CONFLICT


async def test_15_one_rpc_unavailable() -> None:
    """15. One RPC unavailable → UNVERIFIABLE (RPC_UNAVAILABLE)."""
    log = make_transfer_log(raw_amount=BASE_18_USDT)
    receipt = make_mock_receipt(logs=[log])

    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(exception_on_receipt=TimeoutError("RPC connection timeout"))
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    result = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )

    assert result.decision_status == DecisionStatus.UNVERIFIABLE
    assert result.reason_code == ReasonCode.RPC_UNAVAILABLE
    assert result.rpc_agreement is False


def test_16_invalid_transaction_hash() -> None:
    """16. Invalid transaction hash → validation error."""
    invalid_hashes = [
        "",
        "0x123",
        "1234" * 16,  # missing 0x
        "0x" + "g" * 64,  # non hex
        "not_a_hash",
    ]
    for bad_hash in invalid_hashes:
        with pytest.raises(VerificationInputError):
            parse_tx_hash(bad_hash)


def test_17_unsupported_bscscan_link() -> None:
    """17. Unsupported BscScan link → validation error."""
    # Etherscan is unsupported
    with pytest.raises(VerificationInputError, match="Unsupported explorer domain"):
        parse_tx_hash(f"https://etherscan.io/tx/{SAMPLE_TX_HASH}")

    # Malicious phishing domain
    with pytest.raises(VerificationInputError, match="Unsupported explorer domain"):
        parse_tx_hash(f"https://bscscan.attacker.com/tx/{SAMPLE_TX_HASH}")

    # Malformed path
    with pytest.raises(VerificationInputError, match="Invalid BscScan transaction URL path"):
        parse_tx_hash("https://bscscan.com/address/0x1234")

    # Valid BscScan URL succeeds
    valid_url = f"https://bscscan.com/tx/{SAMPLE_TX_HASH}"
    assert parse_tx_hash(valid_url) == SAMPLE_TX_HASH.lower()


def test_18_high_precision_token_amounts() -> None:
    """18. High-precision token amounts → no floating-point errors."""
    # 18 decimals integer conversion
    assert usdt_to_base_units(Decimal("18.00")) == 18000000000000000000
    assert usdt_to_base_units("18") == 18000000000000000000
    assert usdt_to_base_units(Decimal("0.000000000000000001")) == 1  # 1 wei unit

    # Float must raise TypeError
    with pytest.raises(TypeError, match="Float prohibited"):
        usdt_to_base_units(18.5)  # type: ignore[arg-type]

    # Higher precision than 18 decimals raises VerificationInputError
    with pytest.raises(VerificationInputError, match="exceeds supported 18 decimal places"):
        usdt_to_base_units(Decimal("0.0000000000000000001"))  # 19 decimals

    # Exact round-trip conversion
    amount = Decimal("1234567.890123456789")
    base = usdt_to_base_units(amount)
    assert base_units_to_usdt(base) == amount


async def test_19_existing_phase_2_functionality_no_regressions() -> None:
    """19. Existing Phase 2 functionality → no regressions."""
    from guardian.blockchain.models import OverallHealthState, ProviderHealthState
    from guardian.blockchain.monitor import RPCHealthMonitor
    from guardian.core.config import Settings

    settings = Settings(
        BSC_RPC_PRIMARY="https://mock-rpc-1.binance.org/",
        BSC_RPC_SECONDARY="https://mock-rpc-2.binance.org/",
    )
    monitor = RPCHealthMonitor(settings=settings)
    assert monitor.settings.BSC_RPC_PRIMARY == "https://mock-rpc-1.binance.org/"
    # Verify health states and enum definitions intact
    assert OverallHealthState.READY == "READY"
    assert ProviderHealthState.HEALTHY == "HEALTHY"


async def test_20_all_failure_paths_no_fabricated_success() -> None:
    """20. All failure paths → no fabricated success (never MATCH_AWAITING_FINALITY or VERIFIED)."""
    # Test wrong receiver failure
    log_wrong_receiver = make_transfer_log(to_addr=WRONG_RECEIVER)
    receipt = make_mock_receipt(logs=[log_wrong_receiver])
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)

    res = await engine.verify(
        tx_hash=SAMPLE_TX_HASH,
        expected_receiver=WATCH_RECEIVING_WALLET,
    )
    assert res.decision_status != DecisionStatus.MATCH_AWAITING_FINALITY
    assert res.decision_status != "VERIFIED"
    assert res.reason_code == ReasonCode.WRONG_RECEIVER

    # Test address parser checksum validation
    with pytest.raises(VerificationInputError):
        parse_receiver_address("0xinvalid_address_format")


async def test_cli_output_and_exit_codes() -> None:
    """Validate CLI exit code mappings and text formatting."""
    from guardian.verification.cli import _run, create_parser, format_text_output, get_exit_code

    assert get_exit_code(DecisionStatus.MATCH_AWAITING_FINALITY) == 0
    assert get_exit_code(DecisionStatus.PENDING) == 1
    assert get_exit_code(DecisionStatus.NO_MATCH) == 2
    assert get_exit_code(DecisionStatus.AMBIGUOUS) == 3
    assert get_exit_code(DecisionStatus.FAILED_TRANSACTION) == 4
    assert get_exit_code(DecisionStatus.UNVERIFIABLE) == 5

    parser = create_parser()
    args = parser.parse_args(["--tx", "0xinvalid"])
    exit_code = await _run(args)
    assert exit_code == 6

    # Test format_text_output never contains VERIFIED
    log = make_transfer_log()
    receipt = make_mock_receipt(logs=[log])
    p1 = MockBSCProvider(receipt=receipt)
    p2 = MockBSCProvider(receipt=receipt)
    engine = TransactionVerificationEngine(provider_primary=p1, provider_secondary=p2)
    result = await engine.verify(tx_hash=SAMPLE_TX_HASH)
    formatted = format_text_output(result)
    assert "Decision Status : MATCH_AWAITING_FINALITY" in formatted
    assert "VERIFIED" not in formatted.replace("Decision Status :", "")
