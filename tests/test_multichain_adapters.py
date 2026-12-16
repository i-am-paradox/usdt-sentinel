"""Comprehensive tests for Multi-Chain Adapters (BSC, Ethereum, TRON) and Registry."""

from __future__ import annotations

from decimal import Decimal
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from guardian.blockchain.adapters import (
    AdapterRegistry,
    DetectionStatus,
    EthereumAdapter,
    LookupOutcome,
    TransactionLookupResult,
    TronAdapter,
)
from guardian.core.config import Settings
from guardian.domain.networks import (
    NETWORK_CONFIGS,
    SupportedNetwork,
    is_valid_evm_address,
    is_valid_tron_address,
    normalize_tx_hash,
    tron_base58_to_hex,
    tron_hex_to_base58,
)
from guardian.verification.finality import FinalityStatus
from guardian.verification.models import DecisionStatus, ReasonCode

ETH_USDT_CONTRACT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
TRON_USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
BSC_USDT_CONTRACT = "0x55d398326f99059fF775485246999027B3197955"

SAMPLE_EVM_TX = "0x6101a626f3828e13b405283d079c3067da73c4be5bb1a89cbade9917e6a8e968"
SAMPLE_TRON_TX = "6b257dba0df0dc670e657c0063ee21c3b093a28a74952b46e0147bcdc5450afb"
SAMPLE_EVM_RECEIVER = "0x7e59e1fb5cb8C809227C65D546ec0881E3e2d2B5"
SAMPLE_TRON_RECEIVER = "TUwQkNyMSpzCaUFGAinfWCxPPBLAauteqZ"
SAMPLE_TRON_SENDER = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"


def _get_multichain_test_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        PUBLIC_ACCESS_ENABLED=True,
        ETH_ENABLED=True,
        TRON_ENABLED=True,
        ETH_RPC_SECONDARY="",
        TRON_API_SECONDARY="",
        AUTO_DETECT_TIMEOUT_SECONDS=2.0,
    )


# =============================================================================
# 1. DOMAIN MODELS & ENCODING
# =============================================================================
def test_networks_domain_models():
    """Verify canonical token contracts and expected decimals for each network."""
    # BSC
    bsc_cfg = NETWORK_CONFIGS[SupportedNetwork.BSC]
    assert bsc_cfg.chain_id == 56
    assert bsc_cfg.token_contract.lower() == BSC_USDT_CONTRACT.lower()
    assert bsc_cfg.decimals == 18

    # Ethereum
    eth_cfg = NETWORK_CONFIGS[SupportedNetwork.ETHEREUM]
    assert eth_cfg.chain_id == 1
    assert eth_cfg.token_contract.lower() == ETH_USDT_CONTRACT.lower()
    assert eth_cfg.decimals == 6

    # TRON
    tron_cfg = NETWORK_CONFIGS[SupportedNetwork.TRON]
    assert tron_cfg.chain_id == 728126428
    assert tron_cfg.token_contract == TRON_USDT_CONTRACT
    assert tron_cfg.decimals == 6


def test_address_validation_and_codecs():
    """Verify EVM and TRON address validation and hex42 <-> Base58Check codecs."""
    # EVM address checks
    assert is_valid_evm_address(SAMPLE_EVM_RECEIVER)
    assert not is_valid_evm_address(SAMPLE_TRON_RECEIVER)
    assert not is_valid_evm_address("0x123")

    # TRON address checks
    assert is_valid_tron_address(SAMPLE_TRON_RECEIVER)
    assert not is_valid_tron_address(SAMPLE_EVM_RECEIVER)
    assert not is_valid_tron_address("TInvalidChecksumXYZ123")

    # TRON codec roundtrip
    hex42 = tron_base58_to_hex(SAMPLE_TRON_RECEIVER)
    assert hex42.startswith("41")
    assert len(hex42) == 42
    recovered_b58 = tron_hex_to_base58(hex42)
    assert recovered_b58 == SAMPLE_TRON_RECEIVER


def test_tx_hash_normalization():
    """Verify transaction hash normalization across EVM (with 0x) and TRON (bare 64 hex)."""
    bare_hex = SAMPLE_TRON_TX
    prefixed_hex = f"0x{bare_hex}"

    # BSC & Ethereum require 0x prefix
    assert normalize_tx_hash(bare_hex, SupportedNetwork.BSC) == prefixed_hex.lower()
    assert normalize_tx_hash(prefixed_hex, SupportedNetwork.ETHEREUM) == prefixed_hex.lower()

    # TRON normalizes to bare 64 hex without 0x
    assert normalize_tx_hash(prefixed_hex, SupportedNetwork.TRON) == bare_hex.lower()
    assert normalize_tx_hash(bare_hex, SupportedNetwork.TRON) == bare_hex.lower()


# =============================================================================
# 2. ETHEREUM ADAPTER TESTS
# =============================================================================
@pytest.mark.asyncio
async def test_ethereum_adapter_verification_genuine():
    """Verify Ethereum genuine USDT transfer: 6 decimals, finalized block, matching receiver."""
    settings = _get_multichain_test_settings().model_copy(
        update={"ETH_RPC_SECONDARY": "https://eth-sec.example.com"}
    )
    adapter = EthereumAdapter(settings=settings)

    sender = "0x1111111111111111111111111111111111111111"
    receiver = SAMPLE_EVM_RECEIVER
    raw_amount_int = 100_000_000  # 100 USDT with 6 decimals

    # Construct mock ERC-20 Transfer log
    transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = "0x000000000000000000000000" + sender[2:].lower()
    to_topic = "0x000000000000000000000000" + receiver[2:].lower()
    data_hex = "0x" + hex(raw_amount_int)[2:].zfill(64)

    mock_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",  # block 19753072
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": data_hex,
                "logIndex": "0x0",
            }
        ],
    }

    mock_tx = {
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
    }

    async def mock_post(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200

        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "id": req_json.get("id"),
                "result": mock_receipt,
            }
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "id": req_json.get("id"),
                "result": mock_tx,
            }
        elif method == "eth_getBlockByNumber":
            tag = req_json.get("params", [None])[0]
            if tag == "finalized":
                resp.json.return_value = {
                    "jsonrpc": "2.0",
                    "id": req_json.get("id"),
                    "result": {"number": "0x12d6900", "hash": "0x" + "bb" * 32},
                }
            elif tag == "latest":
                resp.json.return_value = {
                    "jsonrpc": "2.0",
                    "id": req_json.get("id"),
                    "result": {"number": "0x12d6950", "hash": "0x" + "cc" * 32},
                }
            else:
                resp.json.return_value = {
                    "jsonrpc": "2.0",
                    "id": req_json.get("id"),
                    "result": {"number": "0x12d6870", "hash": "0x" + "aa" * 32},
                }
        else:
            resp.json.return_value = {"jsonrpc": "2.0", "id": req_json.get("id"), "result": None}
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_post)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_EVM_TX,
        expected_receiver=receiver,
        expected_amount_usdt=Decimal("100.00"),
    )

    assert res.verification_result.rpc_agreement is True
    assert res.verification_result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert res.verification_result.reason_code == ReasonCode.MATCH_FOUND
    assert res.finality_evidence.verification_status == FinalityStatus.FINALIZED
    assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert len(res.verification_result.matching_transfers) == 1
    transfer = res.verification_result.matching_transfers[0]
    assert transfer.amount_usdt == Decimal("100.00")
    assert transfer.contract_address.lower() == ETH_USDT_CONTRACT.lower()


@pytest.mark.asyncio
async def test_ethereum_adapter_wrong_contract_rejected():
    """Verify Ethereum transfer on non-USDT contract returns NO_SUPPORTED_TOKEN_TRANSFER."""
    settings = _get_multichain_test_settings()
    adapter = EthereumAdapter(settings=settings)

    fake_contract = "0x1111111111111111111111111111111111111111"
    transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "0x000000000000000000000000" + SAMPLE_EVM_RECEIVER[2:].lower()
    from_topic = "0x0000000000000000000000001111111111111111111111111111111111111111"

    mock_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": fake_contract,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0x0000000000000000000000000000000000000000000000000000000005f5e100",
                "logIndex": "0x0",
            }
        ],
    }

    async def mock_post(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {"jsonrpc": "2.0", "result": mock_receipt}
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"blockNumber": "0x12d6870", "blockHash": "0x" + "aa" * 32},
            }
        elif method == "eth_getBlockByNumber":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"number": "0x12d6900", "hash": "0x" + "bb" * 32},
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_EVM_TX,
        expected_receiver=SAMPLE_EVM_RECEIVER,
    )

    assert res.verification_result.decision_status == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
    assert res.verification_result.reason_code == ReasonCode.NO_SUPPORTED_TOKEN_TRANSFER


# =============================================================================
# 3. TRON ADAPTER TESTS
# =============================================================================
@pytest.mark.asyncio
async def test_tron_adapter_verification_genuine():
    """Verify TRON genuine TRC-20 USDT transfer: contract check, 6 decimals, solidified check."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    tron_usdt_hex42 = tron_base58_to_hex(TRON_USDT_CONTRACT)
    sender_hex42 = tron_base58_to_hex(SAMPLE_TRON_SENDER)
    recipient_hex42 = tron_base58_to_hex(SAMPLE_TRON_RECEIVER)
    raw_amount = 500_000_000  # 500 USDT (6 decimals)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = sender_hex42[2:].zfill(64)
    to_topic = recipient_hex42[2:].zfill(64)
    data_hex = hex(raw_amount)[2:].zfill(64)

    mock_tx_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "blockTimeStamp": 1720000000000,
        "contractResult": [""],
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_usdt_hex42,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": data_hex,
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "raw_data": {
            "contract": [
                {
                    "type": "TriggerSmartContract",
                    "parameter": {
                        "value": {
                            "contract_address": tron_usdt_hex42,
                            "owner_address": sender_hex42,
                        }
                    },
                }
            ]
        },
        "ret": [{"contractRet": "SUCCESS"}],
    }

    async def mock_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = mock_tx_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        else:
            resp.json.return_value = {}
        return resp

    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "block_header": {"raw_data": {"number": 60_000_100}},
            "blockID": "0000000003938760" + "00" * 24,
        }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_get)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_get)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
        expected_amount_usdt=Decimal("500.00"),
    )

    assert res.verification_result.rpc_agreement is True
    assert res.verification_result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert res.verification_result.reason_code == ReasonCode.MATCH_FOUND
    assert res.finality_evidence.verification_status == FinalityStatus.FINALIZED
    assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert len(res.verification_result.matching_transfers) == 1
    t = res.verification_result.matching_transfers[0]
    assert t.amount_usdt == Decimal("500.00")
    assert t.contract_address == TRON_USDT_CONTRACT


@pytest.mark.asyncio
async def test_tron_adapter_failed_contract_execution_rejected():
    """Verify TRON transaction with contractRet != SUCCESS reports TRANSACTION_FAILED."""
    settings = _get_multichain_test_settings()
    adapter = TronAdapter(settings=settings)

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "REVERT"}],
    }
    mock_tx_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "REVERT"},
    }

    async def mock_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        elif "gettransactioninfobyid" in url_str:
            resp.json.return_value = mock_tx_info
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)

    res = await adapter.verify_transaction(tx_hash=SAMPLE_TRON_TX)
    assert res.verification_result.decision_status == DecisionStatus.FAILED_TRANSACTION
    assert res.verification_result.reason_code == ReasonCode.TRANSACTION_FAILED_ON_CHAIN


# =============================================================================
# 4. ADAPTER REGISTRY & AUTO-DETECTION TESTS
# =============================================================================
@pytest.mark.asyncio
async def test_adapter_registry_exact_match_detection():
    """Verify detect_network returns EXACT_MATCH when only one network contains the transaction."""
    settings = _get_multichain_test_settings()

    mock_bsc = AsyncMock()
    mock_bsc.network_id = SupportedNetwork.BSC
    mock_bsc.is_enabled = True
    mock_bsc.validate_tx_format.return_value = True
    mock_bsc.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.BSC, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    mock_eth = AsyncMock()
    mock_eth.network_id = SupportedNetwork.ETHEREUM
    mock_eth.is_enabled = True
    mock_eth.validate_tx_format.return_value = True
    mock_eth.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.ETHEREUM,
        outcome=LookupOutcome.FOUND,
        tx_hash=SAMPLE_EVM_TX,
        block_number=19000000,
    )

    mock_tron = AsyncMock()
    mock_tron.network_id = SupportedNetwork.TRON
    mock_tron.is_enabled = True
    mock_tron.validate_tx_format.return_value = True
    mock_tron.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.TRON, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    registry = AdapterRegistry(adapters=[mock_bsc, mock_eth, mock_tron], settings=settings)

    det = await registry.detect_network(SAMPLE_EVM_TX)
    assert det.status == DetectionStatus.EXACT_MATCH
    assert det.network == SupportedNetwork.ETHEREUM
    assert det.matching_networks == [SupportedNetwork.ETHEREUM]


@pytest.mark.asyncio
async def test_adapter_registry_ambiguous_detection():
    """Verify detect_network returns AMBIGUOUS when transaction exists on multiple networks."""
    settings = _get_multichain_test_settings()

    mock_bsc = AsyncMock()
    mock_bsc.network_id = SupportedNetwork.BSC
    mock_bsc.is_enabled = True
    mock_bsc.validate_tx_format.return_value = True
    mock_bsc.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.BSC, outcome=LookupOutcome.FOUND, tx_hash=SAMPLE_EVM_TX
    )

    mock_eth = AsyncMock()
    mock_eth.network_id = SupportedNetwork.ETHEREUM
    mock_eth.is_enabled = True
    mock_eth.validate_tx_format.return_value = True
    mock_eth.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.ETHEREUM, outcome=LookupOutcome.FOUND, tx_hash=SAMPLE_EVM_TX
    )

    registry = AdapterRegistry(adapters=[mock_bsc, mock_eth], settings=settings)

    det = await registry.detect_network(SAMPLE_EVM_TX)
    assert det.status == DetectionStatus.AMBIGUOUS
    assert det.network is None
    assert len(det.matching_networks) == 2


@pytest.mark.asyncio
async def test_adapter_registry_not_found_detection():
    """Verify detect_network returns NOT_FOUND (never FAKE) when all providers report absence."""
    settings = _get_multichain_test_settings()

    mock_bsc = AsyncMock()
    mock_bsc.network_id = SupportedNetwork.BSC
    mock_bsc.is_enabled = True
    mock_bsc.validate_tx_format.return_value = True
    mock_bsc.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.BSC, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    mock_eth = AsyncMock()
    mock_eth.network_id = SupportedNetwork.ETHEREUM
    mock_eth.is_enabled = True
    mock_eth.validate_tx_format.return_value = True
    mock_eth.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.ETHEREUM, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    registry = AdapterRegistry(adapters=[mock_bsc, mock_eth], settings=settings)

    det = await registry.detect_network(SAMPLE_EVM_TX)
    assert det.status == DetectionStatus.NOT_FOUND


@pytest.mark.asyncio
async def test_adapter_registry_incomplete_detection_on_error():
    """Verify detect_network returns INCOMPLETE when one or more networks time out or fail."""
    settings = _get_multichain_test_settings()

    mock_bsc = AsyncMock()
    mock_bsc.network_id = SupportedNetwork.BSC
    mock_bsc.is_enabled = True
    mock_bsc.validate_tx_format.return_value = True
    mock_bsc.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.BSC, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    mock_eth = AsyncMock()
    mock_eth.network_id = SupportedNetwork.ETHEREUM
    mock_eth.is_enabled = True
    mock_eth.validate_tx_format.return_value = True
    mock_eth.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.ETHEREUM, outcome=LookupOutcome.UNAVAILABLE, tx_hash=SAMPLE_EVM_TX
    )

    registry = AdapterRegistry(adapters=[mock_bsc, mock_eth], settings=settings)

    det = await registry.detect_network(SAMPLE_EVM_TX)
    assert det.status == DetectionStatus.INCOMPLETE


@pytest.mark.asyncio
async def test_adapter_registry_tron_not_excluded_with_0x_prefix():
    """Verify TRON is NEVER excluded from auto-detection solely because of an optional 0x prefix."""
    settings = _get_multichain_test_settings()

    mock_bsc = AsyncMock()
    mock_bsc.network_id = SupportedNetwork.BSC
    mock_bsc.is_enabled = True
    mock_bsc.validate_tx_format.return_value = True
    mock_bsc.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.BSC, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_TRON_TX
    )

    mock_eth = AsyncMock()
    mock_eth.network_id = SupportedNetwork.ETHEREUM
    mock_eth.is_enabled = True
    mock_eth.validate_tx_format.return_value = True
    mock_eth.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.ETHEREUM, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_TRON_TX
    )

    mock_tron = AsyncMock()
    mock_tron.network_id = SupportedNetwork.TRON
    mock_tron.is_enabled = True
    mock_tron.validate_tx_format.return_value = True
    mock_tron.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.TRON,
        outcome=LookupOutcome.FOUND,
        tx_hash=SAMPLE_TRON_TX,
        block_number=60000000,
    )

    registry = AdapterRegistry(adapters=[mock_bsc, mock_eth, mock_tron], settings=settings)

    # 1. TRON hash with optional '0x' prefix
    prefixed_tron_hash = f"0x{SAMPLE_TRON_TX}"
    eligible = registry.get_eligible_adapters_for_tx(prefixed_tron_hash)
    assert len(eligible) == 3
    assert any(ad.network_id == SupportedNetwork.TRON for ad in eligible)

    det_prefixed = await registry.detect_network(prefixed_tron_hash)
    assert det_prefixed.status == DetectionStatus.EXACT_MATCH
    assert det_prefixed.network == SupportedNetwork.TRON
    mock_tron.lookup_transaction.assert_called()

    # Clear cache and test bare hex
    registry.clear_cache()
    mock_tron.lookup_transaction.reset_mock()

    # 2. TRON hash without '0x' prefix
    bare_tron_hash = SAMPLE_TRON_TX
    det_bare = await registry.detect_network(bare_tron_hash)
    assert det_bare.status == DetectionStatus.EXACT_MATCH
    assert det_bare.network == SupportedNetwork.TRON
    mock_tron.lookup_transaction.assert_called()


@pytest.mark.asyncio
async def test_adapter_registry_evm_not_excluded_without_0x_prefix():
    """Verify EVM networks are not excluded when a transaction hash omits 0x prefix."""
    settings = _get_multichain_test_settings()

    mock_bsc = AsyncMock()
    mock_bsc.network_id = SupportedNetwork.BSC
    mock_bsc.is_enabled = True
    mock_bsc.validate_tx_format.return_value = True
    mock_bsc.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.BSC,
        outcome=LookupOutcome.FOUND,
        tx_hash=SAMPLE_EVM_TX,
        block_number=35000000,
    )

    mock_eth = AsyncMock()
    mock_eth.network_id = SupportedNetwork.ETHEREUM
    mock_eth.is_enabled = True
    mock_eth.validate_tx_format.return_value = True
    mock_eth.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.ETHEREUM, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    mock_tron = AsyncMock()
    mock_tron.network_id = SupportedNetwork.TRON
    mock_tron.is_enabled = True
    mock_tron.validate_tx_format.return_value = True
    mock_tron.lookup_transaction.return_value = TransactionLookupResult(
        network=SupportedNetwork.TRON, outcome=LookupOutcome.NOT_FOUND, tx_hash=SAMPLE_EVM_TX
    )

    registry = AdapterRegistry(adapters=[mock_bsc, mock_eth, mock_tron], settings=settings)

    bare_evm_hash = SAMPLE_EVM_TX.removeprefix("0x")
    eligible = registry.get_eligible_adapters_for_tx(bare_evm_hash)
    assert len(eligible) == 3

    det = await registry.detect_network(bare_evm_hash)
    assert det.status == DetectionStatus.EXACT_MATCH
    assert det.network == SupportedNetwork.BSC


@pytest.mark.asyncio
async def test_ethereum_adapter_dual_provider_log_mismatch_fails_consensus():
    """Verify Ethereum dual-provider log mismatch marks consensus unverified fail-closed."""
    settings = _get_multichain_test_settings().model_copy(
        update={"ETH_RPC_SECONDARY": "https://eth-sec.example.com"}
    )
    adapter = EthereumAdapter(settings=settings)

    transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "0x000000000000000000000000" + SAMPLE_EVM_RECEIVER[2:].lower()
    from_topic = "0x0000000000000000000000001111111111111111111111111111111111111111"

    primary_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0x0000000000000000000000000000000000000000000000000000000005f5e100",
                "logIndex": "0x0",
            }
        ],
    }

    # Secondary returns a tampered log (data modified)
    secondary_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0x0000000000000000000000000000000000000000000000000000000000000001",
                "logIndex": "0x0",
            }
        ],
    }

    async def mock_primary_post(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {"jsonrpc": "2.0", "result": primary_receipt}
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"blockNumber": "0x12d6870", "blockHash": "0x" + "aa" * 32},
            }
        elif method == "eth_getBlockByNumber":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"number": "0x12d6900", "hash": "0x" + "aa" * 32},
            }
        return resp

    async def mock_secondary_post(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {"jsonrpc": "2.0", "result": secondary_receipt}
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_primary_post)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_EVM_TX,
        expected_receiver=SAMPLE_EVM_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_CONFLICT


@pytest.mark.asyncio
async def test_tron_adapter_dual_provider_log_mismatch_fails_consensus():
    """Verify TRON dual-provider log mismatch marks consensus unverified fail-closed."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "000000000000000000000000" + tron_base58_to_hex(SAMPLE_TRON_RECEIVER)[2:]
    from_topic = "0000000000000000000000001111111111111111111111111111111111111111"

    primary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "000000000000000000000000000000000000000000000000000000001dcd6500",
            }
        ],
    }

    # Secondary provider returns different data
    secondary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0000000000000000000000000000000000000000000000000000000000000001",
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "SUCCESS"}],
        "raw_data": {
            "contract": [
                {
                    "parameter": {
                        "value": {
                            "owner_address": "411111111111111111111111111111111111111111",
                            "to_address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                        }
                    }
                }
            ]
        },
    }

    async def mock_primary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = primary_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        elif "getnowblock" in url_str:
            resp.json.return_value = {
                "block_header": {"raw_data": {"number": 60_000_100}},
                "blockID": "0000000003938760" + "00" * 24,
            }
        return resp

    async def mock_secondary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = secondary_info
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_primary_post)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_CONFLICT


@pytest.mark.asyncio
async def test_ethereum_adapter_missing_secondary_fails_closed():
    """Verify Ethereum fails closed when secondary RPC is missing, forbidding single-provider GENUINE."""
    settings = _get_multichain_test_settings().model_copy(update={"ETH_RPC_SECONDARY": ""})
    adapter = EthereumAdapter(settings=settings)

    transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = "0x0000000000000000000000001111111111111111111111111111111111111111"
    to_topic = "0x000000000000000000000000" + SAMPLE_EVM_RECEIVER[2:].lower()

    mock_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0x0000000000000000000000000000000000000000000000000000000005f5e100",
                "logIndex": "0x0",
            }
        ],
    }

    async def mock_primary(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {"jsonrpc": "2.0", "result": mock_receipt}
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"blockNumber": "0x12d6870", "blockHash": "0x" + "aa" * 32},
            }
        elif method == "eth_getBlockByNumber":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"number": "0x12d6900", "hash": "0x" + "aa" * 32},
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_EVM_TX,
        expected_receiver=SAMPLE_EVM_RECEIVER,
        expected_amount_usdt=Decimal("100.00"),
    )

    assert res.verification_result.rpc_agreement is False
    assert res.verification_result.decision_status == DecisionStatus.UNVERIFIABLE
    assert res.verification_result.reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False
    assert res.verdict_headline == "❌ UNVERIFIABLE"


@pytest.mark.asyncio
async def test_ethereum_adapter_identical_secondary_fails_closed():
    """Verify Ethereum fails closed when secondary RPC is identical to primary endpoint."""
    settings = _get_multichain_test_settings().model_copy(
        update={
            "ETH_RPC_PRIMARY": "https://ethereum-rpc.publicnode.com",
            "ETH_RPC_SECONDARY": "https://ethereum-rpc.publicnode.com/",
        }
    )
    adapter = EthereumAdapter(settings=settings)

    transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = "0x0000000000000000000000001111111111111111111111111111111111111111"
    to_topic = "0x000000000000000000000000" + SAMPLE_EVM_RECEIVER[2:].lower()

    mock_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0x0000000000000000000000000000000000000000000000000000000005f5e100",
                "logIndex": "0x0",
            }
        ],
    }

    async def mock_primary(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {"jsonrpc": "2.0", "result": mock_receipt}
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"blockNumber": "0x12d6870", "blockHash": "0x" + "aa" * 32},
            }
        elif method == "eth_getBlockByNumber":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"number": "0x12d6900", "hash": "0x" + "aa" * 32},
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_EVM_TX,
        expected_receiver=SAMPLE_EVM_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False


@pytest.mark.asyncio
async def test_ethereum_adapter_unavailable_secondary_fails_closed():
    """Verify Ethereum fails closed when secondary RPC is configured but returns error / times out."""
    settings = _get_multichain_test_settings().model_copy(
        update={"ETH_RPC_SECONDARY": "https://eth-sec.example.com"}
    )
    adapter = EthereumAdapter(settings=settings)

    transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = "0x0000000000000000000000001111111111111111111111111111111111111111"
    to_topic = "0x000000000000000000000000" + SAMPLE_EVM_RECEIVER[2:].lower()

    mock_receipt = {
        "status": "0x1",
        "blockNumber": "0x12d6870",
        "blockHash": "0x" + "aa" * 32,
        "logs": [
            {
                "address": ETH_USDT_CONTRACT,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "0x0000000000000000000000000000000000000000000000000000000005f5e100",
                "logIndex": "0x0",
            }
        ],
    }

    async def mock_primary(url, **kwargs):
        req_json = kwargs.get("json", {})
        method = req_json.get("method")
        resp = MagicMock()
        resp.status_code = 200
        if method == "eth_getTransactionReceipt":
            resp.json.return_value = {"jsonrpc": "2.0", "result": mock_receipt}
        elif method == "eth_getTransactionByHash":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"blockNumber": "0x12d6870", "blockHash": "0x" + "aa" * 32},
            }
        elif method == "eth_getBlockByNumber":
            resp.json.return_value = {
                "jsonrpc": "2.0",
                "result": {"number": "0x12d6900", "hash": "0x" + "aa" * 32},
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary)
    adapter._client_secondary.post = AsyncMock(
        side_effect=httpx.ConnectTimeout("Secondary timeout")
    )

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_EVM_TX,
        expected_receiver=SAMPLE_EVM_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False


@pytest.mark.asyncio
async def test_tron_adapter_missing_secondary_fails_closed():
    """Verify TRON fails closed when secondary API is missing, forbidding single-provider GENUINE."""
    settings = _get_multichain_test_settings().model_copy(update={"TRON_API_SECONDARY": ""})
    adapter = TronAdapter(settings=settings)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "000000000000000000000000" + tron_base58_to_hex(SAMPLE_TRON_RECEIVER)[2:]
    from_topic = "0000000000000000000000001111111111111111111111111111111111111111"

    primary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "000000000000000000000000000000000000000000000000000000001dcd6500",
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "SUCCESS"}],
        "raw_data": {
            "contract": [
                {
                    "parameter": {
                        "value": {
                            "owner_address": "411111111111111111111111111111111111111111",
                            "to_address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                        }
                    }
                }
            ]
        },
    }

    async def mock_primary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = primary_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        elif "getnowblock" in url_str:
            resp.json.return_value = {
                "block_header": {"raw_data": {"number": 60_000_100}},
                "blockID": "0000000003938760" + "00" * 24,
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_primary_post)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.verification_result.decision_status == DecisionStatus.UNVERIFIABLE
    assert res.verification_result.reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False
    assert res.verdict_headline == "❌ UNVERIFIABLE"


@pytest.mark.asyncio
async def test_tron_adapter_identical_secondary_fails_closed():
    """Verify TRON fails closed when secondary API is identical to primary."""
    settings = _get_multichain_test_settings().model_copy(
        update={
            "TRON_API_PRIMARY": "https://api.trongrid.io",
            "TRON_API_SECONDARY": "https://api.trongrid.io/",
        }
    )
    adapter = TronAdapter(settings=settings)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "000000000000000000000000" + tron_base58_to_hex(SAMPLE_TRON_RECEIVER)[2:]
    from_topic = "0000000000000000000000001111111111111111111111111111111111111111"

    primary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "000000000000000000000000000000000000000000000000000000001dcd6500",
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "SUCCESS"}],
        "raw_data": {
            "contract": [
                {
                    "parameter": {
                        "value": {
                            "owner_address": "411111111111111111111111111111111111111111",
                            "to_address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                        }
                    }
                }
            ]
        },
    }

    async def mock_primary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = primary_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        elif "getnowblock" in url_str:
            resp.json.return_value = {
                "block_header": {"raw_data": {"number": 60_000_100}},
                "blockID": "0000000003938760" + "00" * 24,
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_primary_post)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False


@pytest.mark.asyncio
async def test_tron_adapter_unavailable_secondary_fails_closed():
    """Verify TRON fails closed when secondary provider is configured but unavailable / times out."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "000000000000000000000000" + tron_base58_to_hex(SAMPLE_TRON_RECEIVER)[2:]
    from_topic = "0000000000000000000000001111111111111111111111111111111111111111"

    primary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "000000000000000000000000000000000000000000000000000000001dcd6500",
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "SUCCESS"}],
        "raw_data": {
            "contract": [
                {
                    "parameter": {
                        "value": {
                            "owner_address": "411111111111111111111111111111111111111111",
                            "to_address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                        }
                    }
                }
            ]
        },
    }

    async def mock_primary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = primary_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        elif "getnowblock" in url_str:
            resp.json.return_value = {
                "block_header": {"raw_data": {"number": 60_000_100}},
                "blockID": "0000000003938760" + "00" * 24,
            }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=httpx.ConnectTimeout("Secondary down"))
    adapter._client_secondary.get = AsyncMock(side_effect=httpx.ConnectTimeout("Secondary down"))

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
    )

    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False


@pytest.mark.asyncio
async def test_tron_adapter_initial_resilience_429_failover_with_consensus_success():
    """Verify TRON initial 429 fails over to secondary safely, and independent dual-provider consensus confirms."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "000000000000000000000000" + tron_base58_to_hex(SAMPLE_TRON_RECEIVER)[2:]
    from_topic = "0000000000000000000000001111111111111111111111111111111111111111"

    valid_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "000000000000000000000000000000000000000000000000000000001dcd6500",
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "SUCCESS"}],
        "raw_data": {
            "contract": [
                {
                    "parameter": {
                        "value": {
                            "owner_address": "411111111111111111111111111111111111111111",
                            "to_address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                        }
                    }
                }
            ]
        },
    }

    # Primary returns 429 rate limit on initial calls, but succeeds when queried for consensus
    primary_call_count = 0

    async def mock_primary_post(url, **kwargs):
        nonlocal primary_call_count
        primary_call_count += 1
        url_str = str(url)
        # Fail initial queries with 429
        if primary_call_count <= 2:
            resp_429 = MagicMock()
            resp_429.status_code = 429
            resp_429.headers = {"Retry-After": "1"}
            resp_429.json.return_value = {"Error": "rate exceeded"}
            return resp_429

        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = valid_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        return resp

    async def mock_secondary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = valid_info
            # Primary has failed over to secondary. Now simulate primary recovering from 429 for the consensus check:
            adapter._executor_primary.circuit_breaker.reset()
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        return resp

    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "block_header": {"raw_data": {"number": 60_000_100}},
            "blockID": "0000000003938760" + "00" * 24,
        }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_get)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_get)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
    )

    # Initial data came from secondary failover
    assert res.finality_evidence.provider_evidence["initial_source"] == "secondary"
    # Primary independently confirmed consensus
    assert res.verification_result.rpc_agreement is True
    assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert res.is_finalized is True


@pytest.mark.asyncio
async def test_tron_adapter_initial_resilience_429_failover_with_consensus_failed_closed():
    """Verify TRON initial 429 fails over to secondary, but consensus fails closed if primary is still down."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    to_topic = "000000000000000000000000" + tron_base58_to_hex(SAMPLE_TRON_RECEIVER)[2:]
    from_topic = "0000000000000000000000001111111111111111111111111111111111111111"

    valid_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                "topics": [transfer_topic, from_topic, to_topic],
                "data": "000000000000000000000000000000000000000000000000000000001dcd6500",
            }
        ],
    }

    mock_tx_body = {
        "txID": SAMPLE_TRON_TX,
        "ret": [{"contractRet": "SUCCESS"}],
        "raw_data": {
            "contract": [
                {
                    "parameter": {
                        "value": {
                            "owner_address": "411111111111111111111111111111111111111111",
                            "to_address": tron_base58_to_hex(TRON_USDT_CONTRACT),
                        }
                    }
                }
            ]
        },
    }

    # Primary ALWAYS fails with 429
    async def mock_primary_post(url, **kwargs):
        resp_429 = MagicMock()
        resp_429.status_code = 429
        resp_429.headers = {"Retry-After": "1"}
        resp_429.json.return_value = {"Error": "rate exceeded"}
        return resp_429

    async def mock_secondary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = valid_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        elif "getnowblock" in url_str:
            resp.json.return_value = {
                "block_header": {"raw_data": {"number": 60_000_100}},
                "blockID": "0000000003938760" + "00" * 24,
            }
        return resp

    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "block_header": {"raw_data": {"number": 60_000_100}},
            "blockID": "0000000003938760" + "00" * 24,
        }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_get)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_get)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
    )

    # Initial data came from secondary failover
    assert res.finality_evidence.provider_evidence["initial_source"] == "secondary"
    # But primary was down, so consensus could NOT be established by two independent providers
    assert res.verification_result.rpc_agreement is False
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.final_reason_code == ReasonCode.RPC_UNAVAILABLE
    assert res.is_finalized is False


@pytest.mark.asyncio
async def test_tron_adapter_consensus_normalizes_hex_log_formatting():
    """Verify TRON dual-provider consensus accepts equivalent 40-char/0x-prefixed log hex."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    tron_usdt_hex42 = tron_base58_to_hex(TRON_USDT_CONTRACT)
    tron_usdt_hex40 = tron_usdt_hex42[2:]
    sender_hex42 = tron_base58_to_hex(SAMPLE_TRON_SENDER)
    recipient_hex42 = tron_base58_to_hex(SAMPLE_TRON_RECEIVER)
    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = sender_hex42[2:].zfill(64)
    to_topic = recipient_hex42[2:].zfill(64)
    data_hex = hex(250_000_000)[2:].zfill(64)

    primary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": None,
        "log": [
            {
                "address": tron_usdt_hex42,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": data_hex,
            }
        ],
    }
    secondary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": f"0x{tron_usdt_hex40.upper()}",
                "topics": [f"0x{transfer_topic.upper()}", f"0x{from_topic}", f"0x{to_topic}"],
                "data": f"0x{data_hex.upper()}",
            }
        ],
    }
    mock_tx_body = {"txID": SAMPLE_TRON_TX, "ret": None}

    async def mock_primary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = primary_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        return resp

    async def mock_secondary_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = secondary_info
        return resp

    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "block_header": {"raw_data": {"number": 60_000_100}},
            "blockID": "0000000003938760" + "00" * 24,
        }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_get)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_get)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
        expected_amount_usdt=Decimal("250.00"),
    )

    assert res.verification_result.rpc_agreement is True
    assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert res.is_finalized is True


@pytest.mark.asyncio
async def test_tron_adapter_malformed_block_headers_fail_closed_to_unverifiable():
    """Verify null or missing block_header fields yield UNVERIFIABLE without AttributeError."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_SECONDARY": "https://tron-sec.example.com"}
    )
    adapter = TronAdapter(settings=settings)

    tron_usdt_hex42 = tron_base58_to_hex(TRON_USDT_CONTRACT)
    sender_hex42 = tron_base58_to_hex(SAMPLE_TRON_SENDER)
    recipient_hex42 = tron_base58_to_hex(SAMPLE_TRON_RECEIVER)
    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = sender_hex42[2:].zfill(64)
    to_topic = recipient_hex42[2:].zfill(64)
    data_hex = hex(100_000_000)[2:].zfill(64)

    valid_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_usdt_hex42,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": data_hex,
            }
        ],
    }
    mock_tx_body = {"txID": SAMPLE_TRON_TX, "ret": [{"contractRet": "SUCCESS"}]}

    async def mock_post(url, **kwargs):
        url_str = str(url)
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in url_str:
            resp.json.return_value = valid_info
        elif "gettransactionbyid" in url_str:
            resp.json.return_value = mock_tx_body
        return resp

    async def mock_null_header_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"block_header": None}
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_null_header_get)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_null_header_get)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
        expected_amount_usdt=Decimal("100.00"),
    )

    assert res.verification_result.rpc_agreement is True
    assert res.verification_result.decision_status == DecisionStatus.MATCH_AWAITING_FINALITY
    assert res.finality_evidence.verification_status == FinalityStatus.UNVERIFIABLE
    assert res.finality_evidence.finalized_block_number is None
    assert res.final_status == DecisionStatus.UNVERIFIABLE
    assert res.is_finalized is False


def test_tron_adapter_skips_malformed_transfer_log_without_crashing():
    """Verify malformed TRC-20 Transfer logs are skipped rather than raising ValueError."""
    settings = _get_multichain_test_settings()
    adapter = TronAdapter(settings=settings)

    tron_usdt_hex42 = tron_base58_to_hex(TRON_USDT_CONTRACT)
    sender_hex42 = tron_base58_to_hex(SAMPLE_TRON_SENDER)
    recipient_hex42 = tron_base58_to_hex(SAMPLE_TRON_RECEIVER)
    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

    info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "log": [
            {
                "address": f"0x{tron_usdt_hex42[2:]}",
                "topics": [transfer_topic, "not-hex", "short"],
                "data": "zzzz",
            },
            {
                "address": f"0x{tron_usdt_hex42[2:]}",
                "topics": [
                    transfer_topic,
                    sender_hex42[2:].zfill(64),
                    recipient_hex42[2:].zfill(64),
                ],
                "data": hex(50_000_000)[2:].zfill(64),
            },
        ],
    }

    transfers, unapproved, zero_count = adapter._decode_tron_transfers(info)
    assert len(transfers) == 1
    assert transfers[0].amount_usdt == Decimal("50.00")
    assert unapproved == 0
    assert zero_count == 0


@pytest.mark.asyncio
async def test_tron_adapter_health_check_handles_null_header_safely():
    """Verify TronAdapter.health_check handles null block_header and sanitizes endpoint URL."""
    settings = _get_multichain_test_settings().model_copy(
        update={"TRON_API_PRIMARY": "https://user:secret@api.trongrid.io/token/abcdef1234567890"}
    )
    adapter = TronAdapter(settings=settings)

    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"block_header": None}
    adapter._client_primary.get = AsyncMock(return_value=resp)

    res = await adapter.health_check()
    assert res.health_state.value == "HEALTHY"
    assert res.block_height == 0
    assert res.latency_ms >= 0.0
    assert "secret" not in res.endpoint
    assert "abcdef1234567890" not in res.endpoint


@pytest.mark.asyncio
async def test_tron_adapter_api_key_not_leaked_to_non_trongrid_secondary_and_null_receipt_safe():
    """Verify TRON_PRO_API_KEY is sent only to TronGrid hosts and null receipt/log fields do not crash."""
    settings = _get_multichain_test_settings().model_copy(
        update={
            "TRON_API_PRIMARY": "https://api.trongrid.io",
            "TRON_API_SECONDARY": "https://tron-sec.example.com",
            "TRON_PRO_API_KEY": "super-secret-trongrid-key",
        }
    )
    adapter = TronAdapter(settings=settings)

    observed_primary_headers: list[dict[str, str]] = []
    observed_secondary_headers: list[dict[str, str]] = []

    tron_usdt_hex42 = tron_base58_to_hex(TRON_USDT_CONTRACT)
    sender_hex42 = tron_base58_to_hex(SAMPLE_TRON_SENDER)
    recipient_hex42 = tron_base58_to_hex(SAMPLE_TRON_RECEIVER)
    transfer_topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    from_topic = sender_hex42[2:].zfill(64)
    to_topic = recipient_hex42[2:].zfill(64)
    data_hex = hex(100_000_000)[2:].zfill(64)

    primary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": {"result": "SUCCESS"},
        "log": [
            {
                "address": tron_usdt_hex42,
                "topics": [transfer_topic, from_topic, to_topic],
                "data": data_hex,
            }
        ],
    }
    secondary_info = {
        "id": SAMPLE_TRON_TX,
        "blockNumber": 60_000_000,
        "receipt": None,
        "log": [
            {
                "address": f"0x{tron_usdt_hex42[2:]}",
                "topics": [transfer_topic, from_topic, to_topic],
                "data": data_hex,
            }
        ],
    }

    async def mock_primary_post(url, **kwargs):
        observed_primary_headers.append(dict(kwargs.get("headers") or {}))
        resp = MagicMock()
        resp.status_code = 200
        if "gettransactioninfobyid" in str(url):
            resp.json.return_value = primary_info
        else:
            resp.json.return_value = {"txID": SAMPLE_TRON_TX, "ret": [{"contractRet": "SUCCESS"}]}
        return resp

    async def mock_secondary_post(url, **kwargs):
        observed_secondary_headers.append(dict(kwargs.get("headers") or {}))
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = secondary_info
        return resp

    async def mock_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "block_header": {"raw_data": {"number": 60_000_100}},
            "blockID": "0000000003938760" + "00" * 24,
        }
        return resp

    adapter._client_primary.post = AsyncMock(side_effect=mock_primary_post)
    adapter._client_secondary.post = AsyncMock(side_effect=mock_secondary_post)
    adapter._client_primary.get = AsyncMock(side_effect=mock_get)
    adapter._client_secondary.get = AsyncMock(side_effect=mock_get)

    res = await adapter.verify_transaction(
        tx_hash=SAMPLE_TRON_TX,
        expected_receiver=SAMPLE_TRON_RECEIVER,
        expected_amount_usdt=Decimal("100.00"),
    )

    assert res.verification_result.rpc_agreement is True
    assert res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
    assert all(
        h.get("TRON-PRO-API-KEY") == "super-secret-trongrid-key" for h in observed_primary_headers
    )
    assert observed_secondary_headers
    assert all("TRON-PRO-API-KEY" not in h for h in observed_secondary_headers)

    # Also verify "log": None on both providers does not raise TypeError
    primary_info["log"] = None
    secondary_info["log"] = None
    res_null_logs = await adapter.verify_transaction(tx_hash=SAMPLE_TRON_TX)
    assert res_null_logs.verification_result.rpc_agreement is True
    assert (
        res_null_logs.verification_result.decision_status
        == DecisionStatus.NO_SUPPORTED_TOKEN_TRANSFER
    )
    assert adapter._normalize_tron_log_address("0x41" + "ab" * 19) == "41" + "41" + "ab" * 19
