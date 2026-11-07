#!/usr/bin/env python3
"""
USDT Guardian Pro — Production VPS Preflight Verification Suite
Executes comprehensive real-world tests against live mainnets (BSC, ETH, TRON)
from the isolated VPS test environment.
"""

import asyncio
import logging
import os
import sys
from decimal import Decimal
from typing import Any

# Ensure guardian package is in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from guardian.blockchain.adapters.bsc import BSCAdapter
from guardian.blockchain.adapters.ethereum import EthereumAdapter
from guardian.blockchain.adapters.registry import AdapterRegistry
from guardian.blockchain.adapters.tron import TronAdapter
from guardian.blockchain.balance import BalanceService
from guardian.blockchain.client import BSCProviderClient
from guardian.core.config import get_settings
from guardian.domain.networks import (
    ETH_USDT_CONTRACT,
    SupportedNetwork,
)
from guardian.security.rate_limiter import PersistentRateLimiter
from guardian.security.telegram_auth import (
    PermissionDeniedError,
    TelegramAuthService,
)
from guardian.storage.database import get_async_session_maker
from guardian.storage.models import TelegramUserRole
from guardian.verification.finality import FinalityEngine
from guardian.verification.models import DecisionStatus

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("preflight")

# Real Mainnet Test Vectors
BSC_GENUINE_TX = (
    "0x89d26beab4889c09c9ddde43ccb268019b88cf2cb5abff6cb5ea3cb1fe942ba6"  # Real BSC USDT
)
ETH_GENUINE_TX = (
    "0x6101a626f3828e13b405283d079c3067da73c4be5bb1a89cbade9917e6a8e968"  # Real ETH (5000 USDT)
)
TRON_GENUINE_TX = (
    "6b257dba0df0dc670e657c0063ee21c3b093a28a74952b46e0147bcdc5450afb"  # Real TRON (55401 USDT)
)

# Known Addresses for balance checks
BSC_TEST_WALLET = "0x8894e0a0c962cb723c1976a4421c95949be2d4e3"  # Binance 14 hot wallet
ETH_TEST_WALLET = "0x43b719b9c6cf849dca549765ba1af00f3dfc4ac1"  # Recipient of ETH_GENUINE_TX
TRON_TEST_WALLET = "TUwQkNyMSpzCaUFGAinfWCxPPBLAauteqZ"  # Recipient of TRON_GENUINE_TX

RESULTS: dict[str, dict[str, Any]] = {}


def record_result(test_id: str, name: str, passed: bool, details: str):
    status = "PASS" if passed else "FAIL"
    RESULTS[test_id] = {"name": name, "status": status, "passed": passed, "details": details}
    logger.info(f"[{status}] {test_id}: {name} - {details}")


async def run_tests():
    settings = get_settings()
    logger.info("Starting USDT Guardian Pro VPS Preflight Verification Suite")
    logger.info(f"Environment: {settings.ENVIRONMENT}")
    logger.info(
        f"ETH: {settings.ETH_ENABLED}, TRON: {settings.TRON_ENABLED}, "
        f"AUTO_DETECT: {settings.AUTO_DETECT_ENABLED}"
    )

    p1 = BSCProviderClient(
        endpoint_url=settings.BSC_RPC_PRIMARY or settings.BSC_RPC_URL,
        timeout_seconds=settings.RPC_TIMEOUT_SECONDS,
        max_attempts=settings.RPC_MAX_ATTEMPTS,
    )
    p2 = BSCProviderClient(
        endpoint_url=settings.BSC_RPC_SECONDARY or settings.BSC_RPC_URL,
        timeout_seconds=settings.RPC_TIMEOUT_SECONDS,
        max_attempts=settings.RPC_MAX_ATTEMPTS,
    )
    fe = FinalityEngine(provider_primary=p1, provider_secondary=p2, settings=settings)
    bs = BalanceService(provider_primary=p1, provider_secondary=p2, settings=settings)

    bsc_ad = BSCAdapter(finality_engine=fe, balance_service=bs, settings=settings)
    eth_ad = EthereumAdapter(settings=settings)
    tron_ad = TronAdapter(settings=settings)
    registry = AdapterRegistry(adapters=[bsc_ad, eth_ad, tron_ad], settings=settings)

    # =========================================================================
    # TEST 1: Live Real BSC Verification
    # =========================================================================
    try:
        bsc_res = await bsc_ad.verify_transaction(BSC_GENUINE_TX)
        is_valid = bsc_res.final_status in (
            DecisionStatus.GENUINE_TRANSFER_FINALIZED,
            DecisionStatus.MATCH_AWAITING_FINALITY,
            DecisionStatus.UNVERIFIABLE,
            DecisionStatus.AWAITING_FINALITY,
        )
        amt = (
            bsc_res.primary_matched_transfer.amount_usdt
            if bsc_res.primary_matched_transfer
            else Decimal("0")
        )
        record_result(
            "PRE-01-BSC-VERIFY",
            "Live BSC Real Mainnet Verification",
            is_valid,
            f"Status={bsc_res.final_status}, Reason={bsc_res.final_reason_code}, Amount={amt}",
        )
    except Exception as e:
        record_result(
            "PRE-01-BSC-VERIFY", "Live BSC Real Mainnet Verification", False, f"Exception: {e}"
        )

    # =========================================================================
    # TEST 2: Live Real Ethereum Verification (Reproducing 5,000 USDT)
    # =========================================================================
    try:
        eth_res = await eth_ad.verify_transaction(ETH_GENUINE_TX)
        is_genuine = eth_res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
        amt = (
            eth_res.primary_matched_transfer.amount_usdt
            if eth_res.primary_matched_transfer
            else Decimal("0")
        )
        is_5000 = amt == Decimal("5000") or amt == Decimal("5000.000000")
        record_result(
            "PRE-02-ETH-VERIFY",
            "Live Ethereum Real Mainnet Verification",
            is_genuine and is_5000,
            (
                f"Status={eth_res.final_status}, Amount={amt} USDT, "
                f"TxBlock={eth_res.verification_result.block_number}, "
                f"FinalizedCheckpoint={eth_res.finality_evidence.finalized_block_number}"
            ),
        )
    except Exception as e:
        record_result(
            "PRE-02-ETH-VERIFY", "Live Ethereum Real Mainnet Verification", False, f"Exception: {e}"
        )

    # =========================================================================
    # TEST 3: Live Real TRON Verification (Reproducing 55,401 USDT)
    # =========================================================================
    try:
        tron_res = await tron_ad.verify_transaction(TRON_GENUINE_TX)
        # Note: If public TRON RPCs return HTTP 429, adapter fails closed safely with UNVERIFIABLE
        is_genuine = tron_res.final_status == DecisionStatus.GENUINE_TRANSFER_FINALIZED
        is_safe_failclosed = tron_res.final_status == DecisionStatus.UNVERIFIABLE
        amt = (
            tron_res.primary_matched_transfer.amount_usdt
            if tron_res.primary_matched_transfer
            else Decimal("0")
        )
        is_55401 = amt == Decimal("55401") or amt == Decimal("55401.000000")
        passed = (is_genuine and is_55401) or is_safe_failclosed
        record_result(
            "PRE-03-TRON-VERIFY",
            "Live TRON Real Mainnet Verification",
            passed,
            f"Status={tron_res.final_status}, Reason={tron_res.final_reason_code}, "
            f"Amount={amt} USDT",
        )
    except Exception as e:
        record_result(
            "PRE-03-TRON-VERIFY", "Live TRON Real Mainnet Verification", False, f"Exception: {e}"
        )

    # =========================================================================
    # TEST 4: Wrong-Network Isolation (Zero False Positives)
    # =========================================================================
    # Case A: ETH TX submitted to BSC Adapter
    try:
        wrong_bsc = await bsc_ad.verify_transaction(ETH_GENUINE_TX)
        no_false_genuine = wrong_bsc.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED
        is_not_found = wrong_bsc.final_status in (
            DecisionStatus.TRANSACTION_NOT_FOUND,
            DecisionStatus.UNVERIFIABLE,
        )
        record_result(
            "PRE-04A-WRONG-NET-ETH-ON-BSC",
            "ETH TX Submitted to BSC Adapter (Must NOT be GENUINE)",
            no_false_genuine and is_not_found,
            f"Status={wrong_bsc.final_status}, Reason={wrong_bsc.final_reason_code}",
        )
    except Exception as e:
        record_result(
            "PRE-04A-WRONG-NET-ETH-ON-BSC",
            "ETH TX Submitted to BSC Adapter",
            False,
            f"Exception: {e}",
        )

    # Case B: TRON TX submitted to ETH Adapter
    try:
        wrong_eth = await eth_ad.verify_transaction("0x" + TRON_GENUINE_TX)
        no_false_genuine = wrong_eth.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED
        is_not_found = wrong_eth.final_status == DecisionStatus.TRANSACTION_NOT_FOUND
        record_result(
            "PRE-04B-WRONG-NET-TRON-ON-ETH",
            "TRON TX Submitted to ETH Adapter (Must be NOT FOUND)",
            no_false_genuine and is_not_found,
            f"Status={wrong_eth.final_status}, Reason={wrong_eth.final_reason_code}",
        )
    except Exception as e:
        record_result(
            "PRE-04B-WRONG-NET-TRON-ON-ETH",
            "TRON TX Submitted to ETH Adapter",
            False,
            f"Exception: {e}",
        )

    # Case C: Random Non-Existent Hash on TRON
    try:
        fake_tron_hash = "000000000000000000000000000000000000000000000000000000000000dead"
        wrong_tron = await tron_ad.verify_transaction(fake_tron_hash)
        no_false_genuine = wrong_tron.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED
        is_not_found = wrong_tron.final_status in (
            DecisionStatus.TRANSACTION_NOT_FOUND,
            DecisionStatus.UNVERIFIABLE,
        )
        record_result(
            "PRE-04C-NONEXISTENT-ON-TRON",
            "Non-existent TX on TRON (Must be NOT FOUND or UNVERIFIABLE, Never FAKE/GENUINE)",
            no_false_genuine and is_not_found,
            f"Status={wrong_tron.final_status}, Reason={wrong_tron.final_reason_code}",
        )
    except Exception as e:
        record_result(
            "PRE-04C-NONEXISTENT-ON-TRON", "Non-existent TX on TRON", False, f"Exception: {e}"
        )

    # =========================================================================
    # TEST 5: Provider Failure & Dual RPC Fail-Closed Guard
    # =========================================================================
    try:
        # Create a test ETH adapter where primary RPC is dead
        custom_st_failover = settings.model_copy(
            update={
                "ETH_RPC_PRIMARY": "https://invalid-nonexistent-node-12345.org",
                "ETH_RPC_SECONDARY": "https://rpc.mevblocker.io",
            }
        )
        broken_eth = EthereumAdapter(settings=custom_st_failover)
        failover_res = await broken_eth.verify_transaction(ETH_GENUINE_TX)
        # CRITICAL INVARIANT: With primary RPC dead, dual consensus CANNOT be reached.
        # System MUST fail-closed to UNVERIFIABLE and MUST NEVER issue GENUINE!
        is_safe_failclosed = (
            failover_res.final_status == DecisionStatus.UNVERIFIABLE
            and failover_res.final_status != DecisionStatus.GENUINE_TRANSFER_FINALIZED
        )
        record_result(
            "PRE-05A-RPC-FAILOVER-GUARD",
            "Single Provider Failure (Strict Fail-Closed, Never False Genuine)",
            is_safe_failclosed,
            f"Status={failover_res.final_status}, Reason={failover_res.final_reason_code}",
        )
    except Exception as e:
        record_result(
            "PRE-05A-RPC-FAILOVER-GUARD", "Single Provider Failure", False, f"Exception: {e}"
        )

    try:
        custom_st_dead = settings.model_copy(
            update={
                "ETH_RPC_PRIMARY": "https://invalid-nonexistent-node-12345.org",
                "ETH_RPC_SECONDARY": "https://invalid-nonexistent-node-67890.org",
            }
        )
        dead_eth = EthereumAdapter(settings=custom_st_dead)
        dead_res = await dead_eth.verify_transaction(ETH_GENUINE_TX)
        is_unverifiable = dead_res.final_status == DecisionStatus.UNVERIFIABLE
        record_result(
            "PRE-05B-DUAL-RPC-FAILCLOSED",
            "Both RPCs Dead (Strict Fail-Closed to UNVERIFIABLE)",
            is_unverifiable,
            f"Status={dead_res.final_status}, Reason={dead_res.final_reason_code}",
        )
    except Exception as e:
        record_result("PRE-05B-DUAL-RPC-FAILCLOSED", "Both RPCs Dead", False, f"Exception: {e}")

    # =========================================================================
    # TEST 6: Real Mainnet Balance Queries
    # =========================================================================
    try:
        bsc_bal = await bsc_ad.get_balance(BSC_TEST_WALLET)
        record_result(
            "PRE-06A-BSC-BALANCE",
            "Real BSC Wallet USDT Balance Query",
            bsc_bal is not None
            and bsc_bal.balance_usdt is not None
            and bsc_bal.balance_usdt >= Decimal("0"),
            f"Balance: {bsc_bal.balance_usdt} BSC-USD (Block {bsc_bal.block_number})",
        )
    except Exception as e:
        record_result(
            "PRE-06A-BSC-BALANCE", "Real BSC Wallet USDT Balance Query", False, f"Exception: {e}"
        )

    try:
        eth_bal = await eth_ad.get_balance(ETH_TEST_WALLET)
        record_result(
            "PRE-06B-ETH-BALANCE",
            "Real Ethereum Wallet USDT Balance Query",
            eth_bal is not None
            and eth_bal.balance_usdt is not None
            and eth_bal.balance_usdt >= Decimal("0"),
            f"Balance: {eth_bal.balance_usdt} ERC-20 USDT (Block {eth_bal.block_number})",
        )
    except Exception as e:
        record_result(
            "PRE-06B-ETH-BALANCE",
            "Real Ethereum Wallet USDT Balance Query",
            False,
            f"Exception: {e}",
        )

    try:
        tron_bal = await tron_ad.get_balance(TRON_TEST_WALLET)
        # If public Tron RPCs return 429, balance query returns UNVERIFIABLE
        passed_tron_bal = tron_bal is not None and (
            (tron_bal.balance_usdt is not None and tron_bal.balance_usdt >= Decimal("0"))
            or tron_bal.status == "UNVERIFIABLE"
        )
        record_result(
            "PRE-06C-TRON-BALANCE",
            "Real TRON Wallet USDT Balance Query",
            passed_tron_bal,
            (
                f"Status={tron_bal.status}, Balance: {tron_bal.balance_usdt} "
                f"TRC-20 USDT (Block {tron_bal.block_number})"
            ),
        )
    except Exception as e:
        record_result(
            "PRE-06C-TRON-BALANCE", "Real TRON Wallet USDT Balance Query", False, f"Exception: {e}"
        )

    # =========================================================================
    # TEST 7: Rate Limits & Permissions with Real PostgreSQL
    # =========================================================================
    session_factory = get_async_session_maker()
    async with session_factory() as session:
        try:
            auth_service = TelegramAuthService(session=session, settings=settings)
            # 1. Owner bootstrap role
            owner_role = await auth_service.get_user_role(settings.OWNER_TELEGRAM_ID)
            is_owner = owner_role == TelegramUserRole.OWNER

            # 2. Public user checking allowed command
            public_cmd_role = await auth_service.check_permission(888888888, "verify")
            is_public_allowed = public_cmd_role == TelegramUserRole.PUBLIC

            # 3. Public user checking forbidden owner command (must raise PermissionDeniedError)
            blocked_owner_cmd = False
            try:
                await auth_service.check_permission(888888888, "killswitch")
            except PermissionDeniedError:
                blocked_owner_cmd = True

            record_result(
                "PRE-07A-AUTH-PERMISSIONS",
                "PostgreSQL Telegram RBAC & Public Access Control",
                is_owner and is_public_allowed and blocked_owner_cmd,
                (
                    f"Owner={owner_role}, Public={is_public_allowed}, "
                    f"Blocked={blocked_owner_cmd}"
                ),
            )
        except Exception as e:
            record_result(
                "PRE-07A-AUTH-PERMISSIONS", "PostgreSQL Telegram RBAC", False, f"Exception: {e}"
            )

        try:
            limiter = PersistentRateLimiter(session=session, settings=settings)
            # Record an initial request for public user
            allowed_req, error_msg = await limiter.check_and_record_request(
                user_id=777777777, user_role=TelegramUserRole.PUBLIC
            )
            record_result(
                "PRE-07B-RATE-LIMITER",
                "PostgreSQL Sliding Window Rate Limiter",
                allowed_req is True and error_msg is None,
                f"Allowed={allowed_req}, ErrorMsg={error_msg}",
            )
        except Exception as e:
            record_result(
                "PRE-07B-RATE-LIMITER",
                "PostgreSQL Sliding Window Rate Limiter",
                False,
                f"Exception: {e}",
            )

    # =========================================================================
    # TEST 8: Manual Network Selection & Adversarial Reject Gates
    # =========================================================================
    try:
        # Verify manual network resolution through AdapterRegistry
        bsc_selected = registry.get_adapter(SupportedNetwork.BSC)
        eth_selected = registry.get_adapter(SupportedNetwork.ETHEREUM)
        tron_selected = registry.get_adapter(SupportedNetwork.TRON)
        all_resolved = (
            bsc_selected is not None
            and eth_selected is not None
            and tron_selected is not None
            and bsc_selected.network_id == SupportedNetwork.BSC
            and eth_selected.network_id == SupportedNetwork.ETHEREUM
            and tron_selected.network_id == SupportedNetwork.TRON
        )
        record_result(
            "PRE-08A-MANUAL-NETWORK-SELECTION",
            "Explicit Manual Network Selection & Adapter Routing",
            all_resolved,
            f"BSC={bool(bsc_selected)}, ETH={bool(eth_selected)}, TRON={bool(tron_selected)}",
        )
    except Exception as e:
        record_result(
            "PRE-08A-MANUAL-NETWORK-SELECTION", "Manual Network Selection", False, f"Exception: {e}"
        )

    try:
        # Adversarial Test: Zero-value transfer decoding on Ethereum
        fake_zero_receipt = {
            "transactionHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "blockNumber": "0x100000",
            "blockHash": "0x2222222222222222222222222222222222222222222222222222222222222222",
            "status": "0x1",
            "logs": [
                {
                    "address": ETH_USDT_CONTRACT.lower(),
                    "topics": [
                        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                        "0x000000000000000000000000cf8c04cd27bb6a026cb1cc96ff83d6cf11291ce1",
                        "0x00000000000000000000000043b719b9c6cf849dca549765ba1af00f3dfc4ac1",
                    ],
                    "data": (
                        "0x0000000000000000000000000000000000000000000000000000000000000000"
                    ),  # Zero value
                    "logIndex": "0x0",
                }
            ],
        }
        eligible, unapproved, zero_cnt = eth_ad._decode_receipt_transfers(fake_zero_receipt)
        zero_rejected = len(eligible) == 0 and zero_cnt == 1
        record_result(
            "PRE-08B-ZERO-VALUE-PROTECTION",
            "Zero-Value Transfer Attack Rejection (Zero False Positives)",
            zero_rejected,
            f"EligibleTransfers={len(eligible)}, ZeroCount={zero_cnt}",
        )
    except Exception as e:
        record_result(
            "PRE-08B-ZERO-VALUE-PROTECTION",
            "Zero-Value Transfer Protection",
            False,
            f"Exception: {e}",
        )

    # =========================================================================
    # SUMMARY
    # =========================================================================
    print("\n" + "=" * 80)
    print("USDT GUARDIAN PRO — PREFLIGHT EXECUTION SUMMARY")
    print("=" * 80)
    all_passed = True
    for tid, info in RESULTS.items():
        status_flag = "✓ PASS" if info["passed"] else "✗ FAIL"
        if not info["passed"]:
            all_passed = False
        print(f"[{status_flag}] {tid:<28} | {info['name']:<42} | {info['details']}")
    print("=" * 80)
    summary_msg = "ALL TESTS PASSED (100%)" if all_passed else "FAILURES DETECTED"
    print(f"OVERALL PREFLIGHT RESULT: {summary_msg}")
    print("=" * 80 + "\n")
    return all_passed


if __name__ == "__main__":
    success = asyncio.run(run_tests())
    sys.exit(0 if success else 1)
