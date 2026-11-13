#!/usr/bin/env python3
"""
USDT Guardian Pro — Non-Owner Telegram Interaction & Network Selection Verification
Executes real simulation of non-owner public user interactions through aiogram
handlers, verifying button generation, callback routing, and final message rendering.
"""

import asyncio
import logging
import os
import sys
from unittest.mock import AsyncMock, MagicMock

# Setup paths
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from aiogram.exceptions import TelegramBadRequest
from aiogram.fsm.context import FSMContext
from aiogram.fsm.storage.memory import MemoryStorage, StorageKey
from aiogram.types import CallbackQuery, Chat, Message, User
from sqlalchemy import text

from apps.telegram_bot.handlers.verification import cb_select_verification_network
from apps.telegram_bot.keyboards import get_network_selection_keyboard
from guardian.blockchain.adapters.bsc import BSCAdapter
from guardian.blockchain.adapters.ethereum import EthereumAdapter
from guardian.blockchain.adapters.registry import AdapterRegistry
from guardian.blockchain.adapters.tron import TronAdapter
from guardian.blockchain.balance import BalanceService
from guardian.blockchain.client import BSCProviderClient
from guardian.core.config import get_settings
from guardian.security.callback_service import CallbackTokenService
from guardian.storage.database import get_async_session_maker
from guardian.storage.models import TelegramUserRole
from guardian.verification.finality import FinalityEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("telegram_staging_preflight")

ETH_GENUINE_TX = "0x6101a626f3828e13b405283d079c3067da73c4be5bb1a89cbade9917e6a8e968"
TRON_GENUINE_TX = "6b257dba0df0dc670e657c0063ee21c3b093a28a74952b46e0147bcdc5450afb"
INCIDENT_BSC_TX = "0xf190e810e5e038e330bac2a370435a0f44f2f0ecdf1ddf37efeb55e963cb9e42"


async def run_telegram_preflight():
    settings = get_settings()
    logger.info("Initializing Telegram staging preflight checks...")
    session_factory = get_async_session_maker()

    # Build adapters
    p1 = BSCProviderClient(settings.BSC_RPC_PRIMARY or settings.BSC_RPC_URL)
    p2 = BSCProviderClient(settings.BSC_RPC_SECONDARY or settings.BSC_RPC_URL)
    fe = FinalityEngine(provider_primary=p1, provider_secondary=p2, settings=settings)
    bs = BalanceService(provider_primary=p1, provider_secondary=p2, settings=settings)

    bsc_ad = BSCAdapter(finality_engine=fe, balance_service=bs, settings=settings)
    eth_ad = EthereumAdapter(settings=settings)
    tron_ad = TronAdapter(settings=settings)
    registry = AdapterRegistry(adapters=[bsc_ad, eth_ad, tron_ad], settings=settings)

    storage = MemoryStorage()
    results = []

    # Clean rate limit and lock tables to prevent interference across test runs
    async with session_factory() as session:
        await session.execute(
            text("TRUNCATE TABLE rate_limit_entries, active_verification_locks CASCADE;")
        )
        await session.commit()

    # -------------------------------------------------------------------------
    # TEST 1: Keyboard Structure - All 3 Network Buttons Present
    # -------------------------------------------------------------------------
    kb = get_network_selection_keyboard(token="test_tok_123")
    buttons = [btn for row in kb.inline_keyboard for btn in row]
    btn_texts = [b.text for b in buttons]
    btn_cbs = [b.callback_data for b in buttons]

    has_bep20 = "BEP-20" in btn_texts and "net:bsc:test_tok_123" in btn_cbs
    has_erc20 = "ERC-20" in btn_texts and "net:ethereum:test_tok_123" in btn_cbs
    has_trc20 = "TRC-20" in btn_texts and "net:tron:test_tok_123" in btn_cbs
    has_cancel = "Cancel" in btn_texts

    t1_pass = has_bep20 and has_erc20 and has_trc20 and has_cancel
    results.append(
        (
            "TG-01-KEYBOARD-BUTTONS",
            "Three Network Selection Buttons (BEP-20, ERC-20, TRC-20)",
            t1_pass,
            f"Buttons: {btn_texts}",
        )
    )

    # -------------------------------------------------------------------------
    # TEST 2: Non-Owner Public User clicks ERC-20 Button with Real ETH TX
    # -------------------------------------------------------------------------
    UID_2 = 888777002
    user_2 = User(id=UID_2, is_bot=False, first_name="User2", username="user2")
    chat_2 = Chat(id=UID_2, type="private")
    async with session_factory() as session:
        tok_svc = CallbackTokenService(session)
        token_eth = await tok_svc.create_token(
            action="net",
            user_id=UID_2,
            payload={"tx_hash": ETH_GENUINE_TX},
            ttl_seconds=300,
        )

        mock_msg = MagicMock(spec=Message)
        mock_msg.message_id = 101
        mock_msg.chat = chat_2
        mock_msg.from_user = user_2
        mock_msg.edit_text = AsyncMock()
        mock_msg.reply = AsyncMock()

        cb_query_eth = MagicMock(spec=CallbackQuery)
        cb_query_eth.id = "cb_eth_01"
        cb_query_eth.from_user = user_2
        cb_query_eth.data = f"net:ethereum:{token_eth}"
        cb_query_eth.message = mock_msg
        cb_query_eth.answer = AsyncMock()

        fsm_key_2 = StorageKey(bot_id=1, chat_id=UID_2, user_id=UID_2)
        fsm_ctx_2 = FSMContext(storage=storage, key=fsm_key_2)

        await cb_select_verification_network(
            callback=cb_query_eth,
            finality_engine=fe,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            adapter_registry=registry,
            user_id=UID_2,
            state=fsm_ctx_2,
        )

        sent_calls = mock_msg.reply.call_args_list or mock_msg.edit_text.call_args_list
        sent_texts = [str(c[0][0]) if c[0] else str(c[1].get("text", "")) for c in sent_calls]
        full_output = " ".join(sent_texts)

        is_genuine = "GENUINE" in full_output or "5,000" in full_output or "5000" in full_output
        results.append(
            (
                "TG-02-NON-OWNER-ETH-CALLBACK",
                "Non-Owner User Clicks ERC-20 Network Button",
                is_genuine,
                f"Output snippet: {full_output[:120]}...",
            )
        )

    # -------------------------------------------------------------------------
    # TEST 3: Non-Owner Public User clicks TRC-20 Button with Real TRON TX
    # -------------------------------------------------------------------------
    UID_3 = 888777003
    user_3 = User(id=UID_3, is_bot=False, first_name="User3", username="user3")
    chat_3 = Chat(id=UID_3, type="private")
    async with session_factory() as session:
        tok_svc = CallbackTokenService(session)
        token_tron = await tok_svc.create_token(
            action="net",
            user_id=UID_3,
            payload={"tx_hash": TRON_GENUINE_TX},
            ttl_seconds=300,
        )

        mock_msg_tron = MagicMock(spec=Message)
        mock_msg_tron.message_id = 102
        mock_msg_tron.chat = chat_3
        mock_msg_tron.from_user = user_3
        mock_msg_tron.edit_text = AsyncMock()
        mock_msg_tron.reply = AsyncMock()

        cb_query_tron = MagicMock(spec=CallbackQuery)
        cb_query_tron.id = "cb_tron_01"
        cb_query_tron.from_user = user_3
        cb_query_tron.data = f"net:tron:{token_tron}"
        cb_query_tron.message = mock_msg_tron
        cb_query_tron.answer = AsyncMock()

        fsm_key_3 = StorageKey(bot_id=1, chat_id=UID_3, user_id=UID_3)
        fsm_ctx_3 = FSMContext(storage=storage, key=fsm_key_3)

        await cb_select_verification_network(
            callback=cb_query_tron,
            finality_engine=fe,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            adapter_registry=registry,
            user_id=UID_3,
            state=fsm_ctx_3,
        )

        sent_calls_tron = (
            mock_msg_tron.reply.call_args_list or mock_msg_tron.edit_text.call_args_list
        )
        sent_texts_tron = [
            str(c[0][0]) if c[0] else str(c[1].get("text", "")) for c in sent_calls_tron
        ]
        full_output_tron = " ".join(sent_texts_tron)

        is_tron_safe = (
            "55,401" in full_output_tron
            or "55401" in full_output_tron
            or "UNVERIFIABLE" in full_output_tron
            or "GENUINE" in full_output_tron
        ) and "FAKE" not in full_output_tron
        results.append(
            (
                "TG-03-NON-OWNER-TRON-CALLBACK",
                "Non-Owner User Clicks TRC-20 Network Button",
                is_tron_safe,
                f"Output snippet: {full_output_tron[:120]}...",
            )
        )

    # -------------------------------------------------------------------------
    # TEST 4: Wrong Network Button Selection (TRON TX sent to ERC-20 Button)
    # -------------------------------------------------------------------------
    UID_4 = 888777004
    user_4 = User(id=UID_4, is_bot=False, first_name="User4", username="user4")
    chat_4 = Chat(id=UID_4, type="private")
    async with session_factory() as session:
        tok_svc = CallbackTokenService(session)
        token_wrong = await tok_svc.create_token(
            action="net",
            user_id=UID_4,
            payload={"tx_hash": "0x" + TRON_GENUINE_TX},
            ttl_seconds=300,
        )

        mock_msg_wrong = MagicMock(spec=Message)
        mock_msg_wrong.message_id = 103
        mock_msg_wrong.chat = chat_4
        mock_msg_wrong.from_user = user_4
        mock_msg_wrong.edit_text = AsyncMock()
        mock_msg_wrong.reply = AsyncMock()

        cb_query_wrong = MagicMock(spec=CallbackQuery)
        cb_query_wrong.id = "cb_wrong_01"
        cb_query_wrong.from_user = user_4
        cb_query_wrong.data = f"net:ethereum:{token_wrong}"
        cb_query_wrong.message = mock_msg_wrong
        cb_query_wrong.answer = AsyncMock()

        fsm_key_4 = StorageKey(bot_id=1, chat_id=UID_4, user_id=UID_4)
        fsm_ctx_4 = FSMContext(storage=storage, key=fsm_key_4)

        await cb_select_verification_network(
            callback=cb_query_wrong,
            finality_engine=fe,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            adapter_registry=registry,
            user_id=UID_4,
            state=fsm_ctx_4,
        )

        sent_calls_wrong = (
            mock_msg_wrong.reply.call_args_list or mock_msg_wrong.edit_text.call_args_list
        )
        sent_texts_wrong = [
            str(c[0][0]) if c[0] else str(c[1].get("text", "")) for c in sent_calls_wrong
        ]
        full_output_wrong = " ".join(sent_texts_wrong)

        is_not_found = (
            "TRANSACTION NOT FOUND" in full_output_wrong or "NOT FOUND" in full_output_wrong
        )
        no_fake = "COUNTERFEIT" not in full_output_wrong and "FAKE" not in full_output_wrong
        results.append(
            (
                "TG-04-WRONG-NETWORK-CLICK",
                "Non-Owner Clicks Wrong Network (TRON TX on ERC-20)",
                is_not_found and no_fake,
                f"Output snippet: {full_output_wrong[:120]}...",
            )
        )

    # -------------------------------------------------------------------------
    # TEST 5: Real User Incident TXID on BSC with TelegramBadRequest simulation
    # -------------------------------------------------------------------------
    UID_5 = 888777005
    user_5 = User(id=UID_5, is_bot=False, first_name="User5", username="user5")
    chat_5 = Chat(id=UID_5, type="private")
    async with session_factory() as session:
        tok_svc = CallbackTokenService(session)
        token_inc = await tok_svc.create_token(
            action="net",
            user_id=UID_5,
            payload={"tx_hash": INCIDENT_BSC_TX},
            ttl_seconds=300,
        )

        mock_msg_inc = MagicMock(spec=Message)
        mock_msg_inc.message_id = 104
        mock_msg_inc.chat = chat_5
        mock_msg_inc.from_user = user_5

        call_count = 0

        async def edit_with_conflict(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise TelegramBadRequest(
                    method="editMessageText",
                    message="Bad Request: message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message",
                )
            return mock_msg_inc

        mock_msg_inc.edit_text = AsyncMock(side_effect=edit_with_conflict)
        mock_msg_inc.reply = AsyncMock()

        cb_query_inc = MagicMock(spec=CallbackQuery)
        cb_query_inc.id = "cb_inc_01"
        cb_query_inc.from_user = user_5
        cb_query_inc.data = f"net:bsc:{token_inc}"
        cb_query_inc.message = mock_msg_inc
        cb_query_inc.answer = AsyncMock()

        fsm_key_5 = StorageKey(bot_id=1, chat_id=UID_5, user_id=UID_5)
        fsm_ctx_5 = FSMContext(storage=storage, key=fsm_key_5)

        await cb_select_verification_network(
            callback=cb_query_inc,
            finality_engine=fe,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            adapter_registry=registry,
            user_id=UID_5,
            state=fsm_ctx_5,
        )

        sent_calls_inc = mock_msg_inc.reply.call_args_list or mock_msg_inc.edit_text.call_args_list
        sent_texts_inc = [
            str(c[0][0]) if c[0] else str(c[1].get("text", "")) for c in sent_calls_inc
        ]
        full_output_inc = " ".join(sent_texts_inc)

        is_genuine_bsc = "GENUINE" in full_output_inc and "100" in full_output_inc
        no_prov_err = (
            "Verification Error: An error occurred querying blockchain providers"
            not in full_output_inc
        )

        results.append(
            (
                "TG-05-INCIDENT-TX-BSC-VERIFY",
                "Incident BSC TXID + TelegramBadRequest Resilience",
                is_genuine_bsc and no_prov_err,
                f"Output snippet: {full_output_inc[:120]}...",
            )
        )

    # -------------------------------------------------------------------------
    # TEST 6: Real User Incident BSC TXID sent to ERC-20 (Wrong Network)
    # -------------------------------------------------------------------------
    UID_6 = 888777006
    user_6 = User(id=UID_6, is_bot=False, first_name="User6", username="user6")
    chat_6 = Chat(id=UID_6, type="private")
    async with session_factory() as session:
        tok_svc = CallbackTokenService(session)
        token_inc_eth = await tok_svc.create_token(
            action="net",
            user_id=UID_6,
            payload={"tx_hash": INCIDENT_BSC_TX},
            ttl_seconds=300,
        )

        mock_msg_eth_wrong = MagicMock(spec=Message)
        mock_msg_eth_wrong.message_id = 105
        mock_msg_eth_wrong.chat = chat_6
        mock_msg_eth_wrong.from_user = user_6
        mock_msg_eth_wrong.edit_text = AsyncMock()
        mock_msg_eth_wrong.reply = AsyncMock()

        cb_query_eth_wrong = MagicMock(spec=CallbackQuery)
        cb_query_eth_wrong.id = "cb_eth_wrong_01"
        cb_query_eth_wrong.from_user = user_6
        cb_query_eth_wrong.data = f"net:ethereum:{token_inc_eth}"
        cb_query_eth_wrong.message = mock_msg_eth_wrong
        cb_query_eth_wrong.answer = AsyncMock()

        fsm_key_6 = StorageKey(bot_id=1, chat_id=UID_6, user_id=UID_6)
        fsm_ctx_6 = FSMContext(storage=storage, key=fsm_key_6)

        await cb_select_verification_network(
            callback=cb_query_eth_wrong,
            finality_engine=fe,
            user_role=TelegramUserRole.PUBLIC,
            db_session=session,
            adapter_registry=registry,
            user_id=UID_6,
            state=fsm_ctx_6,
        )

        sent_calls_eth_wrong = (
            mock_msg_eth_wrong.reply.call_args_list or mock_msg_eth_wrong.edit_text.call_args_list
        )
        sent_texts_eth_wrong = [
            str(c[0][0]) if c[0] else str(c[1].get("text", "")) for c in sent_calls_eth_wrong
        ]
        full_output_eth_wrong = " ".join(sent_texts_eth_wrong)

        is_not_found_eth = (
            "TRANSACTION NOT FOUND" in full_output_eth_wrong and "Ethereum" in full_output_eth_wrong
        )

        results.append(
            (
                "TG-06-INCIDENT-TX-ETH-NOT-FOUND",
                "Incident BSC TXID on Ethereum gives NOT FOUND + Switcher",
                is_not_found_eth,
                f"Output snippet: {full_output_eth_wrong[:120]}...",
            )
        )

    # Print summary
    print("\n" + "=" * 80)
    print("TELEGRAM BOT STAGING INTERACTION SUITE — RESULTS")
    print("=" * 80)
    all_ok = True
    for tid, name, passed, detail in results:
        status_flag = "✓ PASS" if passed else "✗ FAIL"
        if not passed:
            all_ok = False
        print(f"[{status_flag}] {tid:<32} | {name:<50} | {detail}")
    print("=" * 80)
    summary_msg = "ALL TESTS PASSED (100%)" if all_ok else "FAILURES DETECTED"
    print(f"OVERALL TELEGRAM STAGING RESULT: {summary_msg}")
    print("=" * 80 + "\n")
    return all_ok


if __name__ == "__main__":
    success = asyncio.run(run_telegram_preflight())
    sys.exit(0 if success else 1)
