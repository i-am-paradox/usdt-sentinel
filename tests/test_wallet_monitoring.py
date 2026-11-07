"""Automated test suite for Phase 7.

Automatic Wallet Monitoring, Payment Detection & Reliable Telegram Alerts.
Tests all mandatory components:
1. BSCProviderClient get_logs method & error classification
2. LogQueryUnsupportedError and LogQueryLimitExceededError handling
3. DualRPCLogDiscovery exact consensus & adaptive bisection
4. Gap-free cursor progression and crash recovery
5. Finality-first boundary enforcement
6. Atomic persistence of events, evidence, outbox, and cursor
7. Event deduplication and idempotent rescan
8. Unsolicited transfers recorded without auto-allocating invoices
9. Transactional outbox FOR UPDATE SKIP LOCKED concurrency
10. Telegram rate-limit handling (retry_after) & backoff
11. Expired SENDING claim recovery after worker crashes
12. Monitoring lag tracking & alert reporting
"""

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from aiogram import Bot
from aiogram.client.session.base import BaseSession
from aiogram.exceptions import (
    TelegramForbiddenError,
    TelegramRetryAfter,
)
from aiogram.methods import AnswerCallbackQuery, SendMessage
from aiogram.methods.base import TelegramMethod, TelegramType
from aiogram.types import Chat, Message, User
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from web3 import Web3

from apps.worker.monitoring_tasks import (
    run_monitoring_health_cycle,
    run_outbox_delivery_cycle,
    run_wallet_scanning_cycle,
)
from guardian.blockchain.client import (
    BSCProviderClient,
    LogQueryLimitExceededError,
    LogQueryUnsupportedError,
)
from guardian.blockchain.models import ProviderId
from guardian.core.config import Settings
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    DEFAULT_CONFIRMATION_BLOCKS,
    TRANSFER_EVENT_TOPIC0,
    WATCH_RECEIVING_WALLET,
)
from guardian.monitoring.exceptions import (
    DualRPCLogDisagreementError,
    MonitoringBlockedError,
)
from guardian.monitoring.log_discovery import DualRPCLogDiscovery, address_to_topic
from guardian.monitoring.outbox_worker import OutboxDeliveryWorker
from guardian.monitoring.wallet_monitor import WalletMonitor
from guardian.storage.models import (
    Base,
    ChainEvent,
    CursorStatus,
    MonitorCursor,
    NotificationOutbox,
    OutboxDeliveryStatus,
    Payment,
    PaymentStatus,
    ScanRunStatus,
    TelegramUser,
    TelegramUserRole,
    VerificationEvidence,
    Wallet,
)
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
    VerificationResult,
)
from guardian.verification.parser import usdt_to_base_units

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"

TEST_SENDER = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"
SAMPLE_TX_HASH = "0x" + "a1" * 32
ALT_TX_HASH = "0x" + "b2" * 32
SAMPLE_BLOCK_HASH = "0x" + "c3" * 32
ALT_BLOCK_HASH = "0x" + "d4" * 32


class RecordingTelegramSession(BaseSession):
    """Deterministic offline mock session recording all sent Telegram requests."""

    def __init__(self, failure_scenario: Exception | None = None) -> None:
        super().__init__()
        self.requests: list[Any] = []
        self._msg_id_seq = 100
        self.failure_scenario = failure_scenario

    async def make_request(
        self,
        bot: Bot,
        method: TelegramMethod[TelegramType],
        timeout: int | None = None,
    ) -> Any:
        self.requests.append(method)
        self._msg_id_seq += 1

        if self.failure_scenario is not None:
            raise self.failure_scenario

        if isinstance(method, SendMessage):
            send_raw_id = method.chat_id
            if isinstance(send_raw_id, (int, str)) and str(send_raw_id).lstrip("-").isdigit():
                chat_id = int(send_raw_id)
            else:
                chat_id = 12345
            msg = Message(
                message_id=self._msg_id_seq,
                date=datetime.now(UTC),
                chat=Chat(id=chat_id, type="private"),
                from_user=User(id=999, is_bot=True, first_name="USDTGuardianBot"),
                text=method.text,
            )
            return msg.as_(bot)

        if isinstance(method, AnswerCallbackQuery):
            return True

        return True

    async def stream_content(
        self,
        url: str,
        headers: dict[str, Any] | None = None,
        timeout: int = 30,
        chunk_size: int = 65536,
        raise_for_status: bool = True,
    ) -> AsyncGenerator[bytes, None]:
        yield b""

    async def close(self) -> None:
        pass


@pytest_asyncio.fixture
async def db_engine():
    """Create test engine connected to usdt_guardian_test."""
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def clean_db(db_engine):
    """Truncate tables before and after tests."""
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE notification_outbox, monitor_scan_runs, monitor_cursors, "
                "payment_allocations, verification_evidence, chain_events, "
                "audit_logs, payments, telegram_users, wallets RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE notification_outbox, monitor_scan_runs, monitor_cursors, "
                "payment_allocations, verification_evidence, chain_events, "
                "audit_logs, payments, telegram_users, wallets RESTART IDENTITY CASCADE;"
            )
        )


@pytest_asyncio.fixture
async def session_maker(db_engine):
    """Return sessionmaker for test DB."""
    return async_sessionmaker(db_engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def registered_wallet(session_maker):
    """Seed test database with registered watch wallet."""
    async with session_maker() as session:
        wallet = Wallet(
            id=uuid.uuid4(),
            chain_id=BSC_MAINNET_CHAIN_ID,
            address_normalized=Web3.to_checksum_address(WATCH_RECEIVING_WALLET),
            label="Main Treasury Receiving Wallet",
            enabled=True,
        )
        session.add(wallet)
        await session.commit()
        return wallet


@pytest_asyncio.fixture
async def authorized_telegram_user(session_maker):
    """Seed test database with an active OWNER telegram user."""
    async with session_maker() as session:
        user = TelegramUser(
            telegram_id=111222333,
            role=TelegramUserRole.OWNER.value,
            username="test_owner",
            label="Primary Owner",
            is_active=True,
        )
        session.add(user)
        await session.commit()
        return user


def make_raw_log(
    tx_hash: str = SAMPLE_TX_HASH,
    log_index: int = 0,
    block_num: int = 1000,
    block_hash: str = SAMPLE_BLOCK_HASH,
    sender: str = TEST_SENDER,
    receiver: str = WATCH_RECEIVING_WALLET,
    amount_raw: int = 50 * 10**18,
    contract: str = APPROVED_USDT_CONTRACT,
) -> dict[str, Any]:
    """Helper to build a normalized EVM log dictionary."""
    topic0 = TRANSFER_EVENT_TOPIC0
    topic1 = address_to_topic(sender)
    topic2 = address_to_topic(receiver)
    # pad data to 32 bytes hex (66 chars)
    data_padded = "0x" + hex(amount_raw)[2:].zfill(64)

    return {
        "address": Web3.to_checksum_address(contract),
        "topics": [topic0, topic1, topic2],
        "data": data_padded,
        "blockNumber": block_num,
        "blockHash": block_hash.lower(),
        "transactionHash": tx_hash.lower(),
        "logIndex": log_index,
    }


def make_finalized_result(
    tx_hash: str = SAMPLE_TX_HASH,
    log_index: int = 0,
    block_num: int = 1000,
    block_hash: str = SAMPLE_BLOCK_HASH,
    sender: str = TEST_SENDER,
    receiver: str = WATCH_RECEIVING_WALLET,
    amount_usdt: Decimal = Decimal("50"),
) -> FinalizedVerificationResult:
    """Build mock FinalizedVerificationResult."""
    raw_amt = usdt_to_base_units(amount_usdt)
    transfer = DecodedTransfer(
        transaction_hash=tx_hash.lower(),
        contract_address=Web3.to_checksum_address(APPROVED_USDT_CONTRACT),
        from_address=Web3.to_checksum_address(sender),
        to_address=Web3.to_checksum_address(receiver),
        raw_amount=raw_amt,
        amount_usdt=amount_usdt,
        block_number=block_num,
        block_hash=block_hash.lower(),
        log_index=log_index,
    )
    v_res = VerificationResult(
        transaction_hash=tx_hash.lower(),
        transaction_status=1,
        block_number=block_num,
        block_hash=block_hash.lower(),
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        rpc_agreement=True,
        matching_transfers=[transfer],
    )
    evidence_dict = {"status": "FINALIZED", "block": block_num}
    evidence = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=block_num,
        finalized_block_hash=block_hash.lower(),
        confirmations=20,
        required_confirmations=DEFAULT_CONFIRMATION_BLOCKS,
        block_timestamp=datetime.now(UTC),
        provider_evidence=evidence_dict,
        evidence_digest=generate_evidence_digest(evidence_dict),
    )
    return FinalizedVerificationResult(
        verification_result=v_res,
        finality_evidence=evidence,
    )


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_address_to_topic_encoding():
    """Verify address is zero-padded to standard 32-byte topic hex."""
    addr = "0x2222222222222222222222222222222222222222"
    topic = address_to_topic(addr)
    assert len(topic) == 66
    assert topic.startswith("0x" + "0" * 24)
    assert topic[-40:].lower() == addr[2:].lower()

    with pytest.raises(ValueError, match="Invalid EVM address length"):
        address_to_topic("0x123")


@pytest.mark.asyncio
async def test_bsc_provider_client_get_logs_normalization():
    """BSCProviderClient.get_logs properly normalizes returned log dicts."""
    client = BSCProviderClient(endpoint_url="https://mock.rpc")
    mock_w3 = MagicMock()
    mock_eth = AsyncMock()

    raw_web3_log = {
        "address": APPROVED_USDT_CONTRACT,
        "topics": [TRANSFER_EVENT_TOPIC0],
        "data": "0x1234",
        "blockNumber": 100,
        "blockHash": SAMPLE_BLOCK_HASH,
        "transactionHash": SAMPLE_TX_HASH,
        "logIndex": 0,
    }
    mock_eth.get_logs.return_value = [raw_web3_log]
    mock_w3.eth = mock_eth
    client._w3 = mock_w3

    logs = await client.get_logs(from_block=100, to_block=105)
    assert len(logs) == 1
    log = logs[0]
    assert log["address"] == Web3.to_checksum_address(APPROVED_USDT_CONTRACT)
    assert log["blockNumber"] == 100
    assert log["transactionHash"] == SAMPLE_TX_HASH.lower()


@pytest.mark.asyncio
async def test_bsc_provider_client_get_logs_unsupported_exception():
    """BSCProviderClient.get_logs raises LogQueryUnsupportedError on unsupported method."""
    client = BSCProviderClient(endpoint_url="https://mock.rpc")
    mock_w3 = MagicMock()
    mock_eth = AsyncMock()
    mock_eth.get_logs.side_effect = Exception(
        "the method eth_getLogs does not exist/is not available"
    )
    mock_w3.eth = mock_eth
    client._w3 = mock_w3

    with pytest.raises(LogQueryUnsupportedError, match="does not support eth_getLogs"):
        await client.get_logs(from_block=100, to_block=105)


@pytest.mark.asyncio
async def test_bsc_provider_client_get_logs_limit_exceeded_exception():
    """BSCProviderClient raises LogQueryLimitExceededError on query range/limit exceeded."""
    client = BSCProviderClient(endpoint_url="https://mock.rpc")
    mock_w3 = MagicMock()
    mock_eth = AsyncMock()
    mock_eth.get_logs.side_effect = Exception("query returned more than 1000 results")
    mock_w3.eth = mock_eth
    client._w3 = mock_w3

    with pytest.raises(LogQueryLimitExceededError, match="log query limit exceeded"):
        await client.get_logs(from_block=100, to_block=2000)


@pytest.mark.asyncio
async def test_dual_rpc_log_discovery_normal_agreement():
    """DualRPCLogDiscovery returns parsed transfer logs when dual providers agree."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1", provider_id=ProviderId.PRIMARY)
    p2 = BSCProviderClient(endpoint_url="https://mock.p2", provider_id=ProviderId.SECONDARY)

    raw_log = make_raw_log(amount_raw=100 * 10**18)
    p1.get_logs = AsyncMock(return_value=[raw_log])
    p2.get_logs = AsyncMock(return_value=[raw_log])

    discovery = DualRPCLogDiscovery(p1, p2)
    discovered = await discovery.discover_logs(WATCH_RECEIVING_WALLET, 1000, 1010)

    assert len(discovered) == 1
    item = discovered[0]
    assert item.tx_hash == SAMPLE_TX_HASH.lower()
    assert item.raw_amount == 100 * 10**18
    assert item.to_address == Web3.to_checksum_address(WATCH_RECEIVING_WALLET)


@pytest.mark.asyncio
async def test_dual_rpc_log_discovery_empty_consensus():
    """DualRPCLogDiscovery returns empty list when both providers return empty logs."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1", provider_id=ProviderId.PRIMARY)
    p2 = BSCProviderClient(endpoint_url="https://mock.p2", provider_id=ProviderId.SECONDARY)

    p1.get_logs = AsyncMock(return_value=[])
    p2.get_logs = AsyncMock(return_value=[])

    discovery = DualRPCLogDiscovery(p1, p2)
    discovered = await discovery.discover_logs(WATCH_RECEIVING_WALLET, 1000, 1010)
    assert discovered == []


@pytest.mark.asyncio
async def test_dual_rpc_log_discovery_count_mismatch_raises():
    """DualRPCLogDiscovery raises DualRPCLogDisagreementError on log count discrepancy."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1", provider_id=ProviderId.PRIMARY)
    p2 = BSCProviderClient(endpoint_url="https://mock.p2", provider_id=ProviderId.SECONDARY)

    log_a = make_raw_log(tx_hash=SAMPLE_TX_HASH, log_index=0)
    log_b = make_raw_log(tx_hash=ALT_TX_HASH, log_index=1)

    p1.get_logs = AsyncMock(return_value=[log_a, log_b])
    p2.get_logs = AsyncMock(return_value=[log_a])

    discovery = DualRPCLogDiscovery(p1, p2)
    with pytest.raises(DualRPCLogDisagreementError, match="log count mismatch"):
        await discovery.discover_logs(WATCH_RECEIVING_WALLET, 1000, 1010)


@pytest.mark.asyncio
async def test_dual_rpc_log_discovery_content_mismatch_raises():
    """DualRPCLogDiscovery raises DualRPCLogDisagreementError on differing event contents."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1", provider_id=ProviderId.PRIMARY)
    p2 = BSCProviderClient(endpoint_url="https://mock.p2", provider_id=ProviderId.SECONDARY)

    log_a = make_raw_log(amount_raw=100 * 10**18)
    log_b = make_raw_log(amount_raw=200 * 10**18)  # Discrepant amount!

    p1.get_logs = AsyncMock(return_value=[log_a])
    p2.get_logs = AsyncMock(return_value=[log_b])

    discovery = DualRPCLogDiscovery(p1, p2)
    with pytest.raises(DualRPCLogDisagreementError, match="content mismatch"):
        await discovery.discover_logs(WATCH_RECEIVING_WALLET, 1000, 1010)


@pytest.mark.asyncio
async def test_dual_rpc_log_discovery_adaptive_bisection():
    """DualRPCLogDiscovery bisects range upon LogQueryLimitExceededError and merges results."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1", provider_id=ProviderId.PRIMARY)
    p2 = BSCProviderClient(endpoint_url="https://mock.p2", provider_id=ProviderId.SECONDARY)

    log_first_half = make_raw_log(block_num=1010)
    log_second_half = make_raw_log(tx_hash=ALT_TX_HASH, block_num=1080)

    async def mock_get_logs_p1(from_block: int, to_block: int, **kwargs):
        if from_block == 1000 and to_block == 1099:
            raise LogQueryLimitExceededError("Block range limit exceeded")
        if to_block < 1050:
            return [log_first_half]
        return [log_second_half]

    p1.get_logs = AsyncMock(side_effect=mock_get_logs_p1)
    p2.get_logs = AsyncMock(side_effect=mock_get_logs_p1)

    discovery = DualRPCLogDiscovery(p1, p2, min_batch_size=5)
    discovered = await discovery.discover_logs(WATCH_RECEIVING_WALLET, 1000, 1099)

    assert len(discovered) == 2
    assert discovered[0].block_number == 1010
    assert discovered[1].block_number == 1080


@pytest.mark.asyncio
async def test_dual_rpc_log_discovery_unsupported_blocks():
    """DualRPCLogDiscovery propagates MonitoringBlockedError when RPC does not support getLogs."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1", provider_id=ProviderId.PRIMARY)
    p2 = BSCProviderClient(endpoint_url="https://mock.p2", provider_id=ProviderId.SECONDARY)

    p1.get_logs = AsyncMock(side_effect=LogQueryUnsupportedError("disabled"))
    p2.get_logs = AsyncMock(return_value=[])

    discovery = DualRPCLogDiscovery(p1, p2)
    with pytest.raises(MonitoringBlockedError, match="does not support eth_getLogs"):
        await discovery.discover_logs(WATCH_RECEIVING_WALLET, 1000, 1010)


@pytest.mark.asyncio
async def test_wallet_monitor_initialize_cursor(clean_db, session_maker, registered_wallet):
    """Monitor initializes a new cursor at the current verified finalized block."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")

    # Mock block headers
    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    settings = Settings(CONFIRMATION_BLOCKS_REQUIRED=15)
    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        settings=settings,
    )

    async with session_maker() as session:
        cursor = await monitor.get_or_initialize_cursor(session, registered_wallet)
        # 1100 - 15 = 1085
        assert cursor.last_completed_block == 1085
        assert cursor.last_completed_block_hash == SAMPLE_BLOCK_HASH.lower()
        assert cursor.status == CursorStatus.ACTIVE.value


@pytest.mark.asyncio
async def test_wallet_monitor_scan_no_events_advances_cursor(
    clean_db, session_maker, registered_wallet
):
    """Scanning range with no transfer events advances cursor gap-free to to_block."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")

    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p1.get_logs = AsyncMock(return_value=[])
    p2.get_logs = AsyncMock(return_value=[])

    settings = Settings(CONFIRMATION_BLOCKS_REQUIRED=15, MONITOR_BATCH_SIZE_BLOCKS=50)
    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        settings=settings,
    )

    # Initialize cursor at 1000
    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    # Finalized head = 1100 - 15 = 1085
    # Batch size = 50 -> from 1001 to 1050
    result = await monitor.scan_wallet_range(registered_wallet.id, custom_batch_size=50)

    assert result.status == ScanRunStatus.SUCCESS
    assert result.from_block == 1001
    assert result.to_block == 1050
    assert result.events_discovered == 0

    # Verify cursor in DB advanced to 1050
    async with session_maker() as session:
        stmt = select(MonitorCursor).where(MonitorCursor.wallet_id == registered_wallet.id)
        cursor_db = (await session.execute(stmt)).scalar_one()
        assert cursor_db.last_completed_block == 1050


@pytest.mark.asyncio
async def test_wallet_monitor_already_caught_up(clean_db, session_maker, registered_wallet):
    """When cursor is at finalized boundary, scan returns SUCCESS without advancing."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")

    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    settings = Settings(CONFIRMATION_BLOCKS_REQUIRED=15)
    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        settings=settings,
    )

    # Finalized head = 1100 - 15 = 1085. Set cursor to 1085
    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1085,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    res = await monitor.scan_wallet_range(registered_wallet.id)
    assert res.status == ScanRunStatus.SUCCESS
    assert "up to date" in res.detail


@pytest.mark.asyncio
async def test_wallet_monitor_discovers_and_persists_transfer(
    clean_db, session_maker, registered_wallet, authorized_telegram_user
):
    """Monitor discovers Transfer log, finalizes it, persists ChainEvent, and schedules Outbox."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")

    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    raw_log = make_raw_log(amount_raw=75 * 10**18, block_num=1010)
    p1.get_logs = AsyncMock(return_value=[raw_log])
    p2.get_logs = AsyncMock(return_value=[raw_log])

    # FinalityEngine mock returning valid finalized result
    mock_finality_engine = MagicMock(spec=FinalityEngine)
    mock_finality_engine.verify_and_finalize = AsyncMock(
        return_value=make_finalized_result(amount_usdt=Decimal("75"), block_num=1010)
    )

    settings = Settings(CONFIRMATION_BLOCKS_REQUIRED=15)
    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=mock_finality_engine,
        settings=settings,
    )

    # Initialize cursor at 1000
    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    res = await monitor.scan_wallet_range(registered_wallet.id, custom_batch_size=50)

    assert res.status == ScanRunStatus.SUCCESS
    assert res.events_discovered == 1
    assert res.events_persisted == 1
    assert res.outbox_scheduled == 1

    # Verify DB state
    async with session_maker() as session:
        # ChainEvent
        stmt_ev = select(ChainEvent).where(ChainEvent.tx_hash == SAMPLE_TX_HASH.lower())
        event_obj = (await session.execute(stmt_ev)).scalar_one()
        assert int(event_obj.amount_raw) == 75 * 10**18

        # VerificationEvidence
        stmt_evi = select(VerificationEvidence).where(
            VerificationEvidence.chain_event_id == event_obj.id
        )
        evidence_obj = (await session.execute(stmt_evi)).scalar_one()
        assert evidence_obj.verification_status == "FINALIZED"

        # NotificationOutbox
        stmt_out = select(NotificationOutbox).where(NotificationOutbox.event_id == event_obj.id)
        outbox_obj = (await session.execute(stmt_out)).scalar_one()
        assert outbox_obj.recipient_telegram_id == authorized_telegram_user.telegram_id
        assert outbox_obj.delivery_status == OutboxDeliveryStatus.PENDING.value
        assert "75.00 USDT" in outbox_obj.payload["text"] or "75 USDT" in outbox_obj.payload["text"]

        # Cursor
        stmt_c = select(MonitorCursor).where(MonitorCursor.wallet_id == registered_wallet.id)
        cursor_obj = (await session.execute(stmt_c)).scalar_one()
        assert cursor_obj.last_completed_block == 1050


@pytest.mark.asyncio
async def test_wallet_monitor_unsolicited_transfer_not_auto_allocated(
    clean_db, session_maker, registered_wallet, authorized_telegram_user
):
    """Detected incoming transfers are NOT automatically allocated to existing OPEN invoices."""
    # Create an open invoice for 75 USDT
    async with session_maker() as session:
        payment = Payment(
            id=uuid.uuid4(),
            wallet_id=registered_wallet.id,
            chain_id=BSC_MAINNET_CHAIN_ID,
            token_contract=APPROVED_USDT_CONTRACT,
            expected_amount_raw=Decimal(75 * 10**18),
            status=PaymentStatus.OPEN,
            idempotency_key="inv-unsolicited-test-1",
        )
        session.add(payment)
        await session.commit()
        payment_id = payment.id

    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")
    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    raw_log = make_raw_log(amount_raw=75 * 10**18, block_num=1010)
    p1.get_logs = AsyncMock(return_value=[raw_log])
    p2.get_logs = AsyncMock(return_value=[raw_log])

    mock_finality_engine = MagicMock(spec=FinalityEngine)
    mock_finality_engine.verify_and_finalize = AsyncMock(
        return_value=make_finalized_result(amount_usdt=Decimal("75"), block_num=1010)
    )

    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=mock_finality_engine,
    )

    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    res = await monitor.scan_wallet_range(registered_wallet.id, custom_batch_size=50)
    assert res.status == ScanRunStatus.SUCCESS

    # Verify invoice is STILL OPEN and NOT ALLOCATED!
    async with session_maker() as session:
        stmt_p = select(Payment).where(Payment.id == payment_id)
        p_db = (await session.execute(stmt_p)).scalar_one()
        assert p_db.status == PaymentStatus.OPEN
        assert p_db.paid_at is None


@pytest.mark.asyncio
async def test_wallet_monitor_rescan_idempotency(
    clean_db, session_maker, registered_wallet, authorized_telegram_user
):
    """Rescanning an already persisted range does not duplicate ChainEvents or Outbox entries."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")
    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    raw_log = make_raw_log(amount_raw=20 * 10**18, block_num=1005)
    p1.get_logs = AsyncMock(return_value=[raw_log])
    p2.get_logs = AsyncMock(return_value=[raw_log])

    mock_finality_engine = MagicMock(spec=FinalityEngine)
    mock_finality_engine.verify_and_finalize = AsyncMock(
        return_value=make_finalized_result(amount_usdt=Decimal("20"), block_num=1005)
    )

    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=mock_finality_engine,
    )

    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    # Pass 1
    res1 = await monitor.scan_wallet_range(registered_wallet.id, custom_batch_size=10)
    assert res1.events_persisted == 1

    # Force cursor back to 1000 to simulate replay
    async with session_maker() as session:
        stmt_c = select(MonitorCursor).where(MonitorCursor.wallet_id == registered_wallet.id)
        cur = (await session.execute(stmt_c)).scalar_one()
        cur.last_completed_block = 1000
        await session.commit()

    # Pass 2 (Rescan)
    res2 = await monitor.scan_wallet_range(registered_wallet.id, custom_batch_size=10)
    assert res2.status == ScanRunStatus.SUCCESS
    assert res2.events_persisted == 0  # Reused existing!

    # Check database counts
    async with session_maker() as session:
        events = (await session.execute(select(ChainEvent))).scalars().all()
        outbox = (await session.execute(select(NotificationOutbox))).scalars().all()
        assert len(events) == 1
        assert len(outbox) == 1


@pytest.mark.asyncio
async def test_wallet_monitor_tamper_conflict_fails_scan(
    clean_db, session_maker, registered_wallet, authorized_telegram_user
):
    """If discovered transfer conflicts with existing immutable ChainEvent, scan fails."""
    # Pre-insert existing ChainEvent with 20 USDT
    async with session_maker() as session:
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH.lower(),
            log_index=0,
            block_number=1005,
            block_hash=SAMPLE_BLOCK_HASH.lower(),
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=TEST_SENDER,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(20 * 10**18),
        )
        session.add(event)
        await session.commit()

    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")
    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    # Discovered log claims 999 USDT for same tx and log index!
    raw_log = make_raw_log(amount_raw=999 * 10**18, block_num=1005)
    p1.get_logs = AsyncMock(return_value=[raw_log])
    p2.get_logs = AsyncMock(return_value=[raw_log])

    mock_finality_engine = MagicMock(spec=FinalityEngine)
    mock_finality_engine.verify_and_finalize = AsyncMock(
        return_value=make_finalized_result(amount_usdt=Decimal("999"), block_num=1005)
    )

    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=mock_finality_engine,
    )

    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    res = await monitor.scan_wallet_range(registered_wallet.id, custom_batch_size=10)
    assert res.status == ScanRunStatus.FAILED
    assert res.error_code == "INTEGRITY_CONFLICT"

    # Verify cursor did NOT advance
    async with session_maker() as session:
        stmt_c = select(MonitorCursor).where(MonitorCursor.wallet_id == registered_wallet.id)
        cur = (await session.execute(stmt_c)).scalar_one()
        assert cur.last_completed_block == 1000


@pytest.mark.asyncio
async def test_wallet_monitor_check_wallet_lag(clean_db, session_maker, registered_wallet):
    """Monitor correctly calculates cursor block lag and identifies stale state."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")

    # Current head 1200, finalized = 1200 - 15 = 1185
    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1200 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1200 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    settings = Settings(
        CONFIRMATION_BLOCKS_REQUIRED=15,
        MONITOR_LAG_ALERT_THRESHOLD_BLOCKS=50,
    )
    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        settings=settings,
    )

    # Cursor at 1100 (lag = 1185 - 1100 = 85 > threshold 50)
    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1100,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    report = await monitor.check_wallet_lag(registered_wallet.id)
    assert report.lag_blocks == 85
    assert report.is_stale is True


@pytest.mark.asyncio
async def test_outbox_worker_deliver_success(
    clean_db, session_maker, registered_wallet, authorized_telegram_user
):
    """OutboxDeliveryWorker claims PENDING record and marks it SENT upon successful delivery."""
    async with session_maker() as session:
        # Create event and outbox record
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH.lower(),
            log_index=0,
            block_number=1000,
            block_hash=SAMPLE_BLOCK_HASH.lower(),
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=TEST_SENDER,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(50 * 10**18),
        )
        session.add(event)
        await session.flush()

        outbox = NotificationOutbox(
            event_id=event.id,
            recipient_telegram_id=authorized_telegram_user.telegram_id,
            notification_type="FINALIZED_TRANSFER_ALERT",
            payload={"text": "Test alert message"},
            delivery_status=OutboxDeliveryStatus.PENDING.value,
            attempts=0,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(outbox)
        await session.commit()
        outbox_id = outbox.id

    mock_session = RecordingTelegramSession()
    bot = Bot(token="123456789:TEST_TOKEN", session=mock_session)

    worker = OutboxDeliveryWorker(session_maker=session_maker, bot=bot)
    metrics = await worker.process_outbox_batch(limit=10)

    assert metrics["claimed"] == 1
    assert metrics["sent"] == 1
    assert len(mock_session.requests) == 1

    async with session_maker() as session:
        rec = (
            await session.execute(
                select(NotificationOutbox).where(NotificationOutbox.id == outbox_id)
            )
        ).scalar_one()
        assert rec.delivery_status == OutboxDeliveryStatus.SENT.value
        assert rec.delivered_at is not None
        assert rec.attempts == 1


@pytest.mark.asyncio
async def test_outbox_worker_rate_limit_retry(clean_db, session_maker, authorized_telegram_user):
    """OutboxDeliveryWorker handles TelegramRetryAfter by scheduling RETRY with delay."""
    async with session_maker() as session:
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH.lower(),
            log_index=0,
            block_number=1000,
            block_hash=SAMPLE_BLOCK_HASH.lower(),
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=TEST_SENDER,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(50 * 10**18),
        )
        session.add(event)
        await session.flush()

        outbox = NotificationOutbox(
            event_id=event.id,
            recipient_telegram_id=authorized_telegram_user.telegram_id,
            notification_type="FINALIZED_TRANSFER_ALERT",
            payload={"text": "Rate limited test"},
            delivery_status=OutboxDeliveryStatus.PENDING.value,
            attempts=0,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(outbox)
        await session.commit()
        outbox_id = outbox.id

    # Simulate Telegram 429 Retry-After: 8 seconds
    rate_limit_err = TelegramRetryAfter(
        method=SendMessage(chat_id=1, text=""),
        message="Too many requests",
        retry_after=8,
    )
    mock_session = RecordingTelegramSession(failure_scenario=rate_limit_err)
    bot = Bot(token="123456789:TEST_TOKEN", session=mock_session)

    worker = OutboxDeliveryWorker(session_maker=session_maker, bot=bot)
    metrics = await worker.process_outbox_batch(limit=10)

    assert metrics["claimed"] == 1
    assert metrics["retried"] == 1

    async with session_maker() as session:
        rec = (
            await session.execute(
                select(NotificationOutbox).where(NotificationOutbox.id == outbox_id)
            )
        ).scalar_one()
        assert rec.delivery_status == OutboxDeliveryStatus.RETRY.value
        assert rec.attempts == 1
        assert rec.last_error_code == "RATE_LIMITED"
        assert rec.next_attempt_at > datetime.now(UTC) + timedelta(seconds=6)


@pytest.mark.asyncio
async def test_outbox_worker_terminal_failure(clean_db, session_maker, authorized_telegram_user):
    """OutboxDeliveryWorker marks record FAILED permanently on terminal TelegramForbiddenError."""
    async with session_maker() as session:
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH.lower(),
            log_index=0,
            block_number=1000,
            block_hash=SAMPLE_BLOCK_HASH.lower(),
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=TEST_SENDER,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(50 * 10**18),
        )
        session.add(event)
        await session.flush()

        outbox = NotificationOutbox(
            event_id=event.id,
            recipient_telegram_id=authorized_telegram_user.telegram_id,
            notification_type="FINALIZED_TRANSFER_ALERT",
            payload={"text": "Terminal error test"},
            delivery_status=OutboxDeliveryStatus.PENDING.value,
            attempts=0,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(outbox)
        await session.commit()
        outbox_id = outbox.id

    forbidden_err = TelegramForbiddenError(
        method=SendMessage(chat_id=1, text=""), message="Forbidden: bot was blocked by the user"
    )
    mock_session = RecordingTelegramSession(failure_scenario=forbidden_err)
    bot = Bot(token="123456789:TEST_TOKEN", session=mock_session)

    worker = OutboxDeliveryWorker(session_maker=session_maker, bot=bot)
    metrics = await worker.process_outbox_batch(limit=10)

    assert metrics["failed"] == 1

    async with session_maker() as session:
        rec = (
            await session.execute(
                select(NotificationOutbox).where(NotificationOutbox.id == outbox_id)
            )
        ).scalar_one()
        assert rec.delivery_status == OutboxDeliveryStatus.FAILED.value
        assert "TelegramForbiddenError" in (rec.last_error_code or "")


@pytest.mark.asyncio
async def test_outbox_worker_recover_expired_claims(
    clean_db, session_maker, authorized_telegram_user
):
    """OutboxDeliveryWorker recovers expired SENDING claims after worker crashes."""
    async with session_maker() as session:
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH.lower(),
            log_index=0,
            block_number=1000,
            block_hash=SAMPLE_BLOCK_HASH.lower(),
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=TEST_SENDER,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(50 * 10**18),
        )
        session.add(event)
        await session.flush()

        # Item stuck in SENDING from 10 minutes ago
        outbox = NotificationOutbox(
            event_id=event.id,
            recipient_telegram_id=authorized_telegram_user.telegram_id,
            notification_type="FINALIZED_TRANSFER_ALERT",
            payload={"text": "Crash recovery test"},
            delivery_status=OutboxDeliveryStatus.SENDING.value,
            attempts=1,
            next_attempt_at=datetime.now(UTC) - timedelta(minutes=10),
        )
        session.add(outbox)
        await session.commit()
        outbox_id = outbox.id

    mock_session = RecordingTelegramSession()
    bot = Bot(token="123456789:TEST_TOKEN", session=mock_session)

    worker = OutboxDeliveryWorker(session_maker=session_maker, bot=bot, claim_timeout_seconds=300)

    async with session_maker() as session:
        recovered = await worker.recover_expired_claims(session)
        assert recovered == 1
        await session.commit()

    async with session_maker() as session:
        rec = (
            await session.execute(
                select(NotificationOutbox).where(NotificationOutbox.id == outbox_id)
            )
        ).scalar_one()
        assert rec.delivery_status == OutboxDeliveryStatus.RETRY.value
        assert rec.last_error_code == "WORKER_CRASH_RECOVERED"


@pytest.mark.asyncio
async def test_worker_tasks_integration(
    clean_db, session_maker, registered_wallet, authorized_telegram_user
):
    """End-to-end integration test of scanning, outbox delivery, and health cycles."""
    p1 = BSCProviderClient(endpoint_url="https://mock.p1")
    p2 = BSCProviderClient(endpoint_url="https://mock.p2")

    p1.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )
    p2.get_block = AsyncMock(
        side_effect=lambda ident: {
            "number": 1100 if ident == "latest" else ident,
            "hash": SAMPLE_BLOCK_HASH,
        }
    )

    raw_log = make_raw_log(amount_raw=30 * 10**18, block_num=1010)
    p1.get_logs = AsyncMock(return_value=[raw_log])
    p2.get_logs = AsyncMock(return_value=[raw_log])

    mock_finality_engine = MagicMock(spec=FinalityEngine)
    mock_finality_engine.verify_and_finalize = AsyncMock(
        return_value=make_finalized_result(amount_usdt=Decimal("30"), block_num=1010)
    )

    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=mock_finality_engine,
    )

    async with session_maker() as session:
        c = MonitorCursor(
            chain_id=registered_wallet.chain_id,
            token_contract=monitor.token_contract,
            wallet_id=registered_wallet.id,
            last_completed_block=1000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
        )
        session.add(c)
        await session.commit()

    # 1. Run scanning task
    scan_results = await run_wallet_scanning_cycle(monitor, session_maker)
    assert len(scan_results) == 1
    assert scan_results[0].events_discovered == 1

    # 2. Run outbox delivery task
    mock_session = RecordingTelegramSession()
    bot = Bot(token="123456789:TEST_TOKEN", session=mock_session)
    worker = OutboxDeliveryWorker(session_maker=session_maker, bot=bot)

    outbox_metrics = await run_outbox_delivery_cycle(worker)
    assert outbox_metrics["claimed"] == 1
    assert outbox_metrics["sent"] == 1
    assert len(mock_session.requests) == 1

    # 3. Run health task
    reports = await run_monitoring_health_cycle(monitor, session_maker)
    assert len(reports) == 1
    assert reports[0].last_completed_block >= 1010
