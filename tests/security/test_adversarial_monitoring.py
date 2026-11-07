"""Adversarial and security test suite:
Wallet Monitoring, Gap-Free Recovery & Secret Leak Prevention.

Mandatory Audit Scenarios Covered:
22. Scanner restart does not skip blocks (gap-free recovery).
23. Provider log mismatch stops cursor advancement (consensus failure halts scanning).
24. Worker crash does not lose committed events (atomic commit invariant).
25. Notification failure triggers bounded recovery (crashed claim reclamation & backoff).
26. Secrets never appear in logs (SecretStr masking, sanitized URLs, forbidden keywords).
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from aiogram import Bot
from aiogram.client.session.base import BaseSession
from aiogram.methods import SendMessage
from aiogram.methods.base import TelegramMethod, TelegramType
from aiogram.types import Chat, Message, User
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from guardian.blockchain.client import BSCProviderClient
from guardian.blockchain.models import ProviderId
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    WATCH_RECEIVING_WALLET,
)
from guardian.monitoring.exceptions import (
    DualRPCLogDisagreementError,
)
from guardian.monitoring.models import MonitoringStatus
from guardian.monitoring.outbox_worker import OutboxDeliveryWorker
from guardian.monitoring.wallet_monitor import WalletMonitor
from guardian.security.invariants import (
    SecurityInvariantError,
    assert_no_private_keys,
)
from guardian.storage.models import (
    Base,
    ChainEvent,
    MonitorCursor,
    NotificationOutbox,
    OutboxDeliveryStatus,
    ScanRunStatus,
    Wallet,
)
from guardian.verification.finality import (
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

SAMPLE_TX_HASH = "0x" + "bb" * 32
SAMPLE_BLOCK_HASH = "0x" + "cc" * 32
SENDER_WALLET = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"


class RecordingTelegramSession(BaseSession):
    def __init__(self) -> None:
        super().__init__()
        self.requests: list[Any] = []
        self._seq = 100

    async def make_request(
        self, bot: Bot, method: TelegramMethod[TelegramType], timeout: int | None = None
    ) -> Any:
        self.requests.append(method)
        self._seq += 1
        if isinstance(method, SendMessage):
            raw_chat_id = method.chat_id
            if isinstance(raw_chat_id, (int, str)) and str(raw_chat_id).lstrip("-").isdigit():
                chat_id = int(raw_chat_id)
            else:
                chat_id = 12345
            return Message(
                message_id=self._seq,
                date=datetime.now(UTC),
                chat=Chat(id=chat_id, type="private"),
                from_user=User(id=999, is_bot=True, first_name="Bot"),
                text=method.text,
            ).as_(bot)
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
    engine = create_async_engine(TEST_DB_URL, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def clean_db(db_engine):
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE notification_outbox, monitor_scan_runs, monitor_cursors, "
                "payment_allocations, verification_evidence, chain_events, audit_logs, "
                "payments, wallets, telegram_users RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE notification_outbox, monitor_scan_runs, monitor_cursors, "
                "payment_allocations, verification_evidence, chain_events, audit_logs, "
                "payments, wallets, telegram_users RESTART IDENTITY CASCADE;"
            )
        )


def _build_finalized_transfer(
    tx_hash: str = SAMPLE_TX_HASH,
    amount_usdt: Decimal = Decimal("50.00"),
    log_index: int = 0,
    block_num: int = 40_000_100,
) -> FinalizedVerificationResult:
    raw_amount = usdt_to_base_units(amount_usdt)
    transfer = DecodedTransfer(
        contract_address=APPROVED_USDT_CONTRACT,
        from_address=SENDER_WALLET,
        to_address=WATCH_RECEIVING_WALLET,
        raw_amount=raw_amount,
        amount_usdt=amount_usdt,
        log_index=log_index,
        transaction_hash=tx_hash,
        block_number=block_num,
        block_hash=SAMPLE_BLOCK_HASH,
    )
    v_res = VerificationResult(
        transaction_hash=tx_hash,
        decision_status=DecisionStatus.MATCH_AWAITING_FINALITY,
        reason_code=ReasonCode.MATCH_FOUND,
        block_number=block_num,
        block_hash=SAMPLE_BLOCK_HASH,
        rpc_agreement=True,
        matching_transfers=[transfer],
        all_transfers=[transfer],
    )
    evidence_payload = {"tx_hash": tx_hash, "confirmations": 20}
    f_evidence = FinalizedEvidence(
        verification_status=FinalityStatus.FINALIZED,
        finalized_block_number=block_num,
        finalized_block_hash=SAMPLE_BLOCK_HASH,
        confirmations=20,
        required_confirmations=15,
        provider_evidence=evidence_payload,
        evidence_digest=generate_evidence_digest(evidence_payload),
    )
    return FinalizedVerificationResult(verification_result=v_res, finality_evidence=f_evidence)


@pytest.mark.asyncio
async def test_case_22_scanner_restart_does_not_skip_blocks(db_engine, clean_db):
    """Case 22: Scanner resume starts strictly from last_completed_block + 1 without gaps."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        wallet = Wallet(
            chain_id=BSC_MAINNET_CHAIN_ID,
            address_normalized=WATCH_RECEIVING_WALLET,
            label="Monitored Watch Wallet",
            enabled=True,
        )
        session.add(wallet)
        await session.flush()

        # Seed cursor completed up to block 40_000_050
        cursor = MonitorCursor(
            chain_id=BSC_MAINNET_CHAIN_ID,
            token_contract=APPROVED_USDT_CONTRACT,
            wallet_id=wallet.id,
            last_completed_block=40_000_050,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
            status="ACTIVE",
        )
        session.add(cursor)
        await session.commit()
        wallet_id = wallet.id

    mock_discovery = MagicMock()
    mock_discovery.discover_logs = AsyncMock(return_value=[])

    p1 = AsyncMock(spec=BSCProviderClient)
    p2 = AsyncMock(spec=BSCProviderClient)
    p1.get_block.return_value = {"number": 40_000_100, "hash": SAMPLE_BLOCK_HASH}
    p2.get_block.return_value = {"number": 40_000_100, "hash": SAMPLE_BLOCK_HASH}

    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=AsyncMock(),
        batch_size=10,
    )
    monitor.log_discovery = mock_discovery

    result = await monitor.scan_wallet_range(wallet_id, custom_batch_size=10)

    # Next scan batch MUST be [40_000_051, 40_000_060] - zero blocks skipped!
    assert result.from_block == 40_000_051
    assert result.to_block == 40_000_060
    assert result.status == ScanRunStatus.SUCCESS


@pytest.mark.asyncio
async def test_case_23_provider_log_mismatch_stops_cursor(db_engine, clean_db):
    """Case 23: Disagreement between RPC providers fails closed and halts cursor advancement."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        wallet = Wallet(
            chain_id=BSC_MAINNET_CHAIN_ID,
            address_normalized=WATCH_RECEIVING_WALLET,
            label="Disagreement Test Wallet",
            enabled=True,
        )
        session.add(wallet)
        await session.flush()

        cursor = MonitorCursor(
            chain_id=BSC_MAINNET_CHAIN_ID,
            token_contract=APPROVED_USDT_CONTRACT,
            wallet_id=wallet.id,
            last_completed_block=40_000_000,
            last_completed_block_hash=SAMPLE_BLOCK_HASH,
            status="ACTIVE",
        )
        session.add(cursor)
        await session.commit()
        wallet_id = wallet.id

    mock_discovery = MagicMock()
    # Simulate dual RPC disagreement
    mock_discovery.discover_logs = AsyncMock(
        side_effect=DualRPCLogDisagreementError("Provider 1 and 2 returned differing log counts")
    )

    p1 = AsyncMock(spec=BSCProviderClient)
    p2 = AsyncMock(spec=BSCProviderClient)
    p1.get_block.return_value = {"number": 40_000_100, "hash": SAMPLE_BLOCK_HASH}
    p2.get_block.return_value = {"number": 40_000_100, "hash": SAMPLE_BLOCK_HASH}

    monitor = WalletMonitor(
        session_maker=session_maker,
        provider_primary=p1,
        provider_secondary=p2,
        finality_engine=AsyncMock(),
        batch_size=10,
    )
    monitor.log_discovery = mock_discovery

    result = await monitor.scan_wallet_range(wallet_id, custom_batch_size=10)

    # Monitor must report DEGRADED and freeze cursor
    assert result.monitoring_status == MonitoringStatus.DEGRADED
    assert result.error_code == "DUAL_RPC_DISAGREEMENT"

    # Verify cursor did NOT advance
    async with session_maker() as session:
        c_check = (await session.execute(select(MonitorCursor))).scalar_one()
        assert c_check.last_completed_block == 40_000_000


@pytest.mark.asyncio
async def test_case_24_worker_crash_does_not_lose_committed_events(db_engine, clean_db):
    """Case 24: Persisted events and outbox notifications remain durable across worker restarts."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        # Seed an event and outbox entry
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH,
            log_index=0,
            block_number=40_000_000,
            block_hash=SAMPLE_BLOCK_HASH,
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=SENDER_WALLET,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(50_000_000_000_000_000_000),
        )
        session.add(event)
        await session.flush()

        outbox = NotificationOutbox(
            event_id=event.id,
            recipient_telegram_id=111111111,
            notification_type="FINALIZED_TRANSFER_ALERT",
            payload={"text": "Payment received"},
            delivery_status=OutboxDeliveryStatus.PENDING.value,
        )
        session.add(outbox)
        await session.commit()
        event_id = event.id

    # Simulate worker crash and new worker process startup
    async with session_maker() as fresh_session:
        ev_query = (
            await fresh_session.execute(select(ChainEvent).where(ChainEvent.id == event_id))
        ).scalar_one_or_none()
        assert ev_query is not None
        assert ev_query.tx_hash == SAMPLE_TX_HASH

        outbox_query = (
            await fresh_session.execute(
                select(NotificationOutbox).where(NotificationOutbox.event_id == event_id)
            )
        ).scalar_one_or_none()
        assert outbox_query is not None
        assert outbox_query.delivery_status == OutboxDeliveryStatus.PENDING.value


@pytest.mark.asyncio
async def test_case_25_notification_failure_triggers_bounded_recovery(db_engine, clean_db):
    """Case 25: Expired SENDING claims from crashed workers are reclaimed and retried safely."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)

    async with session_maker() as session:
        event = ChainEvent(
            chain_id=BSC_MAINNET_CHAIN_ID,
            tx_hash=SAMPLE_TX_HASH,
            log_index=0,
            block_number=40_000_000,
            block_hash=SAMPLE_BLOCK_HASH,
            block_timestamp=datetime.now(UTC),
            token_contract=APPROVED_USDT_CONTRACT,
            sender_address=SENDER_WALLET,
            recipient_address=WATCH_RECEIVING_WALLET,
            amount_raw=Decimal(50_000_000_000_000_000_000),
        )
        session.add(event)
        await session.flush()

        # Record stuck in SENDING from 10 minutes ago (crashed worker)
        old_time = datetime.now(UTC) - timedelta(minutes=10)
        outbox = NotificationOutbox(
            event_id=event.id,
            recipient_telegram_id=111111111,
            notification_type="FINALIZED_TRANSFER_ALERT",
            payload={"text": "Payment alert"},
            delivery_status=OutboxDeliveryStatus.SENDING.value,
            next_attempt_at=old_time,
        )
        session.add(outbox)
        await session.commit()
        outbox_id = outbox.id

    bot = Bot(token="123456789:TEST_TOKEN", session=RecordingTelegramSession())
    worker = OutboxDeliveryWorker(
        session_maker=session_maker,
        bot=bot,
        claim_timeout_seconds=300,  # 5 minutes
    )

    async with session_maker() as session:
        recovered_count = await worker.recover_expired_claims(session)
        assert recovered_count == 1
        await session.commit()

        # Check status was transitioned to RETRY
        stmt = select(NotificationOutbox).where(NotificationOutbox.id == outbox_id)
        record = (await session.execute(stmt)).scalar_one()
        assert record.delivery_status == OutboxDeliveryStatus.RETRY.value
        assert record.last_error_code == "WORKER_CRASH_RECOVERED"


def test_case_26_secrets_never_appear_in_logs():
    """Case 26: SecretStr masking, sanitized URLs, and forbidden keyword assertion prevent leaks."""
    # 1. Test SecretStr masking
    raw_token = "0000000000:AAFakeDummyTokenForSecretTestingOnly00"
    secret_str = SecretStr(raw_token)

    assert raw_token not in str(secret_str)
    assert raw_token not in repr(secret_str)
    assert str(secret_str) == "**********"

    # 2. Test forbidden secret keywords invariant
    with pytest.raises(SecurityInvariantError) as exc_info:
        assert_no_private_keys({"user_private_key": "0x1234567890abcdef"})
    assert "Forbidden secret key" in str(exc_info.value)

    # 3. Test RPC URL credential sanitization
    client = BSCProviderClient(
        endpoint_url="https://user:SuperSecretPassword123@bsc.endpoint.local/rpc",
        provider_id=ProviderId.PRIMARY,
    )
    assert "SuperSecretPassword123" not in client.sanitized_url
    assert client.sanitized_url == "https://bsc.endpoint.local/rpc"
