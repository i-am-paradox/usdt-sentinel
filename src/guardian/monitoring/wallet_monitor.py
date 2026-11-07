"""Persistent, fault-tolerant wallet monitoring engine for USDT Guardian Pro.

Detects genuine incoming BEP-20 Transfer events, verifies dual-RPC consensus and
canonical blockchain finality, persists evidence atomically, and enqueues transactional
outbox notifications for authorized Telegram recipients.
"""

import hashlib
import logging
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from web3 import Web3

from apps.telegram_bot.formatters.message_formatter import format_incoming_transfer_alert
from guardian.blockchain.client import BSCProviderClient
from guardian.core.config import Settings, get_settings
from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
    DEFAULT_CONFIRMATION_BLOCKS,
)
from guardian.monitoring.exceptions import (
    FinalityBoundaryError,
    MonitoringBlockedError,
    MonitoringDegradedError,
)
from guardian.monitoring.log_discovery import DualRPCLogDiscovery
from guardian.monitoring.models import (
    MonitoringLagReport,
    MonitoringStatus,
    ScanResult,
)
from guardian.storage.models import (
    ChainEvent,
    CursorStatus,
    MonitorCursor,
    MonitorScanRun,
    NotificationOutbox,
    OutboxDeliveryStatus,
    ScanRunStatus,
    TelegramUser,
    TelegramUserRole,
    VerificationEvidence,
    Wallet,
)
from guardian.verification.finality import FinalityEngine
from guardian.verification.parser import base_units_to_usdt

logger = logging.getLogger("guardian.monitoring.wallet_monitor")


def generate_lock_key(chain_id: int, wallet_id: UUID) -> int:
    """Derive a deterministic 63-bit signed integer for PostgreSQL advisory xact lock."""
    digest = hashlib.sha256(f"wallet_monitor:{chain_id}:{wallet_id}".encode()).hexdigest()
    return int(digest[:15], 16)


class WalletMonitor:
    """Asynchronous, watch-only wallet monitoring service with gap-free cursor management."""

    def __init__(
        self,
        session_maker: async_sessionmaker[AsyncSession],
        provider_primary: BSCProviderClient,
        provider_secondary: BSCProviderClient,
        finality_engine: FinalityEngine | None = None,
        settings: Settings | None = None,
        token_contract: str = APPROVED_USDT_CONTRACT,
        batch_size: int = 100,
    ) -> None:
        self.session_maker = session_maker
        self.provider_primary = provider_primary
        self.provider_secondary = provider_secondary
        self.settings = settings or get_settings()
        self.finality_engine = finality_engine or FinalityEngine(
            provider_primary=self.provider_primary,
            provider_secondary=self.provider_secondary,
            settings=self.settings,
        )
        self.token_contract = Web3.to_checksum_address(token_contract)
        self.batch_size = batch_size or self.settings.MONITOR_BATCH_SIZE_BLOCKS
        self.log_discovery = DualRPCLogDiscovery(
            provider_primary=self.provider_primary,
            provider_secondary=self.provider_secondary,
            token_contract=self.token_contract,
            min_batch_size=self.settings.MONITOR_MIN_BATCH_SIZE_BLOCKS,
        )

    async def get_verified_finalized_boundary(self) -> tuple[int, str]:
        """Query heads from both providers and determine the common safe finalized boundary."""
        try:
            head_p1 = await self.provider_primary.get_block("latest")
            head_p2 = await self.provider_secondary.get_block("latest")
        except Exception as err:
            logger.warning("Failed querying latest block from dual providers: %s", err)
            raise FinalityBoundaryError(f"Failed querying provider block heads: {err}") from err

        num_p1 = int(head_p1.get("number", 0))
        num_p2 = int(head_p2.get("number", 0))
        req_confs = self.settings.CONFIRMATION_BLOCKS_REQUIRED or DEFAULT_CONFIRMATION_BLOCKS

        safe_finalized_num = min(num_p1, num_p2) - req_confs
        if safe_finalized_num <= 0:
            msg = f"Calculated finalized block height is invalid: {safe_finalized_num}"
            raise FinalityBoundaryError(msg)

        # Cross-verify block hash at safe_finalized_num on both providers
        try:
            block_p1 = await self.provider_primary.get_block(safe_finalized_num)
            block_p2 = await self.provider_secondary.get_block(safe_finalized_num)
        except Exception as err:
            logger.warning(
                "Failed querying finalized block header at %d: %s", safe_finalized_num, err
            )
            raise FinalityBoundaryError(f"Failed querying finalized block headers: {err}") from err

        hash_p1 = str(block_p1.get("hash", "")).lower()
        hash_p2 = str(block_p2.get("hash", "")).lower()

        if hash_p1 != hash_p2:
            logger.error(
                "Finalized block hash disagreement at height %d: %s vs %s",
                safe_finalized_num,
                hash_p1,
                hash_p2,
            )
            raise FinalityBoundaryError(
                f"Dual-RPC disagreement at finalized block {safe_finalized_num}"
            )

        return safe_finalized_num, hash_p1

    async def get_or_initialize_cursor(
        self,
        session: AsyncSession,
        wallet: Wallet,
        start_block: int | None = None,
    ) -> MonitorCursor:
        """Fetch existing cursor or initialize at current verified finalized boundary."""
        stmt = (
            select(MonitorCursor)
            .where(
                MonitorCursor.chain_id == wallet.chain_id,
                MonitorCursor.token_contract == self.token_contract,
                MonitorCursor.wallet_id == wallet.id,
            )
            .with_for_update()
        )
        res = await session.execute(stmt)
        cursor = res.scalar_one_or_none()

        if cursor is not None:
            return cursor

        # Initialize new cursor at verified finalized boundary or custom start block
        if start_block is not None:
            init_block = start_block
            block_data = await self.provider_primary.get_block(init_block)
            init_hash = str(block_data.get("hash", "0x")).lower()
        else:
            init_block, init_hash = await self.get_verified_finalized_boundary()

        cursor = MonitorCursor(
            chain_id=wallet.chain_id,
            token_contract=self.token_contract,
            wallet_id=wallet.id,
            last_completed_block=init_block,
            last_completed_block_hash=init_hash,
            status=CursorStatus.ACTIVE.value,
        )
        session.add(cursor)
        await session.flush()
        logger.info(
            "Initialized monitor cursor for wallet %s at finalized block %d (%s)",
            wallet.address_normalized,
            init_block,
            init_hash,
        )
        return cursor

    async def scan_wallet_range(
        self,
        wallet_id: UUID,
        custom_batch_size: int | None = None,
    ) -> ScanResult:
        """Execute a single safe, gap-free scanning pass for the specified wallet."""
        batch_limit = custom_batch_size or self.batch_size

        async with self.session_maker() as session:
            stmt_w = select(Wallet).where(Wallet.id == wallet_id)
            wallet = (await session.execute(stmt_w)).scalar_one_or_none()
            if not wallet or not wallet.enabled:
                return ScanResult(
                    wallet_id=wallet_id,
                    wallet_address=wallet.address_normalized if wallet else "<unknown>",
                    from_block=0,
                    to_block=0,
                    status=ScanRunStatus.BLOCKED,
                    monitoring_status=MonitoringStatus.BLOCKED,
                    detail="Wallet is missing or disabled",
                )

            lock_key = generate_lock_key(wallet.chain_id, wallet.id)
            lock_res = await session.execute(
                text("SELECT pg_try_advisory_xact_lock(:key)"),
                {"key": lock_key},
            )
            lock_acquired = bool(lock_res.scalar())
            if not lock_acquired:
                logger.warning(
                    "Advisory lock busy for wallet %s. Skipping this pass.",
                    wallet.address_normalized,
                )
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=0,
                    to_block=0,
                    status=ScanRunStatus.DEGRADED,
                    monitoring_status=MonitoringStatus.DEGRADED,
                    detail="Advisory lock busy: another worker is currently scanning this wallet",
                )

            try:
                cursor = await self.get_or_initialize_cursor(session, wallet)
            except Exception as err:
                logger.error(
                    "Failed to load or initialize cursor for %s: %s",
                    wallet.address_normalized,
                    err,
                )
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=0,
                    to_block=0,
                    status=ScanRunStatus.FAILED,
                    monitoring_status=MonitoringStatus.DEGRADED,
                    error_code="CURSOR_INIT_FAILED",
                    detail=str(err),
                )

            from_block = cursor.last_completed_block + 1

            try:
                finalized_head, _ = await self.get_verified_finalized_boundary()
            except FinalityBoundaryError as err:
                logger.warning(
                    "Finality boundary check failed for wallet %s: %s",
                    wallet.address_normalized,
                    err,
                )
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=from_block,
                    to_block=from_block,
                    status=ScanRunStatus.DEGRADED,
                    monitoring_status=MonitoringStatus.DEGRADED,
                    error_code="FINALITY_BOUNDARY_UNAVAILABLE",
                    detail=str(err),
                )

            # If already at or beyond finalized head, wallet is fully up to date
            if from_block > finalized_head:
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=from_block,
                    to_block=finalized_head,
                    status=ScanRunStatus.SUCCESS,
                    monitoring_status=MonitoringStatus.ACTIVE,
                    detail="Wallet is up to date with verified finalized head",
                )

            # Compute upper range boundary
            to_block = min(from_block + batch_limit - 1, finalized_head)

            # Fetch target block hash at to_block for cursor persistence
            try:
                to_block_header = await self.provider_primary.get_block(to_block)
                to_block_hash = str(to_block_header.get("hash", "")).lower()
            except Exception as err:
                logger.warning("Failed fetching header for to_block %d: %s", to_block, err)
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=from_block,
                    to_block=to_block,
                    status=ScanRunStatus.DEGRADED,
                    monitoring_status=MonitoringStatus.DEGRADED,
                    error_code="RPC_HEADER_FAILED",
                    detail=str(err),
                )

            scan_start_time = datetime.now(UTC)

            try:
                discovered_logs = await self.log_discovery.discover_logs(
                    wallet.address_normalized, from_block, to_block
                )
            except MonitoringBlockedError as err:
                logger.error("Monitoring BLOCKED on %s: %s", wallet.address_normalized, err)
                scan_run = MonitorScanRun(
                    wallet_id=wallet.id,
                    from_block=from_block,
                    to_block=to_block,
                    status=ScanRunStatus.BLOCKED.value,
                    started_at=scan_start_time,
                    completed_at=datetime.now(UTC),
                    error_code="ETH_GETLOGS_UNSUPPORTED",
                    events_discovered=0,
                    events_persisted=0,
                )
                session.add(scan_run)
                await session.commit()
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=from_block,
                    to_block=to_block,
                    status=ScanRunStatus.BLOCKED,
                    monitoring_status=MonitoringStatus.BLOCKED,
                    error_code="ETH_GETLOGS_UNSUPPORTED",
                    detail=str(err),
                )
            except MonitoringDegradedError as err:
                logger.warning("Monitoring DEGRADED on %s: %s", wallet.address_normalized, err)
                scan_run = MonitorScanRun(
                    wallet_id=wallet.id,
                    from_block=from_block,
                    to_block=to_block,
                    status=ScanRunStatus.DEGRADED.value,
                    started_at=scan_start_time,
                    completed_at=datetime.now(UTC),
                    error_code="DUAL_RPC_DISAGREEMENT",
                    events_discovered=0,
                    events_persisted=0,
                )
                session.add(scan_run)
                await session.commit()
                return ScanResult(
                    wallet_id=wallet.id,
                    wallet_address=wallet.address_normalized,
                    from_block=from_block,
                    to_block=to_block,
                    status=ScanRunStatus.DEGRADED,
                    monitoring_status=MonitoringStatus.DEGRADED,
                    error_code="DUAL_RPC_DISAGREEMENT",
                    detail=str(err),
                )

            verified_events_data: list[tuple[Any, Any, Decimal]] = []
            for d_log in discovered_logs:
                final_res = await self.finality_engine.verify_and_finalize(
                    tx_hash=d_log.tx_hash,
                    expected_receiver=wallet.address_normalized,
                    expected_log_index=d_log.log_index,
                )
                if not final_res.is_finalized:
                    v_res = final_res.verification_result
                    logger.warning(
                        "Discovered transfer %s index %d unverified: %s",
                        d_log.tx_hash,
                        d_log.log_index,
                        v_res.reason_code,
                    )
                    # Stop range advancement if an event within the range is unverified or ambiguous
                    return ScanResult(
                        wallet_id=wallet.id,
                        wallet_address=wallet.address_normalized,
                        from_block=from_block,
                        to_block=to_block,
                        status=ScanRunStatus.DEGRADED,
                        monitoring_status=MonitoringStatus.DEGRADED,
                        error_code="EVENT_VERIFICATION_FAILED",
                        detail=f"Transfer {d_log.tx_hash} failed: {v_res.reason_code}",
                    )

                matched = final_res.primary_matched_transfer
                if matched is None:
                    return ScanResult(
                        wallet_id=wallet.id,
                        wallet_address=wallet.address_normalized,
                        from_block=from_block,
                        to_block=to_block,
                        events_discovered=len(discovered_logs),
                        events_persisted=0,
                        status=ScanRunStatus.DEGRADED,
                        monitoring_status=MonitoringStatus.DEGRADED,
                        error_code="PRIMARY_TRANSFER_NOT_FOUND",
                        detail=f"Transfer {d_log.tx_hash} had no unique matched transfer",
                    )
                amount_usdt = base_units_to_usdt(matched.raw_amount)
                verified_events_data.append((matched, final_res.finality_evidence, amount_usdt))

            stmt_recipients = select(TelegramUser.telegram_id).where(
                TelegramUser.is_active.is_(True),
                TelegramUser.role.in_(
                    [
                        TelegramUserRole.OWNER.value,
                        TelegramUserRole.ADMIN.value,
                        TelegramUserRole.OPERATOR.value,
                    ]
                ),
            )
            recipients = (await session.execute(stmt_recipients)).scalars().all()

            events_persisted = 0
            outbox_scheduled = 0

            for matched, evidence, amount_usdt in verified_events_data:
                # Deduplication check on ChainEvent
                stmt_event = (
                    select(ChainEvent)
                    .where(
                        ChainEvent.chain_id == BSC_MAINNET_CHAIN_ID,
                        ChainEvent.tx_hash == matched.tx_hash.lower(),
                        ChainEvent.log_index == matched.log_index,
                    )
                    .with_for_update()
                )
                existing_event = (await session.execute(stmt_event)).scalar_one_or_none()

                if existing_event:
                    # Integrity verification: existing record must match exactly
                    if (
                        existing_event.block_hash.lower() != matched.block_hash.lower()
                        or int(existing_event.amount_raw) != matched.raw_amount
                        or existing_event.sender_address.lower() != matched.from_address.lower()
                        or existing_event.recipient_address.lower() != matched.to_address.lower()
                    ):
                        logger.critical(
                            "TAMPER ALERT: Chain event %s has conflicting data!", matched.tx_hash
                        )
                        return ScanResult(
                            wallet_id=wallet.id,
                            wallet_address=wallet.address_normalized,
                            from_block=from_block,
                            to_block=to_block,
                            status=ScanRunStatus.FAILED,
                            monitoring_status=MonitoringStatus.DEGRADED,
                            error_code="INTEGRITY_CONFLICT",
                            detail=f"Conflicting data for existing event {matched.tx_hash}",
                        )
                    event_obj = existing_event
                else:
                    event_obj = ChainEvent(
                        chain_id=BSC_MAINNET_CHAIN_ID,
                        tx_hash=matched.tx_hash.lower(),
                        log_index=matched.log_index,
                        block_number=matched.block_number,
                        block_hash=matched.block_hash.lower(),
                        block_timestamp=evidence.block_timestamp or datetime.now(UTC),
                        token_contract=matched.contract_address,
                        sender_address=matched.from_address,
                        recipient_address=matched.to_address,
                        amount_raw=Decimal(matched.raw_amount),
                    )
                    session.add(event_obj)
                    await session.flush()
                    events_persisted += 1

                    # Persist verification evidence
                    evidence_obj = VerificationEvidence(
                        chain_event_id=event_obj.id,
                        verification_run_id=evidence.verification_run_id,
                        verification_status=str(evidence.verification_status),
                        finalized_block_hash=(
                            evidence.finalized_block_hash or matched.block_hash.lower()
                        ),
                        verification_algorithm_version=evidence.verification_algorithm_version,
                        provider_evidence=evidence.provider_evidence,
                        evidence_digest=evidence.evidence_digest,
                        verified_at=evidence.verified_at,
                    )
                    session.add(evidence_obj)
                    await session.flush()

                # Insert NotificationOutbox records (unallocated incoming event alert)
                alert_text = format_incoming_transfer_alert(
                    amount_usdt=amount_usdt,
                    receiver_address=matched.to_address,
                    tx_hash=matched.tx_hash.lower(),
                    invoice_status_str="NOT ALLOCATED",
                    network="BSC Mainnet",
                    token_status="VERIFIED",
                    tx_status="SUCCESS",
                    finality_status="FINALIZED",
                    rpc_evidence="CONSISTENT",
                )

                for r_id in recipients:
                    stmt_outbox_check = select(NotificationOutbox).where(
                        NotificationOutbox.event_id == event_obj.id,
                        NotificationOutbox.recipient_telegram_id == r_id,
                        NotificationOutbox.notification_type == "FINALIZED_TRANSFER_ALERT",
                    )
                    if (await session.execute(stmt_outbox_check)).scalar_one_or_none() is None:
                        outbox_item = NotificationOutbox(
                            event_id=event_obj.id,
                            recipient_telegram_id=r_id,
                            notification_type="FINALIZED_TRANSFER_ALERT",
                            payload={
                                "text": alert_text,
                                "tx_hash": matched.tx_hash.lower(),
                                "log_index": matched.log_index,
                                "amount_usdt": str(amount_usdt),
                                "recipient_address": matched.to_address,
                            },
                            delivery_status=OutboxDeliveryStatus.PENDING.value,
                            attempts=0,
                            next_attempt_at=datetime.now(UTC),
                        )
                        session.add(outbox_item)
                        outbox_scheduled += 1

            cursor.last_completed_block = to_block
            cursor.last_completed_block_hash = to_block_hash
            cursor.updated_at = datetime.now(UTC)
            cursor.status = CursorStatus.ACTIVE.value

            scan_run = MonitorScanRun(
                wallet_id=wallet.id,
                from_block=from_block,
                to_block=to_block,
                status=ScanRunStatus.SUCCESS.value,
                started_at=scan_start_time,
                completed_at=datetime.now(UTC),
                error_code=None,
                events_discovered=len(discovered_logs),
                events_persisted=events_persisted,
            )
            session.add(scan_run)

            # Atomic commit of events, evidence, outbox, cursor advancement, and scan run
            await session.commit()

            logger.info(
                "Scan completed for %s [%d, %d]: discovered=%d, persisted=%d, outbox=%d",
                wallet.address_normalized,
                from_block,
                to_block,
                len(discovered_logs),
                events_persisted,
                outbox_scheduled,
            )

            return ScanResult(
                wallet_id=wallet.id,
                wallet_address=wallet.address_normalized,
                from_block=from_block,
                to_block=to_block,
                status=ScanRunStatus.SUCCESS,
                monitoring_status=MonitoringStatus.ACTIVE,
                events_discovered=len(discovered_logs),
                events_persisted=events_persisted,
                outbox_scheduled=outbox_scheduled,
                detail=f"Scanned {to_block - from_block + 1} blocks successfully",
            )

    async def check_wallet_lag(self, wallet_id: UUID) -> MonitoringLagReport:
        """Calculate block lag between cursor and current verified finalized head."""
        async with self.session_maker() as session:
            stmt_w = select(Wallet).where(Wallet.id == wallet_id)
            wallet = (await session.execute(stmt_w)).scalar_one()

            stmt_c = select(MonitorCursor).where(
                MonitorCursor.chain_id == wallet.chain_id,
                MonitorCursor.token_contract == self.token_contract,
                MonitorCursor.wallet_id == wallet.id,
            )
            cursor = (await session.execute(stmt_c)).scalar_one_or_none()

            finalized_head, _ = await self.get_verified_finalized_boundary()
            last_block = cursor.last_completed_block if cursor else finalized_head
            lag = max(0, finalized_head - last_block)
            threshold = self.settings.MONITOR_LAG_ALERT_THRESHOLD_BLOCKS
            is_stale = lag > threshold

            return MonitoringLagReport(
                wallet_id=wallet.id,
                wallet_address=wallet.address_normalized,
                last_completed_block=last_block,
                current_finalized_block=finalized_head,
                lag_blocks=lag,
                is_stale=is_stale,
                status=CursorStatus(cursor.status) if cursor else CursorStatus.ACTIVE,
            )
