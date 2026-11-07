"""Payment service managing invoices, database transactions, and duplicate-safe allocations."""

import logging
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from web3 import Web3

from guardian.domain.constants import (
    APPROVED_USDT_CONTRACT,
    BSC_MAINNET_CHAIN_ID,
)
from guardian.storage.models import (
    AuditLog,
    ChainEvent,
    Payment,
    PaymentAllocation,
    PaymentStatus,
    TelegramCallbackToken,
    VerificationEvidence,
    Wallet,
)
from guardian.verification.finality import (
    FinalityEngine,
    FinalityStatus,
)
from guardian.verification.parser import (
    VerificationInputError,
    base_units_to_usdt,
    parse_receiver_address,
    parse_tx_hash,
    usdt_to_base_units,
)

logger = logging.getLogger("guardian.storage.payment_service")


class PaymentServiceOutcome(StrEnum):
    """Stable, machine-readable outcomes for payment and allocation operations."""

    PAYMENT_CREATED = "PAYMENT_CREATED"
    PAYMENT_PAID = "PAYMENT_PAID"
    PAYMENT_CANCELLED = "PAYMENT_CANCELLED"
    PAYMENT_EXPIRED = "PAYMENT_EXPIRED"
    PAYMENT_ALREADY_PAID = "PAYMENT_ALREADY_PAID"
    ALREADY_ALLOCATED = "ALREADY_ALLOCATED"
    WRONG_RECEIVER = "WRONG_RECEIVER"
    WRONG_TOKEN = "WRONG_TOKEN"
    AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
    SENDER_MISMATCH = "SENDER_MISMATCH"
    PENDING_FINALITY = "PENDING_FINALITY"
    INVALID_EVIDENCE = "INVALID_EVIDENCE"
    INTEGRITY_CONFLICT = "INTEGRITY_CONFLICT"
    UNVERIFIABLE = "UNVERIFIABLE"
    DATABASE_ERROR = "DATABASE_ERROR"


class PaymentServiceError(Exception):
    """Base exception for payment service errors."""


class IdempotencyConflictError(PaymentServiceError):
    """Raised when an idempotency key is reused with different request parameters."""


class IllegalStateTransitionError(PaymentServiceError):
    """Raised when an illegal invoice state transition is attempted."""


class WalletNotFoundError(PaymentServiceError):
    """Raised when the specified receiving wallet is missing or disabled."""


class PaymentNotFoundError(PaymentServiceError):
    """Raised when the requested payment invoice does not exist."""


# -----------------------------------------------------------------------------
# Input & Output Schemas
# -----------------------------------------------------------------------------


class CreatePaymentRequest(BaseModel):
    """Parameters for creating a new USDT payment invoice."""

    model_config = ConfigDict(frozen=True)

    wallet_id: uuid.UUID
    amount_usdt: Decimal = Field(gt=Decimal(0), description="Payment amount in USDT (> 0)")
    idempotency_key: str = Field(min_length=1, max_length=128)
    expected_sender: str | None = None
    expires_in_seconds: int | None = Field(default=None, gt=0)
    chain_id: int = BSC_MAINNET_CHAIN_ID
    token_contract: str = APPROVED_USDT_CONTRACT


class PaymentResponse(BaseModel):
    """Typed read model representing a persistent payment invoice."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    wallet_id: uuid.UUID
    chain_id: int
    token_contract: str
    expected_amount_raw: Decimal
    expected_amount_usdt: Decimal
    expected_sender: str | None
    status: PaymentStatus
    idempotency_key: str
    created_at: datetime
    expires_at: datetime | None
    paid_at: datetime | None
    is_expired: bool = False


class AllocationResult(BaseModel):
    """Result of an on-chain transfer payment allocation attempt."""

    model_config = ConfigDict(frozen=True)

    payment_id: uuid.UUID
    outcome: PaymentServiceOutcome
    detail: str
    chain_event_id: uuid.UUID | None = None
    allocation_id: uuid.UUID | None = None
    evidence_digest: str | None = None
    allocated_at: datetime | None = None


# -----------------------------------------------------------------------------
# Payment Service Implementation
# -----------------------------------------------------------------------------


class PaymentService:
    """Asynchronous payment ledger service enforcing PostgreSQL transaction integrity."""

    def __init__(
        self,
        session: AsyncSession,
        finality_engine: FinalityEngine | None = None,
    ) -> None:
        self.session = session
        self.finality_engine = finality_engine

    async def register_wallet(
        self,
        address: str,
        label: str,
        chain_id: int = BSC_MAINNET_CHAIN_ID,
        enabled: bool = True,
    ) -> Wallet:
        """Register a merchant watch-only receiving wallet."""
        norm_address = parse_receiver_address(address)
        stmt = select(Wallet).where(
            Wallet.chain_id == chain_id,
            Wallet.address_normalized == norm_address,
        )
        existing = (await self.session.execute(stmt)).scalar_one_or_none()
        if existing:
            return existing

        wallet = Wallet(
            chain_id=chain_id,
            address_normalized=norm_address,
            label=label,
            enabled=enabled,
        )
        self.session.add(wallet)
        await self.session.flush()
        await self.session.commit()
        return wallet

    async def create_payment(self, req: CreatePaymentRequest) -> tuple[PaymentResponse, bool]:
        """Create a new payment invoice with strict idempotency and validation.

        Returns (PaymentResponse, is_newly_created).
        """
        # Rule 2: BSC Chain ID must equal 56
        if req.chain_id != BSC_MAINNET_CHAIN_ID:
            raise VerificationInputError(
                f"Unsupported chain_id '{req.chain_id}'. Only BSC Mainnet (56) is permitted."
            )

        # Rule 3: Token contract must match configured allowlist
        norm_token = parse_receiver_address(req.token_contract)
        if norm_token != Web3.to_checksum_address(APPROVED_USDT_CONTRACT):
            raise VerificationInputError(
                f"Unsupported token contract '{req.token_contract}'. Only official USDT allowed."
            )

        # Rule 4 & 5: Amount > 0 and exact 18-decimal base unit conversion
        expected_raw = usdt_to_base_units(req.amount_usdt)
        if expected_raw <= 0:
            raise VerificationInputError("Expected amount must be strictly greater than zero.")

        # Rule 1: Check registered and enabled wallet
        stmt_w = select(Wallet).where(Wallet.id == req.wallet_id)
        wallet = (await self.session.execute(stmt_w)).scalar_one_or_none()
        if not wallet or not wallet.enabled:
            raise WalletNotFoundError(f"Wallet '{req.wallet_id}' not found or disabled.")

        # Normalize optional expected sender
        norm_sender = parse_receiver_address(req.expected_sender) if req.expected_sender else None

        # Rule 10, 11, 12: Idempotency Key validation
        stmt_idem = select(Payment).where(Payment.idempotency_key == req.idempotency_key)
        existing = (await self.session.execute(stmt_idem)).scalar_one_or_none()

        if existing:
            # Check for identical request parameters
            is_same = (
                existing.wallet_id == req.wallet_id
                and existing.chain_id == req.chain_id
                and existing.token_contract == norm_token
                and int(existing.expected_amount_raw) == expected_raw
                and existing.expected_sender == norm_sender
            )
            if not is_same:
                msg = f"Idempotency key '{req.idempotency_key}' reused with different params."
                raise IdempotencyConflictError(msg)
            return self._to_payment_response(existing), False

        # Calculate expires_at if requested
        expires_at = None
        if req.expires_in_seconds:
            expires_at = datetime.now(UTC) + timedelta(seconds=req.expires_in_seconds)

        # Create new OPEN payment with savepoint to handle concurrency
        try:
            async with self.session.begin_nested():
                payment = Payment(
                    wallet_id=req.wallet_id,
                    chain_id=req.chain_id,
                    token_contract=norm_token,
                    expected_amount_raw=Decimal(expected_raw),
                    expected_sender=norm_sender,
                    status=PaymentStatus.OPEN,
                    idempotency_key=req.idempotency_key,
                    expires_at=expires_at,
                )
                self.session.add(payment)
                await self.session.flush()

                # Audit log creation
                audit = AuditLog(
                    actor_id="system",
                    action="PAYMENT_CREATED",
                    target_type="payment",
                    target_id=str(payment.id),
                    metadata_={
                        "idempotency_key": req.idempotency_key,
                        "amount_raw": str(expected_raw),
                        "wallet_id": str(req.wallet_id),
                    },
                )
                self.session.add(audit)
                await self.session.flush()
            await self.session.commit()
            return self._to_payment_response(payment), True
        except IntegrityError as err:
            # Concurrent insert with same idempotency key
            stmt_idem = select(Payment).where(Payment.idempotency_key == req.idempotency_key)
            existing = (await self.session.execute(stmt_idem)).scalar_one()
            is_same = (
                existing.wallet_id == req.wallet_id
                and existing.chain_id == req.chain_id
                and existing.token_contract == norm_token
                and int(existing.expected_amount_raw) == expected_raw
                and existing.expected_sender == norm_sender
            )
            if not is_same:
                msg = f"Idempotency key '{req.idempotency_key}' reused with different params."
                raise IdempotencyConflictError(msg) from err
            return self._to_payment_response(existing), False

    async def get_payment(self, payment_id: uuid.UUID) -> PaymentResponse | None:
        """Fetch payment by UUID."""
        stmt = select(Payment).where(Payment.id == payment_id)
        payment = (await self.session.execute(stmt)).scalar_one_or_none()
        if not payment:
            return None
        return self._to_payment_response(payment)

    async def list_payments(
        self,
        wallet_id: uuid.UUID | None = None,
        status: PaymentStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PaymentResponse]:
        """List payments with optional wallet and status filtering."""
        stmt = select(Payment)
        if wallet_id:
            stmt = stmt.where(Payment.wallet_id == wallet_id)
        if status:
            stmt = stmt.where(Payment.status == status)
        stmt = stmt.order_by(Payment.created_at.desc()).limit(limit).offset(offset)
        result = await self.session.execute(stmt)
        return [self._to_payment_response(p) for p in result.scalars().all()]

    async def cancel_payment(self, payment_id: uuid.UUID, reason: str = "") -> PaymentResponse:
        """Cancel an OPEN payment. Reject cancelling PAID or already CANCELLED invoices."""
        stmt = select(Payment).where(Payment.id == payment_id).with_for_update()
        payment = (await self.session.execute(stmt)).scalar_one_or_none()
        if not payment:
            raise PaymentNotFoundError(f"Payment '{payment_id}' does not exist.")

        if payment.status == PaymentStatus.PAID:
            raise IllegalStateTransitionError("Cannot cancel an already PAID invoice.")
        if payment.status == PaymentStatus.CANCELLED:
            raise IllegalStateTransitionError("Invoice is already CANCELLED.")

        payment.status = PaymentStatus.CANCELLED
        audit = AuditLog(
            actor_id="system",
            action="PAYMENT_CANCELLED",
            target_type="payment",
            target_id=str(payment.id),
            metadata_={"reason": reason},
        )
        self.session.add(audit)
        await self.session.flush()
        await self.session.commit()
        return self._to_payment_response(payment)

    async def _consume_callback_token_if_provided(
        self,
        token: str | None,
        user_id: int | None,
    ) -> None:
        """Atomically flag a Telegram callback token as used within the current transaction."""
        if token and user_id:
            stmt_tok = (
                select(TelegramCallbackToken)
                .where(
                    TelegramCallbackToken.token == token,
                    TelegramCallbackToken.user_id == user_id,
                )
                .with_for_update()
            )
            tok_record = (await self.session.execute(stmt_tok)).scalar_one_or_none()
            if tok_record and not tok_record.is_used:
                tok_record.is_used = True

    async def allocate_verified_transfer(
        self,
        payment_id: uuid.UUID,
        tx_hash: str,
        log_index: int = 0,
        callback_token: str | None = None,
        callback_user_id: int | None = None,
    ) -> AllocationResult:
        """Securely allocate an on-chain transfer to an invoice with atomic duplicate protection.

        Execution Flow:
        1. Pre-validation outside locks.
        2. Query cryptographic finality validation service.
        3. Acquire row-lock (SELECT FOR UPDATE) on invoice.
        4. Atomic database insertion enforcing unique constraints.
        5. Mark PAID, consume callback token (if provided), and record audit log.
        """
        clean_tx_hash = parse_tx_hash(tx_hash)

        stmt = select(Payment).where(Payment.id == payment_id)
        payment = (await self.session.execute(stmt)).scalar_one_or_none()
        if not payment:
            raise PaymentNotFoundError(f"Payment '{payment_id}' does not exist.")

        if payment.status == PaymentStatus.PAID:
            stmt_alloc = (
                select(PaymentAllocation, ChainEvent)
                .join(ChainEvent, PaymentAllocation.chain_event_id == ChainEvent.id)
                .where(
                    PaymentAllocation.payment_id == payment.id,
                    ChainEvent.tx_hash == clean_tx_hash,
                    ChainEvent.log_index == log_index,
                )
            )
            existing_match = (await self.session.execute(stmt_alloc)).first()
            if existing_match:
                alloc, event = existing_match
                if callback_token and callback_user_id:
                    await self._consume_callback_token_if_provided(callback_token, callback_user_id)
                    await self.session.commit()
                return AllocationResult(
                    payment_id=payment.id,
                    outcome=PaymentServiceOutcome.PAYMENT_ALREADY_PAID,
                    detail="Payment is already settled with this transfer event.",
                    chain_event_id=event.id,
                    allocation_id=alloc.id,
                    allocated_at=alloc.allocated_at,
                )
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.PAYMENT_ALREADY_PAID,
                detail="Payment is already settled with another transfer event.",
            )

        if payment.status == PaymentStatus.CANCELLED:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.PAYMENT_CANCELLED,
                detail="Cancelled invoices cannot be paid.",
            )

        stmt_w = select(Wallet).where(Wallet.id == payment.wallet_id)
        wallet = (await self.session.execute(stmt_w)).scalar_one()

        if not self.finality_engine:
            raise PaymentServiceError("FinalityEngine must be provided to allocate payments.")

        expected_usdt = base_units_to_usdt(int(payment.expected_amount_raw))
        final_res = await self.finality_engine.verify_and_finalize(
            tx_hash=clean_tx_hash,
            expected_receiver=wallet.address_normalized,
            expected_amount_usdt=expected_usdt,
            expected_log_index=log_index,
        )

        v_res = final_res.verification_result
        f_evidence = final_res.finality_evidence

        if f_evidence.verification_status == FinalityStatus.AWAITING_FINALITY:
            c = f_evidence.confirmations
            r = f_evidence.required_confirmations
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.PENDING_FINALITY,
                detail=f"Transfer confirmed ({c}/{r} blocks). Awaiting finality.",
            )

        if f_evidence.verification_status == FinalityStatus.UNVERIFIABLE:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.UNVERIFIABLE,
                detail=f"RPC providers disagreed or were unavailable: {v_res.reason_code}",
            )

        if f_evidence.verification_status == FinalityStatus.REORG_DETECTED:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.INVALID_EVIDENCE,
                detail="Reorg detected: receipt block hash does not match current chain.",
            )

        if not final_res.is_finalized:
            reason_str = str(v_res.reason_code)
            if "TOKEN" in reason_str:
                outcome = PaymentServiceOutcome.WRONG_TOKEN
            elif "RECEIVER" in reason_str:
                outcome = PaymentServiceOutcome.WRONG_RECEIVER
            elif "AMOUNT" in reason_str or "ZERO" in reason_str:
                outcome = PaymentServiceOutcome.AMOUNT_MISMATCH
            else:
                outcome = PaymentServiceOutcome.INVALID_EVIDENCE

            return AllocationResult(
                payment_id=payment.id,
                outcome=outcome,
                detail=f"Transfer verification failed: {v_res.reason_code}",
            )

        # Matched transfer event
        matched_transfer = final_res.primary_matched_transfer
        if not matched_transfer:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.INVALID_EVIDENCE,
                detail="No unique matching transfer event found in finalized result.",
            )

        # Verify expected sender
        if payment.expected_sender:
            if matched_transfer.from_address.lower() != payment.expected_sender.lower():
                return AllocationResult(
                    payment_id=payment.id,
                    outcome=PaymentServiceOutcome.SENDER_MISMATCH,
                    detail=(
                        f"Sender '{matched_transfer.from_address}' does not match "
                        f"expected '{payment.expected_sender}'."
                    ),
                )

        # Verify transfer inclusion timestamp against deadline
        block_ts = f_evidence.block_timestamp or datetime.now(UTC)
        if payment.expires_at and block_ts > payment.expires_at:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.PAYMENT_EXPIRED,
                detail=(
                    f"Transfer was mined at {block_ts.isoformat()}, which is after invoice "
                    f"deadline {payment.expires_at.isoformat()}."
                ),
            )

        # Atomic invoice row lock to serialize allocation
        stmt_lock = select(Payment).where(Payment.id == payment.id).with_for_update()
        locked_payment = (await self.session.execute(stmt_lock)).scalar_one()

        if locked_payment.status == PaymentStatus.PAID:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.PAYMENT_ALREADY_PAID,
                detail="Payment was marked PAID concurrently.",
            )

        if locked_payment.status == PaymentStatus.CANCELLED:
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.PAYMENT_CANCELLED,
                detail="Payment was cancelled.",
            )

        stmt_event = (
            select(ChainEvent)
            .where(
                ChainEvent.chain_id == BSC_MAINNET_CHAIN_ID,
                ChainEvent.tx_hash == clean_tx_hash,
                ChainEvent.log_index == log_index,
            )
            .with_for_update()
        )
        existing_event = (await self.session.execute(stmt_event)).scalar_one_or_none()

        if existing_event:
            # Check immutable evidence consistency
            if (
                existing_event.block_hash != matched_transfer.block_hash
                or int(existing_event.amount_raw) != matched_transfer.raw_amount
                or existing_event.sender_address != matched_transfer.from_address
                or existing_event.recipient_address != matched_transfer.to_address
            ):
                return AllocationResult(
                    payment_id=payment.id,
                    outcome=PaymentServiceOutcome.INTEGRITY_CONFLICT,
                    detail="Conflicting immutable blockchain evidence supplied for existing event.",
                )

            stmt_alloc_check = (
                select(PaymentAllocation)
                .where(PaymentAllocation.chain_event_id == existing_event.id)
                .with_for_update()
            )
            res_alloc = await self.session.execute(stmt_alloc_check)
            existing_allocation = res_alloc.scalar_one_or_none()

            if existing_allocation:
                if existing_allocation.payment_id == payment.id:
                    # Idempotent repeat for same invoice
                    if callback_token and callback_user_id:
                        await self._consume_callback_token_if_provided(
                            callback_token, callback_user_id
                        )
                        await self.session.commit()
                    return AllocationResult(
                        payment_id=payment.id,
                        outcome=PaymentServiceOutcome.PAYMENT_PAID,
                        detail="Payment is already allocated to this transfer event (idempotent).",
                        chain_event_id=existing_event.id,
                        allocation_id=existing_allocation.id,
                        evidence_digest=f_evidence.evidence_digest,
                        allocated_at=existing_allocation.allocated_at,
                    )
                # Event was already allocated to a different invoice!
                other_id = existing_allocation.payment_id
                return AllocationResult(
                    payment_id=payment.id,
                    outcome=PaymentServiceOutcome.ALREADY_ALLOCATED,
                    detail=f"Transfer event already allocated to payment '{other_id}'.",
                )
            event_obj = existing_event
        else:
            try:
                async with self.session.begin_nested():
                    # Create immutable ChainEvent
                    event_obj = ChainEvent(
                        chain_id=BSC_MAINNET_CHAIN_ID,
                        tx_hash=clean_tx_hash,
                        log_index=log_index,
                        block_number=matched_transfer.block_number,
                        block_hash=matched_transfer.block_hash,
                        block_timestamp=block_ts,
                        token_contract=matched_transfer.contract_address,
                        sender_address=matched_transfer.from_address,
                        recipient_address=matched_transfer.to_address,
                        amount_raw=Decimal(matched_transfer.raw_amount),
                    )
                    self.session.add(event_obj)
                    await self.session.flush()

                    evidence_obj = VerificationEvidence(
                        chain_event_id=event_obj.id,
                        verification_run_id=f_evidence.verification_run_id,
                        verification_status=str(f_evidence.verification_status),
                        finalized_block_hash=(
                            f_evidence.finalized_block_hash or matched_transfer.block_hash
                        ),
                        verification_algorithm_version=f_evidence.verification_algorithm_version,
                        provider_evidence=f_evidence.provider_evidence,
                        evidence_digest=f_evidence.evidence_digest,
                        verified_at=f_evidence.verified_at,
                    )
                    self.session.add(evidence_obj)
                    await self.session.flush()
            except IntegrityError:
                # Concurrent worker inserted ChainEvent
                stmt_event = (
                    select(ChainEvent)
                    .where(
                        ChainEvent.chain_id == BSC_MAINNET_CHAIN_ID,
                        ChainEvent.tx_hash == clean_tx_hash,
                        ChainEvent.log_index == log_index,
                    )
                    .with_for_update()
                )
                event_obj = (await self.session.execute(stmt_event)).scalar_one()

                # Check immutable evidence consistency
                if (
                    event_obj.block_hash != matched_transfer.block_hash
                    or int(event_obj.amount_raw) != matched_transfer.raw_amount
                    or event_obj.sender_address != matched_transfer.from_address
                    or event_obj.recipient_address != matched_transfer.to_address
                ):
                    return AllocationResult(
                        payment_id=payment.id,
                        outcome=PaymentServiceOutcome.INTEGRITY_CONFLICT,
                        detail=(
                            "Conflicting immutable blockchain evidence supplied for existing event."
                        ),
                    )

                stmt_alloc_check = (
                    select(PaymentAllocation)
                    .where(PaymentAllocation.chain_event_id == event_obj.id)
                    .with_for_update()
                )
                res_alloc = await self.session.execute(stmt_alloc_check)
                existing_allocation = res_alloc.scalar_one_or_none()
                if existing_allocation:
                    if existing_allocation.payment_id == payment.id:
                        if callback_token and callback_user_id:
                            await self._consume_callback_token_if_provided(
                                callback_token, callback_user_id
                            )
                            await self.session.commit()
                        return AllocationResult(
                            payment_id=payment.id,
                            outcome=PaymentServiceOutcome.PAYMENT_PAID,
                            detail=(
                                "Payment is already allocated to this transfer event (idempotent)."
                            ),
                            chain_event_id=event_obj.id,
                            allocation_id=existing_allocation.id,
                            evidence_digest=f_evidence.evidence_digest,
                            allocated_at=existing_allocation.allocated_at,
                        )
                    other_id = existing_allocation.payment_id
                    return AllocationResult(
                        payment_id=payment.id,
                        outcome=PaymentServiceOutcome.ALREADY_ALLOCATED,
                        detail=f"Transfer event already allocated to payment '{other_id}'.",
                    )

        # Insert PaymentAllocation
        try:
            async with self.session.begin_nested():
                allocation = PaymentAllocation(
                    payment_id=payment.id,
                    chain_event_id=event_obj.id,
                )
                self.session.add(allocation)
                await self.session.flush()
        except IntegrityError:
            # Caught unique constraint violation from concurrent worker
            logger.warning("IntegrityError on PaymentAllocation insert: event already allocated.")
            return AllocationResult(
                payment_id=payment.id,
                outcome=PaymentServiceOutcome.ALREADY_ALLOCATED,
                detail="Database integrity constraint caught duplicate transfer allocation.",
            )

        # Mark payment PAID atomically
        now = datetime.now(UTC)
        locked_payment.status = PaymentStatus.PAID
        locked_payment.paid_at = now

        # Append-only audit log
        audit = AuditLog(
            actor_id="system",
            action="PAYMENT_ALLOCATED",
            target_type="payment",
            target_id=str(payment.id),
            metadata_={
                "chain_event_id": str(event_obj.id),
                "allocation_id": str(allocation.id),
                "tx_hash": clean_tx_hash,
                "log_index": log_index,
                "amount_raw": str(matched_transfer.raw_amount),
                "evidence_digest": f_evidence.evidence_digest,
            },
        )
        self.session.add(audit)
        await self._consume_callback_token_if_provided(callback_token, callback_user_id)
        await self.session.flush()
        await self.session.commit()

        return AllocationResult(
            payment_id=payment.id,
            outcome=PaymentServiceOutcome.PAYMENT_PAID,
            detail="Payment successfully matched, finalized, and allocated.",
            chain_event_id=event_obj.id,
            allocation_id=allocation.id,
            evidence_digest=f_evidence.evidence_digest,
            allocated_at=allocation.allocated_at,
        )

    def _to_payment_response(self, p: Payment) -> PaymentResponse:
        """Convert database Payment model to validated Pydantic schema."""
        now = datetime.now(UTC)
        is_expired = bool(
            p.status == PaymentStatus.OPEN and p.expires_at is not None and now > p.expires_at
        )
        return PaymentResponse(
            id=p.id,
            wallet_id=p.wallet_id,
            chain_id=p.chain_id,
            token_contract=p.token_contract,
            expected_amount_raw=p.expected_amount_raw,
            expected_amount_usdt=base_units_to_usdt(int(p.expected_amount_raw)),
            expected_sender=p.expected_sender,
            status=PaymentStatus(p.status),
            idempotency_key=p.idempotency_key,
            created_at=p.created_at,
            expires_at=p.expires_at,
            paid_at=p.paid_at,
            is_expired=is_expired,
        )
