"""Adversarial and security test suite: Telegram Bot Authentication, RBAC & Hostile Input.

Mandatory Audit Scenarios Covered:
18. Unauthorized Telegram commands are denied (Default-DENY).
19. Unauthorized callback actions are denied (RBAC on inline button clicks).
20. Replay of Telegram updates is idempotent (Deduplication middleware drops replayed update_ids).
21. Invalid or hostile input does not crash services (SQL injection, XSS, malformed types).
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from aiogram import Bot
from aiogram.client.session.base import BaseSession
from aiogram.methods import AnswerCallbackQuery, EditMessageText, SendMessage
from aiogram.methods.base import TelegramMethod, TelegramType
from aiogram.types import CallbackQuery, Chat, Message, Update, User
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from apps.telegram_bot.main import build_bot
from guardian.blockchain.balance import BalanceResult
from guardian.core.config import Settings
from guardian.domain.constants import APPROVED_USDT_CONTRACT
from guardian.security.telegram_auth import (
    ACCESS_DENIED_MESSAGE,
    PRIVATE_CHAT_ONLY_MESSAGE,
    TelegramAuthService,
)
from guardian.storage.models import AuditLog, Base, TelegramUser, TelegramUserRole

TEST_DB_URL = "postgresql+asyncpg://postgres:postgres@localhost:5432/usdt_guardian_test"

OWNER_ID = 111111111
VIEWER_ID = 444444444
UNAUTHORIZED_ID = 999999999


class RecordingTelegramSession(BaseSession):
    def __init__(self) -> None:
        super().__init__()
        self.requests: list[Any] = []
        self._msg_id_seq = 100

    async def make_request(
        self,
        bot: Bot,
        method: TelegramMethod[TelegramType],
        timeout: int | None = None,
    ) -> Any:
        self.requests.append(method)
        self._msg_id_seq += 1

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

        if isinstance(method, EditMessageText):
            edit_raw_id = method.chat_id
            if (
                edit_raw_id is not None
                and isinstance(edit_raw_id, (int, str))
                and str(edit_raw_id).lstrip("-").isdigit()
            ):
                chat_id = int(edit_raw_id)
            else:
                chat_id = 12345
            msg = Message(
                message_id=method.message_id or self._msg_id_seq,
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
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks, system_kill_switches, "
                "telegram_callback_tokens, telegram_users, "
                "audit_logs, payments, wallets RESTART IDENTITY CASCADE;"
            )
        )
    yield
    async with db_engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE verification_cache_entries, rate_limit_entries, "
                "active_verification_locks, system_kill_switches, "
                "telegram_callback_tokens, telegram_users, "
                "audit_logs, payments, wallets RESTART IDENTITY CASCADE;"
            )
        )


@pytest_asyncio.fixture
async def bot_harness(db_engine, clean_db):
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=OWNER_ID,
        TELEGRAM_ADMIN_IDS=[OWNER_ID],
    )

    # Seed roles in test database
    async with session_maker() as db_sess:
        viewer = TelegramUser(
            telegram_id=VIEWER_ID,
            role=TelegramUserRole.VIEWER.value,
            username="viewer_user",
            label="Read-only Auditor",
            is_active=True,
        )
        db_sess.add(viewer)
        await db_sess.commit()

    mock_balance = AsyncMock()
    mock_balance.get_wallet_usdt_balance.return_value = BalanceResult(
        status="CONSISTENT",
        wallet_address="0x2222222222222222222222222222222222222222",
        token_contract=APPROVED_USDT_CONTRACT,
        balance_usdt=Decimal("0.00"),
        raw_amount=0,
        block_number=40_000_000,
        observed_at=datetime.now(UTC),
        detail="OK",
    )

    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session
    return bot, dp, session


def _create_message_update(
    update_id: int, user_id: int, text: str, chat_type: str = "private"
) -> Update:
    return Update(
        update_id=update_id,
        message=Message(
            message_id=update_id * 10,
            date=datetime.now(UTC),
            chat=Chat(id=user_id, type=chat_type),
            from_user=User(id=user_id, is_bot=False, first_name="Tester"),
            text=text,
        ),
    )


def _create_callback_update(update_id: int, user_id: int, callback_data: str) -> Update:
    return Update(
        update_id=update_id,
        callback_query=CallbackQuery(
            id=f"cb_{update_id}",
            from_user=User(id=user_id, is_bot=False, first_name="Tester"),
            chat_instance="instance_01",
            data=callback_data,
            message=Message(
                message_id=update_id * 10,
                date=datetime.now(UTC),
                chat=Chat(id=user_id, type="private"),
                from_user=User(id=999, is_bot=True, first_name="Bot"),
                text="Confirm action?",
            ),
        ),
    )


@pytest.mark.asyncio
async def test_case_18_unauthorized_telegram_commands_denied(bot_harness):
    """Case 18: Unregistered user receives access denied on all commands."""
    bot, dp, session = bot_harness

    update = _create_message_update(update_id=101, user_id=UNAUTHORIZED_ID, text="/balance")
    await dp.feed_update(bot, update)

    assert len(session.requests) == 1
    resp = session.requests[0]
    assert isinstance(resp, SendMessage)
    assert ACCESS_DENIED_MESSAGE in resp.text


@pytest.mark.asyncio
async def test_case_19_unauthorized_callback_actions_denied(bot_harness):
    """Case 19: Viewer role clicking allocation confirmation callback is denied."""
    bot, dp, session = bot_harness

    cb_data = "alloc:00000000-0000-0000-0000-000000000001:0x1111:0"
    update = _create_callback_update(update_id=102, user_id=VIEWER_ID, callback_data=cb_data)
    await dp.feed_update(bot, update)

    # Check that AnswerCallbackQuery was invoked with permission denied alert
    answers = [r for r in session.requests if isinstance(r, AnswerCallbackQuery)]
    assert len(answers) >= 1
    denial_alert = answers[0]
    assert "Permission Denied" in (denial_alert.text or "")
    assert denial_alert.show_alert


@pytest.mark.asyncio
async def test_case_20_replay_of_telegram_updates_is_idempotent(bot_harness):
    """Case 20: Submitting the same update_id repeatedly is dropped by deduplication."""
    bot, dp, session = bot_harness

    update = _create_message_update(update_id=103, user_id=OWNER_ID, text="/help")

    # Feed the same update three times
    await dp.feed_update(bot, update)
    await dp.feed_update(bot, update)
    await dp.feed_update(bot, update)

    # Exactly ONE response must be dispatched
    help_replies = [r for r in session.requests if isinstance(r, SendMessage)]
    assert len(help_replies) == 1


@pytest.mark.asyncio
async def test_case_21_hostile_input_does_not_crash_services(bot_harness):
    """Case 21: Hostile SQL injection, script injection, and oversized inputs fail safely."""
    bot, dp, session = bot_harness

    hostile_payloads = [
        "/verify ' OR 1=1 --",
        "/verify <script>alert('xss')</script>",
        "/verify 0x" + "9" * 5000,
        "/invoice -99999999",
        "/invoice NaN",
        "/invoice 10.0000000000000000000000001",  # >18 decimals
        "/admins add invalid_id ADMIN",
    ]

    for i, payload in enumerate(hostile_payloads, start=200):
        update = _create_message_update(update_id=i, user_id=OWNER_ID, text=payload)
        # Must execute without throwing unhandled exceptions
        await dp.feed_update(bot, update)

    # All hostile inputs produced responses without crashing the dispatcher
    assert len(session.requests) >= len(hostile_payloads)


@pytest.mark.asyncio
async def test_case_22_arbitrary_user_cannot_claim_ownership_during_startup(bot_harness, db_engine):
    """Case 22: Arbitrary unconfigured user cannot claim ownership on startup."""
    bot, dp, session = bot_harness

    update = _create_message_update(update_id=301, user_id=UNAUTHORIZED_ID, text="/claim_owner")
    await dp.feed_update(bot, update)

    assert len(session.requests) == 1
    resp = session.requests[0]
    assert isinstance(resp, SendMessage)
    assert ACCESS_DENIED_MESSAGE in resp.text

    # Verify no owner was created in database
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as db_sess:
        owners = (
            (
                await db_sess.execute(
                    select(TelegramUser).where(TelegramUser.role == TelegramUserRole.OWNER.value)
                )
            )
            .scalars()
            .all()
        )
        assert len(owners) == 0


@pytest.mark.asyncio
async def test_case_23_claim_owner_in_group_chat_rejected(bot_harness):
    """Case 23: Even the authorized owner cannot claim ownership in a group chat."""
    bot, dp, session = bot_harness

    update = _create_message_update(
        update_id=302, user_id=OWNER_ID, text="/claim_owner", chat_type="group"
    )
    await dp.feed_update(bot, update)

    assert len(session.requests) == 1
    resp = session.requests[0]
    assert isinstance(resp, SendMessage)
    assert PRIVATE_CHAT_ONLY_MESSAGE in resp.text


@pytest.mark.asyncio
async def test_case_24_authorized_owner_claims_ownership_persisted(bot_harness, db_engine):
    """Case 24: Configured OWNER_TELEGRAM_ID claims ownership in private chat and persists to DB."""
    bot, dp, session = bot_harness

    update = _create_message_update(update_id=303, user_id=OWNER_ID, text="/claim_owner")
    await dp.feed_update(bot, update)

    assert len(session.requests) == 1
    resp = session.requests[0]
    assert isinstance(resp, SendMessage)
    assert "Ownership Claimed" in resp.text
    assert str(OWNER_ID) in resp.text

    # Verify DB persistence and AuditLog
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as db_sess:
        owner_user = (
            await db_sess.execute(select(TelegramUser).where(TelegramUser.telegram_id == OWNER_ID))
        ).scalar_one_or_none()
        assert owner_user is not None
        assert owner_user.role == TelegramUserRole.OWNER.value
        assert owner_user.is_active is True

        audit = (
            await db_sess.execute(
                select(AuditLog).where(
                    AuditLog.target_id == str(OWNER_ID),
                    AuditLog.action == "OWNER_CLAIMED",
                )
            )
        ).scalar_one_or_none()
        assert audit is not None


@pytest.mark.asyncio
async def test_case_25_claim_owner_when_owner_id_unset_denied(db_engine, clean_db):
    """Case 25: When OWNER_TELEGRAM_ID is unset, no user can claim ownership."""
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=None,
        TELEGRAM_ADMIN_IDS=[],
    )

    mock_balance = AsyncMock()
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    update = _create_message_update(update_id=304, user_id=987654321, text="/claim_owner")
    await dp.feed_update(bot, update)

    assert len(session.requests) == 1
    resp = session.requests[0]
    assert isinstance(resp, SendMessage)
    assert ACCESS_DENIED_MESSAGE in resp.text


@pytest.mark.asyncio
async def test_case_26_admin_in_settings_cannot_claim_ownership(db_engine, clean_db):
    """Case 26: Configured secondary admin cannot claim ownership when
    OWNER_TELEGRAM_ID is unset or different.
    """
    session_maker = async_sessionmaker(bind=db_engine, class_=AsyncSession, expire_on_commit=False)
    session = RecordingTelegramSession()
    admin_id = 555666777
    settings = Settings(
        ENVIRONMENT="test",
        SECRET_KEY="test-secret-key-minimum-32-characters-long",
        TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
        OWNER_TELEGRAM_ID=None,  # Owner unset -> fail closed
        TELEGRAM_ADMIN_IDS=[admin_id],
    )

    mock_balance = AsyncMock()
    mock_finality = AsyncMock()
    bot, dp = build_bot(
        settings=settings,
        session_maker=session_maker,
        finality_engine=mock_finality,
        balance_service=mock_balance,
    )
    bot.session = session

    # Admin attempts /claim_owner
    update = _create_message_update(update_id=305, user_id=admin_id, text="/claim_owner")
    await dp.feed_update(bot, update)

    assert len(session.requests) == 1
    resp = session.requests[0]
    assert isinstance(resp, SendMessage)
    # The middleware rejects with permission denied since claim_owner is OWNER only,
    # or access denied
    assert "Permission Denied" in resp.text or ACCESS_DENIED_MESSAGE in resp.text

    # Verify no owner created in DB
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as db_sess:
        owners = (
            (
                await db_sess.execute(
                    select(TelegramUser).where(TelegramUser.role == TelegramUserRole.OWNER.value)
                )
            )
            .scalars()
            .all()
        )
        assert len(owners) == 0


@pytest.mark.asyncio
async def test_case_27_auth_service_get_bootstrap_owner_fails_closed_when_unset(db_engine):
    """Case 27: get_bootstrap_owner_id strictly returns None if OWNER_TELEGRAM_ID is unset."""
    async_session = async_sessionmaker(bind=db_engine, class_=AsyncSession)
    async with async_session() as session:
        # Settings with ADMIN_IDS but no OWNER_TELEGRAM_ID
        settings = Settings(
            ENVIRONMENT="test",
            SECRET_KEY="test-secret-key-minimum-32-characters-long",
            TELEGRAM_BOT_TOKEN="123456789:AA_TEST_TOKEN",
            OWNER_TELEGRAM_ID=None,
            TELEGRAM_ADMIN_IDS=[111222333, 444555666],
        )
        auth = TelegramAuthService(session=session, settings=settings)
        # Invariant: Must be None, never secondary admin
        assert auth.get_bootstrap_owner_id() is None

        # User role for admin must be ADMIN, never OWNER
        role = await auth.get_user_role(111222333)
        assert role == TelegramUserRole.ADMIN
