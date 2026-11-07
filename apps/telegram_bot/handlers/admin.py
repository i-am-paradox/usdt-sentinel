"""System administration (/health, /admins) command handlers for USDT Guardian Pro."""

import logging
import os
import resource
import shutil
import sys
from datetime import UTC, datetime

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import Message
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import (
    format_admins_message,
    format_health_message,
)
from guardian.blockchain.monitor import RPCHealthMonitor
from guardian.core.config import Settings
from guardian.security.kill_switch import KillSwitchService
from guardian.security.telegram_auth import (
    ACCESS_DENIED_MESSAGE,
    PRIVATE_CHAT_ONLY_MESSAGE,
    PermissionDeniedError,
    TelegramAuthService,
)
from guardian.storage.models import (
    ActiveVerificationLock,
    AuditLog,
    TelegramUser,
    TelegramUserRole,
)

logger = logging.getLogger("guardian.telegram_bot.admin_handler")
admin_router = Router(name="admin")


@admin_router.message(Command("health"))
async def cmd_health(
    message: Message,
    db_session: AsyncSession,
    rpc_monitor: RPCHealthMonitor,
    settings: Settings,
    user_role: TelegramUserRole = TelegramUserRole.PUBLIC,
) -> None:
    """Handle /health command displaying comprehensive SRE system and resource status."""
    if user_role == TelegramUserRole.PUBLIC:
        await message.reply(ACCESS_DENIED_MESSAGE)
        return

    status_msg = await message.reply(
        "⏳ <i>Testing RPC, database, and SRE health...</i>",
        parse_mode="HTML",
    )

    db_state = "CONNECTED"
    try:
        await db_session.execute(text("SELECT 1"))
    except Exception as err:
        logger.error("Health check database failure: %s", err)
        db_state = "FAILED"

    try:
        report = await rpc_monitor.check_health()
        rpc_state = str(report.overall_state)
    except Exception as err:
        logger.error("Health check RPC monitor failure: %s", err)
        rpc_state = "UNAVAILABLE"

    kill_switch_state = "NORMAL"
    try:
        kill_service = KillSwitchService(db_session, settings)
        is_killed, _ = await kill_service.is_public_verification_killed()
        if is_killed:
            kill_switch_state = "ENGAGED"
    except Exception as err:
        logger.error("Health check kill switch lookup failed: %s", err)
        kill_switch_state = "UNKNOWN"

    concurrency_slots = f"0/{settings.MAX_CONCURRENT_VERIFICATIONS}"
    try:
        now = datetime.now(UTC)
        active_locks = (
            await db_session.execute(
                select(func.count(ActiveVerificationLock.id)).where(
                    ActiveVerificationLock.expires_at >= now
                )
            )
        ).scalar() or 0
        concurrency_slots = f"{active_locks}/{settings.MAX_CONCURRENT_VERIFICATIONS}"
    except Exception as err:
        logger.error("Health check concurrency lookup failed: %s", err)

    try:
        raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = round(raw_rss / (1024 * 1024) if sys.platform == "darwin" else raw_rss / 1024, 1)
        disk_free = round(shutil.disk_usage(".").free / (1024**3), 1)
        load_1m = round(os.getloadavg()[0], 2) if hasattr(os, "getloadavg") else 0.0
        sys_res = {
            "memory_mb": rss_mb,
            "disk_free_gb": disk_free,
            "load_avg_1m": load_1m,
        }
    except Exception as err:
        logger.warning("Could not read host resources: %s", err)
        sys_res = {}

    health_info = {
        "environment": settings.ENVIRONMENT,
        "rpc_state": rpc_state,
        "database_state": db_state,
        "kill_switch_state": kill_switch_state,
        "concurrency_slots": concurrency_slots,
        "system_resources": sys_res,
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    reply_text = format_health_message(health_info)
    await status_msg.edit_text(reply_text, parse_mode="HTML")


@admin_router.message(Command("killswitch"))
async def cmd_killswitch(
    message: Message,
    user_id: int,
    db_session: AsyncSession,
    auth_service: TelegramAuthService,
    settings: Settings,
) -> None:
    """Handle /killswitch managing emergency public verification kill switch (OWNER only)."""
    if not message.chat or message.chat.type != "private":
        await message.reply(PRIVATE_CHAT_ONLY_MESSAGE)
        return

    # Strict server-side OWNER check
    role = await auth_service.get_user_role(user_id)
    if role != TelegramUserRole.OWNER:
        logger.warning("Unauthorized user %d attempted /killswitch", user_id)
        await message.reply(ACCESS_DENIED_MESSAGE)
        return

    parts = (message.text or "").split()
    kill_service = KillSwitchService(db_session, settings)

    if len(parts) == 1 or (len(parts) >= 2 and parts[1].lower() == "status"):
        is_killed, reason = await kill_service.is_public_verification_killed()
        env_override = getattr(settings, "KILL_SWITCH_PUBLIC_VERIFICATION", False)
        status_str = (
            "🔴 <b>ENGAGED (PUBLIC VERIFICATION DISABLED)</b>"
            if is_killed
            else "🟢 <b>HEALTHY (PUBLIC VERIFICATION ENABLED)</b>"
        )
        text_out = (
            f"🛡️ <b>EMERGENCY KILL SWITCH STATUS</b>\n\n"
            f"• <b>Status:</b> {status_str}\n"
            f"• <b>Reason:</b> <code>{reason or 'None'}</code>\n"
            f"• <b>Environment Override:</b> <code>{env_override}</code>\n\n"
            f"<b>Commands:</b>\n"
            f"• <code>/killswitch on [reason]</code> — Engage immediately\n"
            f"• <code>/killswitch off confirm</code> — Disengage (requires confirmation)\n"
        )
        await message.reply(text_out, parse_mode="HTML")
        return

    subcmd = parts[1].lower()
    if subcmd == "on":
        reason = " ".join(parts[2:]) if len(parts) > 2 else "Emergency kill switch engaged by OWNER"
        await kill_service.activate_kill_switch(actor_id=user_id, reason=reason)
        await message.reply(
            f"🚨 <b>EMERGENCY KILL SWITCH ENGAGED</b>\n\n"
            f"Public verification is now immediately disabled across all service instances.\n"
            f"<b>Reason:</b> <code>{reason}</code>\n"
            f"<i>Audit event recorded.</i>",
            parse_mode="HTML",
        )
        return

    if subcmd == "off":
        if len(parts) < 3 or parts[2].lower() != "confirm":
            await message.reply(
                "⚠️ <b>Confirmation Required:</b>\n"
                "To safely restore public verification, you must confirm by running:\n"
                "<code>/killswitch off confirm</code>",
                parse_mode="HTML",
            )
            return
        await kill_service.deactivate_kill_switch(actor_id=user_id)
        await message.reply(
            "🟢 <b>KILL SWITCH DISENGAGED</b>\n\n"
            "Public verification has been re-enabled.\n"
            "<i>Audit event recorded.</i>",
            parse_mode="HTML",
        )
        return

    await message.reply(
        "ℹ️ <b>Unknown killswitch action.</b> Use:\n"
        "• <code>/killswitch status</code>\n"
        "• <code>/killswitch on [reason]</code>\n"
        "• <code>/killswitch off confirm</code>",
        parse_mode="HTML",
    )


@admin_router.message(Command("admins"))
async def cmd_admins(
    message: Message,
    user_id: int,
    auth_service: TelegramAuthService,
) -> None:
    """Handle /admins command managing RBAC user roles (OWNER only)."""
    if not message.text:
        return

    parts = message.text.split()
    owner_id = auth_service.get_bootstrap_owner_id()

    # Subcommand: list (default)
    if len(parts) == 1:
        users = await auth_service.list_users()
        text_out = format_admins_message(users, owner_id)
        await message.reply(text_out, parse_mode="HTML")
        return

    subcmd = parts[1].lower()

    # Subcommand: add <telegram_id> <role> [label]
    if subcmd == "add":
        if len(parts) < 4:
            await message.reply(
                "ℹ️ <b>Usage:</b>\n"
                "<code>/admins add &lt;telegram_id&gt; &lt;role&gt; [label]</code>\n\n"
                "<i>Roles:</i> ADMIN, OPERATOR, VIEWER",
                parse_mode="HTML",
            )
            return

        try:
            target_id = int(parts[2].strip())
        except ValueError:
            await message.reply(
                "❌ <b>Invalid ID:</b> Telegram user ID must be numeric.",
                parse_mode="HTML",
            )
            return

        role_str = parts[3].strip().upper()
        try:
            role = TelegramUserRole(role_str)
        except ValueError:
            await message.reply(
                f"❌ <b>Invalid Role:</b> '{role_str}' is not recognized. "
                "Must be one of: OWNER, ADMIN, OPERATOR, VIEWER.",
                parse_mode="HTML",
            )
            return

        label = parts[4].strip() if len(parts) >= 5 else None

        try:
            updated_user = await auth_service.add_or_update_user(
                actor_id=user_id,
                target_id=target_id,
                role=role,
                label=label,
            )
            await message.reply(
                f"✅ <b>User Configured:</b> <code>{updated_user.telegram_id}</code> "
                f"is now <b>{updated_user.role}</b>.",
                parse_mode="HTML",
            )
        except PermissionDeniedError as err:
            await message.reply(f"⛔ <b>Permission Denied:</b> {err}", parse_mode="HTML")
        return

    # Subcommand: revoke <telegram_id>
    if subcmd == "revoke":
        if len(parts) < 3:
            await message.reply(
                "ℹ️ <b>Usage:</b> <code>/admins revoke &lt;telegram_id&gt;</code>",
                parse_mode="HTML",
            )
            return

        try:
            target_id = int(parts[2].strip())
        except ValueError:
            await message.reply(
                "❌ <b>Invalid ID:</b> Telegram user ID must be numeric.",
                parse_mode="HTML",
            )
            return

        try:
            revoked = await auth_service.revoke_user(actor_id=user_id, target_id=target_id)
            if revoked:
                await message.reply(
                    f"✅ <b>User Revoked:</b> User <code>{target_id}</code> access removed.",
                    parse_mode="HTML",
                )
            else:
                await message.reply(
                    f"ℹ️ <b>User Not Found:</b> User <code>{target_id}</code> "
                    "not found or inactive.",
                    parse_mode="HTML",
                )
        except PermissionDeniedError as err:
            await message.reply(f"⛔ <b>Permission Denied:</b> {err}", parse_mode="HTML")
        return

    await message.reply(
        "ℹ️ <b>Unknown Subcommand.</b> Use:\n"
        "• <code>/admins</code> (List)\n"
        "• <code>/admins add &lt;id&gt; &lt;role&gt;</code>\n"
        "• <code>/admins revoke &lt;id&gt;</code>",
        parse_mode="HTML",
    )


@admin_router.message(Command("claim_owner"))
async def cmd_claim_owner(
    message: Message,
    user_id: int,
    db_session: AsyncSession,
    settings: Settings,
) -> None:
    """Handle /claim_owner command.

    Strict Security Invariants:
    1. Only the preconfigured OWNER_TELEGRAM_ID can claim ownership.
    2. Only accepted in private 1-on-1 chat.
    3. An arbitrary Telegram user can NEVER claim ownership.
    """
    if not message.chat or message.chat.type != "private":
        await message.reply(PRIVATE_CHAT_ONLY_MESSAGE)
        return

    if not settings.OWNER_TELEGRAM_ID or user_id != settings.OWNER_TELEGRAM_ID:
        logger.warning(
            "Security: Unauthorized user %d attempted /claim_owner (expected %s)",
            user_id,
            settings.OWNER_TELEGRAM_ID,
        )
        await message.reply(ACCESS_DENIED_MESSAGE)
        return

    # Atomic DB persistence of owner
    stmt = select(TelegramUser).where(TelegramUser.telegram_id == user_id)
    user = (await db_session.execute(stmt)).scalar_one_or_none()
    now = datetime.now(UTC)
    if user:
        user.role = TelegramUserRole.OWNER.value
        user.is_active = True
        user.updated_at = now
    else:
        user = TelegramUser(
            telegram_id=user_id,
            role=TelegramUserRole.OWNER.value,
            username=message.from_user.username if message.from_user else None,
            label="Bootstrap Owner (Claimed)",
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        db_session.add(user)

    audit = AuditLog(
        actor_id=str(user_id),
        action="OWNER_CLAIMED",
        target_type="telegram_user",
        target_id=str(user_id),
        metadata_={"claimed_at": now.isoformat()},
    )
    db_session.add(audit)
    await db_session.commit()

    await message.reply(
        "👑 <b>Ownership Claimed</b>\n"
        f"Telegram user ID <code>{user_id}</code> is confirmed as system <b>OWNER</b>.",
        parse_mode="HTML",
    )
