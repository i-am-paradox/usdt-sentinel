"""Deduplicated monitoring and alerting service delivering critical security incidents to OWNER."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from guardian.core.config import Settings, get_settings

if TYPE_CHECKING:
    from aiogram import Bot

logger = logging.getLogger("guardian.security.alert_service")


class AlertService:
    """Delivers deduplicated security and outage alerts to the trusted OWNER only.

    Invariants:
    1. Owner Isolation: Critical operational alerts are transmitted strictly to OWNER_TELEGRAM_ID.
    2. Spam Prevention: In-memory sliding cooldown deduplicates repeated identical incidents.
    3. Graceful Fallback: Logs alert to critical security log if Telegram dispatch fails.
    """

    _dedup_cache: dict[str, datetime] = {}

    def __init__(
        self,
        bot: Bot | None = None,
        settings: Settings | None = None,
        cooldown_seconds: int = 900,
    ) -> None:
        self.bot = bot
        self.settings = settings or get_settings()
        self.cooldown = timedelta(seconds=cooldown_seconds)

    async def emit_alert(
        self,
        title: str,
        level: str,
        details: dict[str, Any],
        dedup_key: str | None = None,
    ) -> bool:
        """Send a critical alert to the OWNER if not throttled by cooldown."""
        now = datetime.now(UTC)
        key = dedup_key or f"{level}:{title}"

        last_sent = self._dedup_cache.get(key)
        if last_sent and (now - last_sent) < self.cooldown:
            logger.debug("Throttling repeated alert: %s", key)
            return False

        self._dedup_cache[key] = now

        owner_id = self.settings.OWNER_TELEGRAM_ID
        if not owner_id:
            logger.warning(
                "No OWNER_TELEGRAM_ID configured. Alert suppressed: %s - %s",
                title,
                details,
            )
            return False

        icon = "🚨" if level == "CRITICAL" else ("⚠️" if level == "WARNING" else "ℹ️")
        detail_lines = "\n".join(f"• <b>{k}:</b> <code>{v}</code>" for k, v in details.items())
        message_text = (
            f"{icon} <b>USDT GUARDIAN SRE ALERT: {level}</b>\n\n"
            f"<b>Incident:</b> {title}\n"
            f"<b>Time (UTC):</b> <code>{now.strftime('%Y-%m-%d %H:%M:%S')}</code>\n\n"
            f"<b>Details:</b>\n{detail_lines}\n\n"
            f"<i>Action: Inspect /health or invoke /killswitch if required.</i>"
        )

        logger.warning("DISPATCHING OWNER ALERT [%s]: %s - %s", level, title, details)

        if self.bot:
            try:
                await self.bot.send_message(
                    chat_id=owner_id,
                    text=message_text,
                    parse_mode="HTML",
                )
                return True
            except Exception as err:
                logger.error("Failed sending Telegram alert to owner %d: %s", owner_id, err)

        return False
