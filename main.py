"""USDT Guardian Pro - Application Entrypoint.

This file provides a standard root entrypoint (`python main.py`) for cloud
deployment environments (Botkeep, Heroku, Render, Docker, etc.) while
internally delegating to `apps.telegram_bot.main`.
"""

import asyncio
import sys
from pathlib import Path

# Add project root and src/ directory to Python path
CURRENT_DIR = Path(__file__).resolve().parent
SRC_DIR = CURRENT_DIR / "src"

if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def main() -> None:
    """Run the USDT Guardian Pro Telegram Bot."""
    from apps.telegram_bot.main import main as run_bot

    asyncio.run(run_bot())


if __name__ == "__main__":
    main()
