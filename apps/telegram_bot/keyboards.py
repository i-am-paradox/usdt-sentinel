"""Standardized reply and inline keyboards for USDT Guardian Pro Telegram Bot."""

from aiogram.types import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
)

from guardian.security.callback_service import CallbackTokenService

# Main menu inline button labels & callbacks (Telegram Bot API 9.4+)
INLINE_VERIFY_TXID = "🔍 Verify USDT"
INLINE_CHECK_BALANCE = "💰 Check Balance"
INLINE_VERIFY_ADDRESS = "🔎 Verify Address"
INLINE_HISTORY = "📜 History"
INLINE_HELP = "❔ Help & Support"

CB_MENU_VERIFY_TXID = "menu:verify_txid"
CB_MENU_BALANCE = "menu:balance"
CB_MENU_VERIFY_ADDRESS = "menu:verify_address"
CB_MENU_HISTORY = "menu:history"
CB_MENU_HELP = "menu:help"
CB_ACT_MENU = "act:menu"

# Legacy reply keyboard button labels (preserved for existing users)
MENU_VERIFY_TXID = "🔍 Verify TXID"
MENU_CHECK_BALANCE = "💰 Check Balance"
MENU_VERIFY_ADDRESS = "👛 Verify Address"
MENU_HISTORY = "📜 History"
MENU_HELP = "❓ Help"


def get_welcome_inline_keyboard() -> InlineKeyboardMarkup:
    """Create minimal, professional public inline keyboard main menu.

    Layout:
    - Row 1: [ 🔍 Verify USDT ] — Full-width first row, PRIMARY style
    - Row 2: [ 💰 Check Balance ] [ ❔ Help & Support ]
    """
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=INLINE_VERIFY_TXID,
                    callback_data=CB_MENU_VERIFY_TXID,
                    style="primary",
                ),
            ],
            [
                InlineKeyboardButton(
                    text=INLINE_CHECK_BALANCE,
                    callback_data=CB_MENU_BALANCE,
                    style="success",
                ),
                InlineKeyboardButton(
                    text=INLINE_HELP,
                    callback_data=CB_MENU_HELP,
                ),
            ],
        ]
    )


def get_verify_prompt_keyboard() -> InlineKeyboardMarkup:
    """Create inline keyboard for Verify USDT prompt with Switch Network and Cancel buttons."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🔄 Switch Network",
                    callback_data=CB_MENU_VERIFY_TXID,
                ),
                InlineKeyboardButton(
                    text="Cancel",
                    callback_data=CB_ACT_MENU,
                ),
            ],
        ]
    )


def get_check_balance_prompt_keyboard() -> InlineKeyboardMarkup:
    """Create inline keyboard for Check Balance prompt with Cancel button."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="Cancel",
                    callback_data=CB_ACT_MENU,
                ),
            ],
        ]
    )


def get_balance_result_keyboard() -> InlineKeyboardMarkup:
    """Create inline keyboard under Check Balance result.

    [ 🔄 Check Another ] [ 🏠 Main Menu ]
    """
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🔄 Check Another",
                    callback_data=CB_MENU_BALANCE,
                    style="success",
                ),
                InlineKeyboardButton(
                    text="🏠 Main Menu",
                    callback_data=CB_ACT_MENU,
                ),
            ],
        ]
    )


def get_back_to_menu_keyboard() -> InlineKeyboardMarkup:
    """Create inline keyboard with a '🏠 Main Menu' button."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🏠 Main Menu",
                    callback_data=CB_ACT_MENU,
                ),
            ],
        ]
    )


def get_invalid_input_keyboard(retry_callback: str = CB_MENU_VERIFY_TXID) -> InlineKeyboardMarkup:
    """Create keyboard for invalid input retry with Try Again and Main Menu."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="🔄 Try Again",
                    callback_data=retry_callback,
                    style="primary",
                ),
                InlineKeyboardButton(
                    text="🏠 Main Menu",
                    callback_data=CB_ACT_MENU,
                ),
            ],
        ]
    )


def get_reply_keyboard_remove() -> ReplyKeyboardRemove:
    """Return ReplyKeyboardRemove to clear any old persistent reply keyboard."""
    return ReplyKeyboardRemove(remove_keyboard=True)


def get_main_menu_keyboard() -> ReplyKeyboardMarkup:
    """Create legacy persistent reply keyboard main menu (for backward compatibility)."""
    return ReplyKeyboardMarkup(
        keyboard=[
            [
                KeyboardButton(text=MENU_VERIFY_TXID),
                KeyboardButton(text=MENU_CHECK_BALANCE),
            ],
            [
                KeyboardButton(text=MENU_HELP),
            ],
        ],
        resize_keyboard=True,
        is_persistent=True,
    )


async def build_verification_action_keyboard(
    tx_hash: str,
    sender: str | None = None,
    receiver: str | None = None,
    user_id: int = 0,
    token_service: CallbackTokenService | None = None,
) -> InlineKeyboardMarkup:
    """Construct professional inline action buttons under transaction verification results.

    Enforces Telegram's 64-byte callback_data limit using server-side tokens.
    Excludes external explorer URLs while providing quick verification and balance actions.
    """
    rows: list[list[InlineKeyboardButton]] = []

    # Row 1: Verify Another & Check Balance (Action buttons with working callbacks)
    rows.append(
        [
            InlineKeyboardButton(
                text="🔍 Verify Another", callback_data="act:new_tx", style="primary"
            ),
            InlineKeyboardButton(
                text="💰 Check Balance", callback_data="act:balance", style="success"
            ),
        ]
    )

    # Row 2: Check Sender & Check Receiver (if addresses available)
    addr_row: list[InlineKeyboardButton] = []
    if sender and token_service and user_id:
        tok_s = await token_service.create_token(
            action="chk_addr",
            user_id=user_id,
            payload={"address": sender, "type": "sender"},
        )
        addr_row.append(
            InlineKeyboardButton(
                text="👤 Check Sender",
                callback_data=f"chk_addr:{tok_s}",
                style="primary",
            )
        )

    if receiver and token_service and user_id:
        tok_r = await token_service.create_token(
            action="chk_addr",
            user_id=user_id,
            payload={"address": receiver, "type": "receiver"},
        )
        addr_row.append(
            InlineKeyboardButton(
                text="📥 Check Receiver",
                callback_data=f"chk_addr:{tok_r}",
                style="primary",
            )
        )

    if addr_row:
        rows.append(addr_row)

    # Row 3: Main Menu
    rows.append(
        [
            InlineKeyboardButton(text="🏠 Main Menu", callback_data="act:menu"),
        ]
    )

    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_public_verification_keyboard(token: str | None = None) -> InlineKeyboardMarkup:
    """Construct inline buttons directly beneath verification results.

    Row 1:
    - 🔍 Verify Another (primary / blue)
    - 📋 More Info (if token provided)
    Row 2:
    - 🏠 Main Menu
    """
    row1 = [
        InlineKeyboardButton(
            text="🔍 Verify Another",
            callback_data="act:new_tx",
            style="primary",
        ),
    ]
    if token:
        row1.append(
            InlineKeyboardButton(
                text="📋 More Info",
                callback_data=f"minfo:{token}",
            )
        )

    return InlineKeyboardMarkup(
        inline_keyboard=[
            row1,
            [
                InlineKeyboardButton(
                    text="🏠 Main Menu",
                    callback_data="act:menu",
                ),
            ],
        ]
    )


def get_more_info_keyboard(token: str) -> InlineKeyboardMarkup:
    """Construct inline keyboard for More Info view with Back to Result button."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="⬅️ Back to Result",
                    callback_data=f"bresult:{token}",
                    style="primary",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="🏠 Main Menu",
                    callback_data="act:menu",
                ),
            ],
        ]
    )


def get_network_selection_keyboard(
    token: str | None = None,
    include_auto: bool = False,
) -> InlineKeyboardMarkup:
    """Construct manual network selection inline keyboard per Phase 2 & 9.

    Layout:
    Select Network:
    [ BEP-20 ] [ ERC-20 ] [ TRC-20 ]
    [ Cancel ]
    """
    prefix = f":{token}" if token else ""
    rows = [
        [
            InlineKeyboardButton(text="BEP-20", callback_data=f"net:bsc{prefix}"),
            InlineKeyboardButton(text="ERC-20", callback_data=f"net:ethereum{prefix}"),
            InlineKeyboardButton(text="TRC-20", callback_data=f"net:tron{prefix}"),
        ]
    ]
    if include_auto:
        rows.append(
            [
                InlineKeyboardButton(text="⚡ Auto Detect", callback_data=f"net:auto{prefix}"),
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(text="Cancel", callback_data=CB_ACT_MENU),
        ]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def get_balance_network_selection_keyboard(token: str | None = None) -> InlineKeyboardMarkup:
    """Construct network selection inline keyboard for EVM wallet balance checks.

    Layout:
    [ BNB Chain ] [ Ethereum ]
    [ Both Networks ]
    [ Cancel ]
    """
    prefix = f":{token}" if token else ""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🟡 BNB Chain", callback_data=f"balnet:bsc{prefix}"),
                InlineKeyboardButton(text="🔷 Ethereum", callback_data=f"balnet:ethereum{prefix}"),
            ],
            [
                InlineKeyboardButton(text="🌐 Both Networks", callback_data=f"balnet:both{prefix}"),
            ],
            [
                InlineKeyboardButton(text="Cancel", callback_data=CB_ACT_MENU),
            ],
        ]
    )
