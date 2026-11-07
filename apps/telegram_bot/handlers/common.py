"""Common command handlers (/start, /help) and modern inline menu navigation."""

import logging

from aiogram import F, Router
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.types import (
    CallbackQuery,
    Message,
    ReplyKeyboardRemove,
)
from sqlalchemy.ext.asyncio import AsyncSession

from apps.telegram_bot.formatters.message_formatter import (
    format_check_balance_prompt,
    format_help_message,
    format_history_message,
    format_select_network_prompt,
    format_start_message,
)
from apps.telegram_bot.keyboards import (
    CB_ACT_MENU,
    CB_MENU_BALANCE,
    CB_MENU_HELP,
    CB_MENU_HISTORY,
    CB_MENU_VERIFY_ADDRESS,
    CB_MENU_VERIFY_TXID,
    MENU_HELP,
    MENU_VERIFY_ADDRESS,
    MENU_VERIFY_TXID,
    get_back_to_menu_keyboard,
    get_check_balance_prompt_keyboard,
    get_network_selection_keyboard,
    get_welcome_inline_keyboard,
)
from apps.telegram_bot.states import UserState
from guardian.storage.models import TelegramUserRole
from guardian.storage.payment_service import PaymentService

logger = logging.getLogger("guardian.telegram_bot.common")
common_router = Router(name="common")


@common_router.message(Command("start"))
async def cmd_start(
    message: Message,
    user_id: int,
    user_role: TelegramUserRole,
    state: FSMContext,
) -> None:
    """Handle /start command with role badge, inline menu, and reply keyboard removal."""
    await state.clear()
    logger.info("Handling /start command for user %d (role=%s)", user_id, user_role.value)
    text = format_start_message(user_id=user_id, role=user_role)

    cleaner = await message.answer(
        "⚡ <i>Initializing interface...</i>",
        reply_markup=ReplyKeyboardRemove(),
        parse_mode="HTML",
    )
    try:
        await cleaner.delete()
    except Exception:
        pass

    await message.reply(
        text,
        parse_mode="HTML",
        reply_markup=get_welcome_inline_keyboard(),
    )


@common_router.message(Command("cancel"))
@common_router.message(F.text.casefold().in_({"cancel", "/cancel", "menu", "/menu"}))
async def cmd_cancel(
    message: Message,
    user_id: int,
    user_role: TelegramUserRole,
    state: FSMContext,
) -> None:
    """Handle /cancel or cancel text, clearing pending FSM states and returning to main menu."""
    await state.clear()
    logger.info("User %d cancelled current operation via command/text", user_id)
    text = format_start_message(user_id=user_id, role=user_role)
    await message.reply(
        "❌ <i>Operation cancelled. Returning to main menu.</i>\n\n" + text,
        parse_mode="HTML",
        reply_markup=get_welcome_inline_keyboard(),
    )


@common_router.message(Command("help"))
@common_router.message(F.text.in_({MENU_HELP, "Help"}))
async def cmd_help(message: Message, user_role: TelegramUserRole) -> None:
    """Handle /help command or legacy Help reply button."""
    text = format_help_message(role=user_role)
    await message.reply(
        text,
        parse_mode="HTML",
        reply_markup=get_back_to_menu_keyboard(),
    )


@common_router.message(F.text.in_({MENU_VERIFY_TXID, "Verify TXID"}))
async def btn_verify_txid(message: Message, state: FSMContext) -> None:
    """Handle legacy Verify TXID reply button and present network selection."""
    await state.clear()
    await state.set_state(UserState.waiting_for_network_selection)
    await message.reply(
        format_select_network_prompt(),
        parse_mode="HTML",
        reply_markup=get_network_selection_keyboard(),
    )


@common_router.message(F.text.in_({MENU_VERIFY_ADDRESS, "Verify Address"}))
async def btn_verify_address(message: Message, state: FSMContext) -> None:
    """Handle legacy Verify Address reply button and dismiss old keyboard."""
    await state.clear()
    await state.set_state(UserState.waiting_for_address)
    await message.reply(
        format_check_balance_prompt(),
        parse_mode="HTML",
        reply_markup=get_check_balance_prompt_keyboard(),
    )


# =============================================================================
# INLINE MENU CALLBACK HANDLERS (TELEGRAM BOT API 9.4+ INLINE BUTTONS)
# =============================================================================


@common_router.callback_query(F.data.in_({CB_MENU_VERIFY_TXID, "act:new_tx"}))
async def cb_menu_verify_txid(callback: CallbackQuery, state: FSMContext) -> None:
    """Handle '🔍 Verify USDT' inline button, resetting state and prompting for network selection."""
    await callback.answer()
    await state.clear()
    await state.set_state(UserState.waiting_for_network_selection)
    text = format_select_network_prompt()
    keyboard = get_network_selection_keyboard()
    if callback.message and isinstance(callback.message, Message):
        try:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=keyboard)
        except Exception:
            await callback.message.reply(text, parse_mode="HTML", reply_markup=keyboard)


@common_router.callback_query(F.data.in_({CB_MENU_BALANCE, "act:balance", "act:new_balance"}))
async def cb_menu_balance(callback: CallbackQuery, state: FSMContext) -> None:
    """Handle '💰 Check Balance' inline button, resetting state and prompting for address."""
    await callback.answer()
    await state.clear()
    await state.set_state(UserState.waiting_for_address)
    text = format_check_balance_prompt()
    keyboard = get_check_balance_prompt_keyboard()
    if callback.message and isinstance(callback.message, Message):
        try:
            await callback.message.edit_text(text, parse_mode="HTML", reply_markup=keyboard)
        except Exception:
            await callback.message.reply(text, parse_mode="HTML", reply_markup=keyboard)


@common_router.callback_query(F.data == CB_MENU_VERIFY_ADDRESS)
async def cb_menu_verify_address(callback: CallbackQuery, state: FSMContext) -> None:
    """Handle legacy Verify Address inline button by redirecting to Check Balance."""
    await cb_menu_balance(callback, state)


@common_router.callback_query(F.data == CB_MENU_HISTORY)
async def cb_menu_history(
    callback: CallbackQuery,
    db_session: AsyncSession,
    user_role: TelegramUserRole,
) -> None:
    """Handle '📜 History' inline button, displaying recent invoices for non-public users only."""
    if user_role == TelegramUserRole.PUBLIC:
        await callback.answer(
            "⛔ Access Denied: Payment ledger is restricted to administrators.",
            show_alert=True,
        )
        return

    await callback.answer("Loading payment history...")
    if callback.message and isinstance(callback.message, Message):
        try:
            service = PaymentService(db_session)
            payments = await service.list_payments(limit=15)
            text = format_history_message(payments)
            try:
                await callback.message.edit_text(
                    text,
                    parse_mode="HTML",
                    reply_markup=get_back_to_menu_keyboard(),
                )
            except Exception:
                await callback.message.reply(
                    text,
                    parse_mode="HTML",
                    reply_markup=get_back_to_menu_keyboard(),
                )
        except Exception as err:
            logger.exception("Error checking history from inline menu: %s", err)
            err_text = "❌ <b>History Error:</b> Failed retrieving payment ledger records."
            await callback.message.reply(
                err_text,
                parse_mode="HTML",
                reply_markup=get_back_to_menu_keyboard(),
            )


@common_router.callback_query(F.data == CB_MENU_HELP)
async def cb_menu_help(
    callback: CallbackQuery,
    user_role: TelegramUserRole,
) -> None:
    """Handle '❔ Help & Support' inline button, displaying permitted commands."""
    await callback.answer()
    if callback.message and isinstance(callback.message, Message):
        text = format_help_message(role=user_role)
        try:
            await callback.message.edit_text(
                text,
                parse_mode="HTML",
                reply_markup=get_back_to_menu_keyboard(),
            )
        except Exception:
            await callback.message.reply(
                text,
                parse_mode="HTML",
                reply_markup=get_back_to_menu_keyboard(),
            )


@common_router.callback_query(F.data.in_({CB_ACT_MENU, "act:cancel", "cancel", "menu", "act:menu"}))
async def cb_act_menu(
    callback: CallbackQuery,
    user_id: int,
    user_role: TelegramUserRole,
    state: FSMContext,
) -> None:
    """Handle '🏠 Main Menu' / Cancel inline button, restoring welcome message and inline menu."""
    await state.clear()
    await callback.answer()
    if callback.message and isinstance(callback.message, Message):
        text = format_start_message(user_id=user_id, role=user_role)
        try:
            await callback.message.edit_text(
                text,
                parse_mode="HTML",
                reply_markup=get_welcome_inline_keyboard(),
            )
        except Exception:
            await callback.message.reply(
                text,
                parse_mode="HTML",
                reply_markup=get_welcome_inline_keyboard(),
            )
