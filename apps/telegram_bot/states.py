"""FSM states for USDT Guardian Pro Telegram Bot."""

from aiogram.fsm.state import State, StatesGroup


class UserState(StatesGroup):
    """User conversational input states."""

    waiting_for_txid = State()
    waiting_for_address = State()
    waiting_for_network_selection = State()
    waiting_for_balance_network = State()
