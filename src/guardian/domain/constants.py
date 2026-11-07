"""Domain constants for USDT Guardian Pro.

Defines canonical blockchain parameters, token contract addresses, and
EVM event topics for BNB Smart Chain (BSC Mainnet).
"""

from typing import Final

# BSC Mainnet Chain ID
BSC_MAINNET_CHAIN_ID: Final[int] = 56

# Canonical Binance-Pegged USDT (BSC-USD) Token Contract on BSC Mainnet
# Decimals: 18 (Crucial: BEP-20 USDT on BSC uses 18 decimals, unlike ERC-20 USDT which uses 6)
APPROVED_USDT_CONTRACT: Final[str] = "0x55d398326f99059fF775485246999027B3197955"
USDT_DECIMALS: Final[int] = 18
USDT_SYMBOL: Final[str] = "USDT"

# Dedicated Watch-Only Receiving Wallet (Default null placeholder, configure via environment)
WATCH_RECEIVING_WALLET: Final[str] = "0x0000000000000000000000000000000000000000"

# Standard ERC-20 / BEP-20 Transfer Event Signature and Topic0 hash
# keccak256("Transfer(address,address,uint256)")
TRANSFER_EVENT_SIGNATURE: Final[str] = "Transfer(address,address,uint256)"
TRANSFER_EVENT_TOPIC0: Final[str] = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)

# Minimum block confirmations recommended on BSC for safe finality
DEFAULT_CONFIRMATION_BLOCKS: Final[int] = 15
