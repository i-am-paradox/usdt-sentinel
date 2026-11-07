# USDT Guardian Pro — System Architecture

**USDT Guardian Pro** is a high-assurance, watch-only verification platform and private Telegram bot designed to detect, validate, and confirm genuine USDT payments on **BNB Smart Chain (BSC Mainnet)**.

---

## 1. Core Security Invariants

### Invariant 1: Strictly Watch-Only (Zero Private Keys)
- The system is architected as an observer. It verifies incoming ledger entries without custody.
- **Never accepts, parses, or stores private keys, seed phrases, or wallet mnemonics.**
- If any configuration or payload contains private key keywords, the system immediately halts with a `SecurityInvariantError`.

### Invariant 2: Cryptographic On-Chain Proof Only
- **Screenshots and Chat Receipts Rejected**: Digital images and user-provided transaction receipts are trivial to fabricate. They are NEVER treated as proof of payment.
- **Token Symbols Rejected as Proof**: Anyone can deploy an arbitrary BEP-20 smart contract with the symbol `"USDT"`. Token symbols and names are cosmetic.
- **Canonical Contract Enforcement**: The only recognized USDT token contract is the official Binance-Pegged USDT contract:
  ```
  0x55d398326f99059fF775485246999027B3197955
  ```
- **Chain Verification**: The blockchain must strictly match **BSC Mainnet (Chain ID 56)**.
- **Event Validation**: The transaction receipt must contain an EVM log emitted by the approved contract matching topic `Transfer(address,address,uint256)` with the recipient address matching the designated watch wallet:
  ```
  0x<40 hex characters> (Configured via WATCH_RECEIVING_WALLET)
  ```
- **Block Depth**: Payments must reach `CONFIRMATION_BLOCKS_REQUIRED` (default 15 blocks on BSC) before being marked finalized to protect against chain reorgs.

---

## 2. Modular Structure

```
.
├── apps/
│   ├── api/             # FastAPI HTTP service for external status queries & health checks
│   ├── telegram_bot/    # Aiogram 3 bot service for private operator management
│   └── worker/          # Async worker for blockchain polling & verification tasks
├── src/
│   └── guardian/
│       ├── core/        # Centralized Pydantic Settings & environment validation
│       ├── domain/      # Chain constants, canonical token addresses, decimals (18)
│       ├── security/    # Security invariants & forbidden secret detection
│       ├── blockchain/  # Web3.py RPC client & BEP-20 log parsers (Phase 2)
│       ├── verification/# Payment matching & confirmation state engine (Phase 2)
│       └── storage/     # PostgreSQL async models & Redis distributed cache (Phase 2)
├── tests/               # Unit, integration, and security invariant test suite
├── docs/                # Architectural and operational documentation
└── deployment/          # Container manifests and service definitions
```

---

## 3. Configuration & Environment Variables

| Variable | Type | Default | Description |
|---|---|---|---|
| `ENVIRONMENT` | string | `development` | Runtime environment (`development`, `staging`, `production`, `test`) |
| `LOG_LEVEL` | string | `INFO` | Standard logging verbosity |
| `API_HOST` | string | `0.0.0.0` | API bind address |
| `API_PORT` | integer | `8000` | API listen port |
| `SECRET_KEY` | string | *SecretStr* | Application secret for signing and session security |
| `TELEGRAM_BOT_TOKEN` | string | *SecretStr* | Private Telegram Bot API token from @BotFather |
| `TELEGRAM_ADMIN_IDS` | list[int] | `[]` | Authorized Telegram user IDs (comma-separated in .env) |
| `BSC_RPC_URL` | string | `https://bsc-dataseed.binance.org/` | BSC Mainnet JSON-RPC endpoint |
| `BSC_CHAIN_ID` | integer | `56` | Must be 56 for BSC Mainnet |
| `APPROVED_USDT_CONTRACT` | string | `0x55d398326f99059fF775485246999027B3197955` | Canonical Binance-Pegged USDT contract |
| `WATCH_RECEIVING_WALLET` | string | `0x<40 hex characters>` | Watch-only merchant receiving wallet |
| `CONFIRMATION_BLOCKS_REQUIRED` | integer | `15` | Minimum block depth for payment confirmation |
| `DATABASE_URL` | string | `postgresql+asyncpg://...` | PostgreSQL connection string |
| `REDIS_URL` | string | `redis://localhost:6379/0` | Redis connection string |
