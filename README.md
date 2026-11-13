# USDT Sentinel

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![CI](https://github.com/i-am-paradox/usdt-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/i-am-paradox/usdt-sentinel/actions/workflows/ci.yml)
[![Tests: 352 Passed](https://img.shields.io/badge/tests-352%20passed-brightgreen.svg)](https://github.com/i-am-paradox/usdt-sentinel)

**USDT Sentinel** is a high-assurance, multi-chain USDT transaction verification and wallet monitoring engine engineered for **BNB Smart Chain (BSC)**, **Ethereum (ERC-20)**, and **TRON (TRC-20)**.

Engineered with a **strict watch-only architecture**, USDT Sentinel validates real cryptographic on-chain proofs without requiring or touching wallet private keys.

---

## Key Features

- **Multi-Chain USDT Verification**:
  - **BNB Smart Chain (BEP-20)**: `0x55d398326f99059fF775485246999027B3197955` (18 decimals)
  - **Ethereum (ERC-20)**: `0xdAC17F958D2ee523a2206206994597C13D831ec7` (6 decimals)
  - **TRON (TRC-20)**: `TR7NHqjekKQxGTCi8q8ZY4pL8otSzgjLj6` (6 decimals)
- **Zero-Trust Multi-Provider Consensus**: Dual-provider RPC validation with quorum verification to eliminate single-node spoofing and chain reorganization risks.
- **Strictly Watch-Only**: Requires zero private keys, seed phrases, or credentials. Automated startup filters reject any private key configuration.
- **Enterprise Telegram Operator Bot**: Built on Aiogram 3 with role-based access control, cryptographic verification callbacks, and outbox messaging guarantees.
- **Advisory Transaction Locking**: PostgreSQL-level advisory locks prevent double-spend attacks, racing transaction verifications, and duplicate slot allocation.
- **Adaptive Resilience**: Sliding-window rate limiting, token quota tracking, circuit breakers, and Redis-backed cache safety.

---

## Core Security Invariants

1. **Zero Private Keys**:
   - The engine operates purely as an on-chain cryptographic observer.
   - Configurations attempting to provide private keys trigger immediate process termination.

2. **Cryptographic Proofs Only**:
   - Never trust screenshots, client-side metadata, or user claims.
   - Payment is only validated if an approved canonical contract `Transfer` event matches the designated recipient address and satisfies depth confirmation thresholds.

3. **Reorganization & Finality Safeguards**:
   - Dynamic block confirmation gates based on source chain finality requirements.
   - Dual-RPC consensus queries ensure provider logs match before transaction finalization.

---

## Architecture Overview

```text
.
├── apps/
│   ├── api/                 # FastAPI REST verification & health service
│   ├── telegram_bot/        # Aiogram 3 Telegram verification bot
│   └── worker/              # Background blockchain polling & outbox worker
├── src/
│   └── guardian/
│       ├── core/            # Pydantic settings & configuration
│       ├── domain/          # Chain constants, contract addresses & decimals
│       ├── security/        # Rate limiters, kill-switch & balance quotas
│       ├── blockchain/      # Multi-chain Web3 adapters (BSC, ETH, TRON)
│       ├── verification/    # State engine, parsing & finality computation
│       ├── monitoring/      # Wallet scanners & transactional outbox workers
│       └── storage/         # SQLAlchemy 2 models, payment ledger & locks
├── tests/                   # 352 unit, integration & adversarial test cases
├── deployment/              # Systemd unit files & process definitions
├── pyproject.toml           # Pinned dependencies & metadata
└── README.md
```

---

## Quickstart & Local Setup

### 1. Prerequisites
- Python 3.12+
- `uv` package manager (recommended) or `pip` / `venv`
- PostgreSQL & Redis (optional for development; mocks available for testing)

### 2. Environment Initialization
```bash
# Clone the repository
git clone https://github.com/i-am-paradox/usdt-sentinel.git
cd usdt-sentinel

# Install pinned dependencies
uv sync

# Configure environment variables
cp .env.example .env
```

### 3. Run Validation & Test Suite
```bash
# Run full test suite (352 tests)
uv run pytest

# Code quality & linting
uv run ruff check .

# Bytecode compilation verification
uv run python -m compileall apps src
```

### 4. Running Services
```bash
# Start FastAPI Service
uv run uvicorn apps.api.main:app --host 0.0.0.0 --port 8000

# Start Telegram Bot Operator
uv run python -m apps.telegram_bot.main

# Start Background Scanner Worker
uv run python -m apps.worker.main
```

---

## Testing & Quality Assurance

USDT Sentinel includes an exhaustive test suite covering:
- **Adversarial Blockchain Tests**: Counterfeit tokens, decimal mismatch, log injection, and RPC partition simulation.
- **Double-Spend & Replay Protection**: Concurrent transaction claiming under PostgreSQL advisory locks.
- **Provider Resilience**: RPC fallback, circuit breakers, and network failover.
- **Telegram Bot Security**: Callback tampering, unauthorized admin actions, and rate limit evasion.

```bash
uv run pytest -v
```

---

## License

This project is licensed under the [MIT License](LICENSE).
