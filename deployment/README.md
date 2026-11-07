# Deployment Architecture & Environment Layout

USDT Guardian Pro is designed for **lightweight, Docker-free deployment** by default, with container manifests preserved as optional alternatives.

## Prioritized Deployment Paths

### 1. Railway (PaaS — Zero Docker, Managed DB)
- **Engine**: Native Python builds via Nixpacks / standard Python buildpack.
- **Topology**: Universal `Procfile` at repository root defining independent processes (`bot`, `api`, `worker`).
- **Database**: 1-click Managed PostgreSQL service on Railway via `DATABASE_URL`.
- **Zero local container dependencies**.

### 2. Linux VPS with Systemd (Self-Hosted / Low Spec)
- **Target**: Ubuntu/Debian minimal VPS (1 vCPU, 1GB-2GB RAM).
- **Execution**: Native Python 3.12 virtual environment managed by `uv`.
- **Process Supervision**: Systemd unit files in `deployment/systemd/` (`usdt-guardian-bot.service`, `usdt-guardian-api.service`, `usdt-guardian-worker.service`).
- **Disk Overhead**: <500MB total footprint. Zero Docker daemon overhead.

### 3. Optional: Docker / Compose (Legacy / Alternative)
- `Dockerfile` and `docker-compose.staging.yml` are preserved for operators who specifically prefer containerization.
- Docker is **never a requirement** for staging or production.

---

## Planned Service Topology

1. **`apps/telegram_bot`**: Aiogram 3 worker running long-polling for private operator verification and control.
2. **`apps/api`**: FastAPI service exposed via Uvicorn for merchant queries and webhooks.
3. **`apps/worker`**: Async blockchain listener polling BSC RPC for verified USDT events.
4. **PostgreSQL**: Transaction ledger, idempotency keys, and payment session state.
5. **Redis** (optional): Ephemeral distributed locks, rate-limiting, and short-term caching.

## Operational Constraints

- **Watch-Only Mode**: No private keys or mnemonics are ever deployed to servers or environment files.
- **RPC Resiliency**: Dual-RPC consensus and BEP-126 finality checking are preserved across all deployment tiers.

