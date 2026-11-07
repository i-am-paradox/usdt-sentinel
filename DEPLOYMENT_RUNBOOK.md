# USDT SENTINEL — PRODUCTION OPERATIONS & DEPLOYMENT RUNBOOK
## Docker-Free Deployment, Owner Controls, Process Management & Disaster Recovery

---

## 1. Architecture Overview (Docker-Free)

USDT Sentinel runs natively in a Python 3.12 virtual environment managed by `uv`. It requires **zero container runtime** (no Docker daemon, no container registries, no node downloads), keeping infrastructure costs at ₹0 to minimum VPS/Railway tier.

### Target Platforms:
1. **Railway (PaaS)**: Native Python builds via Nixpacks/buildpack with managed PostgreSQL. Managed via repository `Procfile`.
2. **Linux VPS (Self-Hosted)**: Minimal Ubuntu 22.04 / 24.04 LTS (1 vCPU, 1 GB RAM, 20 GB SSD). Supervised via native `systemd` unit files.

---

## 2. Process Separation & Polling Invariants

| Process | Entrypoint | Supervision | Instances | Description |
|---|---|---|---|---|
| **Telegram Bot** | `python -m apps.telegram_bot.main` | Systemd / Railway worker | **Strictly 1** | Long-polling Telegram handler for public queries and owner controls. Never run multiple polling instances. |
| **API Server** | `uvicorn apps.api.main:app --port 8000` | Systemd / Railway web | 1 - 2 | Read-only verification API and merchant webhook endpoints. |
| **Blockchain Worker** | `python -m apps.worker.main` | Systemd / Railway worker | 1 | Background listener for incoming BSC USDT Transfer events. |

> [!CAUTION]
> **Duplicate Polling Prohibition:** Never scale the `bot` process beyond 1 instance when using Telegram Bot API long-polling. Running concurrent polling instances causes Telegram 409 Conflict errors and dropped user updates.

---

## 3. Persistent Database Storage & Migrations

- **Database Engine**: PostgreSQL 15+ (asyncpg driver via SQLAlchemy).
- **Schema Management**: Alembic migrations under `migrations/versions/`.
- **Pre-Rollout Migration Step**:
  ```bash
  uv run alembic upgrade head
  ```
- **Connection Pooling**: Managed via `async_sessionmaker` with `pool_size=10, max_overflow=20, pool_pre_ping=True`.

---

## 4. Secure Environment Configuration

Create `/opt/usdt-guardian/.env` (permissions `0600`, owned by `guardian:guardian`):

```bash
# =============================================================================
# USDT GUARDIAN PRO — PRODUCTION ENVIRONMENT CONFIGURATION
# =============================================================================

# Operating Mode
ENVIRONMENT=production
LOG_LEVEL=INFO

# Security & Access Control
OWNER_TELEGRAM_ID=<AUTHORIZED_OWNER_TELEGRAM_ID>
TELEGRAM_ADMIN_IDS="<AUTHORIZED_OWNER_TELEGRAM_ID>"
PUBLIC_ACCESS_ENABLED=false

# Telegram Bot Credentials
TELEGRAM_BOT_TOKEN="<REDACTED_TELEGRAM_BOT_TOKEN>"

# Database Storage
DATABASE_URL="postgresql+asyncpg://guardian_user:<SECURE_PASSWORD>@localhost:5432/usdt_guardian_prod"

# Blockchain RPC Providers (Dual-RPC Redundancy)
BSC_RPC_PRIMARY_URL="https://bsc-dataseed.binance.org"
BSC_RPC_SECONDARY_URL="https://bsc-dataseed1.defibit.io"
CONFIRMATION_BLOCKS_REQUIRED=15

# Security Invariant: Watch-Only (Zero Private Keys)
WATCH_ONLY_MODE=true
```

> [!IMPORTANT]
> `PUBLIC_ACCESS_ENABLED=false` is enforced by default. Public access must remain disabled until the owner executes an explicit rollout review.

---

## 5. Linux VPS Systemd Setup (Ubuntu 22.04/24.04)

### 5.1 System User & Directory Setup
```bash
sudo useradd -r -s /bin/false -d /opt/usdt-guardian guardian
sudo mkdir -p /opt/usdt-guardian /var/log/usdt-guardian
sudo chown -R guardian:guardian /opt/usdt-guardian /var/log/usdt-guardian
```

### 5.2 Application Code & Virtualenv
```bash
cd /opt/usdt-guardian
git clone https://github.com/<org>/usdt-guardian-pro.git .
uv venv .venv --python 3.12
uv sync --no-dev
uv run alembic upgrade head
```

### 5.3 Systemd Unit Installation
Copy service definitions from `deployment/systemd/`:
```bash
sudo cp deployment/systemd/usdt-guardian-bot.service /etc/systemd/system/
sudo cp deployment/systemd/usdt-guardian-api.service /etc/systemd/system/
sudo cp deployment/systemd/usdt-guardian-worker.service /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable usdt-guardian-bot
sudo systemctl start usdt-guardian-bot
```

### 5.4 Process Status & Verification
```bash
sudo systemctl status usdt-guardian-bot
sudo journalctl -u usdt-guardian-bot -f -n 50
```

---

## 6. Health & Error Monitoring

- **Telegram Bot Health**: Run `/health` from Owner account (ID `<AUTHORIZED_OWNER_TELEGRAM_ID>`) to verify:
  - Database connectivity and active session count
  - Dual-RPC latency and block consensus
  - Canonical validator-finalized block height
  - Bot memory consumption and uptime
- **HTTP Probe**: `GET http://localhost:8000/health` (returns status `200 OK` with consensus proof).
- **Log Monitoring**:
  - Filter for warnings: `journalctl -u usdt-guardian-bot -p warning`
  - Filter for security rate limits: `journalctl -u usdt-guardian-bot | grep "Rate limit exceeded"`

---

## 7. Automated Backups & Disaster Recovery

### 7.1 Automated Daily Database Backup
Add to `/etc/cron.d/guardian-backup`:
```bash
0 3 * * * postgres pg_dump -Fc usdt_guardian_prod > /var/backups/usdt_guardian_$(date +\%Y\%m\%d_\%H\%M\%S).dump
0 4 * * * root find /var/backups/ -name "usdt_guardian_*.dump" -mtime +14 -delete
```

### 7.2 Recovery Procedure
To restore from a backup snapshot:
```bash
sudo systemctl stop usdt-guardian-bot usdt-guardian-worker usdt-guardian-api
sudo -u postgres dropdb usdt_guardian_prod
sudo -u postgres createdb usdt_guardian_prod
sudo -u postgres pg_restore -d usdt_guardian_prod /var/backups/usdt_guardian_<snapshot>.dump
uv run alembic upgrade head
sudo systemctl start usdt-guardian-bot usdt-guardian-worker usdt-guardian-api
```

---

## 8. Log Rotation & Disk Safety

Create `/etc/logrotate.d/usdt-guardian`:
```
/var/log/usdt-guardian/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 guardian guardian
    sharedscripts
    postrotate
        systemctl kill -s HUP usdt-guardian-bot.service 2>/dev/null || true
    endscript
}
```

---

## 9. Comprehensive 8-Step Emergency Rollback Procedure

In the event of an operational regression, RPC desynchronization, or security anomaly, execute the following verified rollback sequence:

### Step 1: Disable Public Verification Immediately
Engage the emergency kill switch via Telegram or server configuration:
- **Telegram (Owner Only):** Send `/killswitch on Emergency rollback initiated`
- **Server CLI Override:** Set in `.env`:
  ```bash
  KILL_SWITCH_PUBLIC_VERIFICATION=true
  ```
  Restart or signal the bot process to take effect immediately without database dependency.

### Step 2: Preserve Audit Logs and Financial Records
Take an immediate point-in-time snapshot of the database preserving all financial and audit tables before touching any code:
```bash
sudo -u postgres pg_dump -Fc -t payments -t payment_allocations -t chain_events -t audit_logs \
  usdt_guardian_prod > /var/backups/emergency_financial_snapshot_$(date +\%Y\%m\%d_\%H\%M\%S).dump
```

### Step 3: Stop Processing New Public Jobs
Public verification requests are already blocked by Step 1 with fast fail-closed responses. Stop the Telegram polling bot to prevent reading new updates from Telegram:
```bash
sudo systemctl stop usdt-guardian-bot
```

### Step 4: Drain or Safely Cancel Active In-Flight Jobs
Check the active concurrency lock table. Wait up to 45 seconds for active locks to naturally complete or expire:
```bash
sudo -u postgres psql -d usdt_guardian_prod -c \
  "SELECT count(*) FROM active_verification_locks WHERE expires_at >= NOW();"
```

### Step 5: Restore Last Known-Good Code and Configuration
Check out the previous verified release tag or commit hash:
```bash
git checkout <LAST_KNOWN_GOOD_TAG>
uv sync --no-dev
```

### Step 6: Non-Destructive, Backup-First Database Recovery
> [!CAUTION]
> **STRICT INVARIANT: NEVER RUN AUTOMATIC OR BLIND `alembic downgrade` ON PRODUCTION.**
> Automatic downgrades drop database tables (`DROP TABLE`) and truncate historical financial ledgers, audit evidence, and user identity tables. 

**Standard Production Protocol: Additive Backward Compatibility & Targeted Forward Fixes**
1. **Take an Immediate Transactional Backup First:**
   Before touching any application code, schema, or configuration:
   ```bash
   sudo -u postgres pg_dump -Fc usdt_guardian_prod > /var/backups/usdt_guardian_pre_recovery_$(date +%s).dump
   ```
2. **Preserve Database Tables (No Dropping):**
   The release migration `3a8c5d2e7f1b_public_release_controls.py` is strictly additive. Rolling back application code to a prior commit DOES NOT require downgrading the schema because older code simply ignores the newly added tables (`rate_limit_entries`, `active_verification_locks`, `system_kill_switches`, `verification_cache_entries`).
3. **If Schema Repair is Necessary (Forward-Fix Only):**
   Never downgrade. Generate an explicit forward migration:
   ```bash
   uv run alembic revision -m "fix_production_schema_forward"
   uv run alembic upgrade head
   ```
4. **Emergency Table Archival (If Downgrade is Demanded by Operations):**
   If an emergency manual rollback of an individual migration is explicitly ordered by the Lead Architect:
   - Archive all data first into a timestamped safe table:
     ```sql
     CREATE TABLE verification_cache_entries_backup_20261015 AS SELECT * FROM verification_cache_entries;
     CREATE TABLE system_kill_switches_backup_20261015 AS SELECT * FROM system_kill_switches;
     ```
   - Only then perform targeted, non-destructive alterations with full manual transaction control (`BEGIN ... COMMIT`).

### Step 7: Rerun Security and Blockchain Smoke Tests
Run the core regression suite in test mode to guarantee stability:
```bash
uv run pytest tests/test_public_release_engineering.py
uv run pytest tests/test_verdict_consistency.py
```

### Step 8: Restore Public Access Only With Explicit OWNER Approval
1. Start the bot under supervisor:
   ```bash
   sudo systemctl start usdt-guardian-bot
   ```
2. Verify `/health` via Telegram Owner account.
3. Disengage the kill switch with explicit confirmation:
   `/killswitch off confirm`
4. Confirm public verification is operational by testing a canonical transaction.

---

## 10. Platform Deployment Guides (Docker-Free)

### A. Railway PaaS Deployment (Native Python)
1. Link GitHub repository to Railway project.
2. Add a **PostgreSQL** plugin from Railway marketplace.
3. Configure Environment Variables in Railway Dashboard:
   - `ENVIRONMENT=production`
   - `OWNER_TELEGRAM_ID=<AUTHORIZED_OWNER_TELEGRAM_ID>`
   - `PUBLIC_ACCESS_ENABLED=false`
   - `PUBLIC_REQUESTS_PER_MINUTE=3`
   - `PUBLIC_REQUESTS_PER_DAY=30`
   - `GLOBAL_VERIFICATIONS_PER_MINUTE=10`
   - `MAX_CONCURRENT_VERIFICATIONS=2`
   - `KILL_SWITCH_PUBLIC_VERIFICATION=false`
   - `TELEGRAM_BOT_TOKEN=<TELEGRAM_BOT_TOKEN>`
   - `DATABASE_URL=${{Postgres.DATABASE_URL}}`
   - `BSC_RPC_PRIMARY=https://bsc-dataseed.binance.org`
   - `BSC_RPC_SECONDARY=https://bsc-dataseed1.defibit.io`
4. Set Build and Start Commands:
   - **Build Command:** `curl -LsSf https://astral.sh/uv/install.sh | sh && uv sync --no-dev && uv run alembic upgrade head`
   - **Start Command:** `uv run python -m apps.telegram_bot.main`

### B. Linux VPS Deployment (Ubuntu Systemd)
Follow the step-by-step systemd configuration in Section 5. Zero Docker required.
System resource footprint:
- **RAM RSS:** ~65 - 90 MB
- **CPU:** < 1.5% at idle, bursts to 5% during block verification
- **Disk:** ~25 MB application code + dependencies

---

## 10. Financial Settlement Policy

> [!CAUTION]
> **NO AUTOMATIC FINANCIAL TRANSFERS:**
> USDT Sentinel operates strictly in **Watch-Only** mode. The system holds zero private keys and possesses zero capability to execute on-chain transfer, swap, or withdrawal transactions.
> All financial allocations and off-chain settlements remain manual operator decisions based on cryptographic verification proof.
