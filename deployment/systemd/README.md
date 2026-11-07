# Lightweight Linux VPS Deployment (Docker-Free)

This guide deploys **USDT Guardian Pro** directly on a minimal Ubuntu / Debian VPS (e.g. 1 vCPU, 1GB RAM) using native Python 3.12, systemd, and PostgreSQL.

Zero Docker overhead. Minimal disk space (<500MB total footprint).

---

## 1. System Prerequisites

```bash
# Update and install system dependencies
sudo apt update && sudo apt install -y python3-pip python3-venv postgresql postgresql-contrib git curl

# Install uv (blazing fast Python package manager)
curl -LsSf https://astral.sh/uv/install.sh | sh
source $HOME/.cargo/env
```

## 2. Dedicated User & Directory Setup

```bash
# Create isolated system user
sudo useradd -r -s /bin/false -d /opt/usdt-guardian guardian

# Clone repository
sudo git clone <repo_url> /opt/usdt-guardian
sudo chown -R guardian:guardian /opt/usdt-guardian
cd /opt/usdt-guardian
```

## 3. Database Setup (Local Native PostgreSQL)

```bash
sudo -u postgres psql -c "CREATE USER guardian WITH PASSWORD 'your_secure_db_password';"
sudo -u postgres psql -c "CREATE DATABASE usdt_guardian OWNER guardian;"
```

## 4. Virtual Environment & Migrations

```bash
# Create venv and install dependencies
sudo -u guardian uv venv /opt/usdt-guardian/.venv --python 3.12
sudo -u guardian /opt/usdt-guardian/.venv/bin/pip install -e ".[dev]"

# Configure environment
sudo -u guardian cp .env.example /opt/usdt-guardian/.env
sudo nano /opt/usdt-guardian/.env  # Set DATABASE_URL, TELEGRAM_BOT_TOKEN, OWNER_TELEGRAM_ID

# Run database migrations
sudo -u guardian /opt/usdt-guardian/.venv/bin/alembic upgrade head
```

## 5. Install & Enable Systemd Services

```bash
sudo cp deployment/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload

# Enable and start services
sudo systemctl enable --now usdt-guardian-bot
# Optionally enable API and Worker if needed:
# sudo systemctl enable --now usdt-guardian-api
# sudo systemctl enable --now usdt-guardian-worker
```

## 6. Service Management & Logs

```bash
# Check status
sudo systemctl status usdt-guardian-bot

# View real-time logs
sudo journalctl -u usdt-guardian-bot -f
```
