# Multi-stage Dockerfile for USDT Guardian Pro
# Architecture: arm64 (Apple Silicon) & amd64 compatible
# Security: Non-root execution (UID 10001), minimal attack surface, watch-only

# Stage 1: Build & dependency resolution
FROM python:3.12-slim-bookworm AS builder

WORKDIR /build

# Install uv for fast, deterministic dependency resolution
COPY --from=ghcr.io/astral-sh/uv:0.6.5 /uv /bin/uv

# Copy project manifests
COPY pyproject.toml uv.lock ./

# Install dependencies into virtual environment
ENV UV_PROJECT_ENVIRONMENT=/opt/venv
RUN uv sync --frozen --no-dev --no-install-project

# Stage 2: Runtime image
FROM python:3.12-slim-bookworm AS runner

# Security hardening: create unprivileged system user
RUN groupadd -g 10001 guardian && \
    useradd -u 10001 -g guardian -s /sbin/nologin -M guardian && \
    apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy virtualenv from builder
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Copy application source code
COPY pyproject.toml alembic.ini README.md ./
COPY src/ ./src/
COPY apps/ ./apps/
COPY migrations/ ./migrations/

# Install the project itself (wheel) in editable/non-dev mode
RUN pip install --no-deps -e .

# Ensure unprivileged permissions
RUN chown -R guardian:guardian /app

USER guardian

EXPOSE 8000

# Default command runs the API service
CMD ["uvicorn", "apps.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
