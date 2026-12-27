# syntax=docker/dockerfile:1.7
# Multi-stage production container for VigilSite Portal (app.vigilsite.com).
# Zero secrets baked into layers; runs strictly as non-root user `vigilsite`.

FROM ghcr.io/astral-sh/uv:0.6.14 AS uv_bin

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY --from=uv_bin /uv /usr/local/bin/uv

WORKDIR /app

# Install locked runtime dependencies first for reproducible layer caching.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:${PATH}" \
    PORT=8080

RUN groupadd --system --gid 10001 vigilsite \
    && useradd --system --uid 10001 --gid vigilsite --home-dir /home/vigilsite --create-home vigilsite

WORKDIR /app

COPY --from=builder --chown=vigilsite:vigilsite /app/.venv /app/.venv
COPY --chown=vigilsite:vigilsite src/ /app/src/

USER vigilsite

EXPOSE 8080

# Cloud Run injects PORT (default 8080). Client IP trust is enforced strictly
# in application code via CF-Connecting-IP (never wildcard X-Forwarded-For).
CMD ["sh", "-c", "exec uvicorn vigilsite.web.app:create_app --factory --host 0.0.0.0 --port ${PORT:-8080}"]
