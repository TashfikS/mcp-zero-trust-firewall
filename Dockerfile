FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1

WORKDIR /app

# Install uv for fast deterministic dependency installation
COPY --from=ghcr.io/astral-sh/uv:0.6.6 /uv /usr/local/bin/uv

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY policies/ ./policies/
COPY alembic.ini ./
COPY alembic/ ./alembic/

RUN uv pip install --no-cache .

# Security hardening: drop root privileges inside container
RUN useradd --create-home --shell /bin/bash firewalluser \
    && mkdir -p /app/data \
    && chown -R firewalluser:firewalluser /app

USER firewalluser

EXPOSE 8000

CMD ["python", "-m", "firewall.main"]
