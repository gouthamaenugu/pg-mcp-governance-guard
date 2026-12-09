FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PG_GUARD_PRINCIPAL=support \
    PG_GUARD_AUDIT_LOG=/tmp/pg-guard-audit.jsonl

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY pg_mcp_governance_guard ./pg_mcp_governance_guard

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 mcp

USER mcp

ENTRYPOINT ["pg-mcp-governance-guard", "serve"]
