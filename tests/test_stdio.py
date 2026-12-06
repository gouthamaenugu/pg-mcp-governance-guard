"""Run initialization, list, call, denial and orderly EOF over actual MCP stdio."""

import asyncio
import json
import os
import shutil
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from pg_mcp_governance_guard.models import METHODS


def test_stdio_identity_and_metadata(tmp_path):
    installed = os.getenv("PG_GUARD_STDIO_BIN") or shutil.which("pg-mcp-governance-guard")
    args = [] if installed else ["-m", "pg_mcp_governance_guard"]
    log = tmp_path / "audit"
    args += ["serve", "--principal", "support", "--audit-log", str(log)]
    params = StdioServerParameters(
        command=installed or sys.executable,
        args=args,
        env={
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "TMPDIR": str(tmp_path),
        },
    )

    async def exercise():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            init = await session.initialize()
            assert init.protocol_version == "2025-11-25"
            assert {t.name for t in (await session.list_tools()).tools} == set(METHODS)
            good = await session.call_tool("list_authorized_tools", {})
            assert not good.is_error
            assert "run_governed_query" in good.content[0].text
            for method, args, reason in (
                (
                    "run_governed_query",
                    {"sql": "select 1", "principal": "analyst"},
                    "principal_mismatch",
                ),
                (
                    "explain_query_plan",
                    {"sql": "select 1", "tool_id": "run_governed_query"},
                    "tool_mismatch",
                ),
                ("verify_audit_log", {"path": str(tmp_path / "unknown")}, "audit_path_override"),
            ):
                bad = await session.call_tool(method, args)
                assert bad.is_error and reason in bad.content[0].text
            check = await session.call_tool("verify_audit_log", {})
            assert not check.is_error

    asyncio.run(asyncio.wait_for(exercise(), timeout=15))
    assert not (tmp_path / "unknown").exists()
    events = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(e["auth_decision"], e["exec_outcome"]) for e in events] == (
        [("ALLOW", "SUCCESS")] + [("DENY", "NOT_RUN")] * 3 + [("ALLOW", "SUCCESS")]
    )
