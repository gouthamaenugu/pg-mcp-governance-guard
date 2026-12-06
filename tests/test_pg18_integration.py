"""Requires a disposable postgres database on PG18 and a superuser fixture DSN."""

import asyncio
import json
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from psycopg.conninfo import make_conninfo

from pg_mcp_governance_guard import executor as execution
from pg_mcp_governance_guard.audit import AuditLog
from pg_mcp_governance_guard.catalog import Denied
from pg_mcp_governance_guard.executor import Executor, Limits, init_fixture, verify_privileges
from pg_mcp_governance_guard.models import PolicyConfig
from pg_mcp_governance_guard.parser import normalize
from pg_mcp_governance_guard.server import Guard

DSN = os.getenv("PG_GUARD_TEST_DSN") or os.getenv("PG_DSN")
pytestmark = pytest.mark.skipif(
    not DSN, reason="requires disposable PG18 PG_GUARD_TEST_DSN or PG_DSN"
)


@pytest.fixture(scope="module")
def fixture():
    password = os.getenv("PG_GUARD_AUTH_PASSWORD", "s5-integration-fixture")
    snapshot = init_fixture(DSN, password)
    auth = os.getenv("PG_GUARD_DSN") or make_conninfo(
        DSN, user="mcp_authenticator", password=password
    )
    return snapshot, auth


def test_principals_and_plan(fixture, tmp_path):
    snapshot, dsn = fixture
    ex = Executor(dsn, snapshot)
    support, analyst = [
        Guard(PolicyConfig.fixture(p, snapshot), AuditLog(tmp_path / p), ex)
        for p in ("support", "analyst")
    ]
    result = support.call("run_governed_query", sql="select id from app_public.orders order by id")
    assert result["rows"] == [{"id": 1}, {"id": 2}]
    query = "select id from app_public.order_metrics"
    with pytest.raises(Denied, match="relation_not_authorized"):
        support.call("run_governed_query", sql=query)
    assert analyst.call("run_governed_query", sql=query)["rows"] == [{"id": 1}]
    assert "Plan" in analyst.call("explain_query_plan", sql=query)["plan"][0]


@pytest.mark.parametrize(
    "change",
    [
        "ALTER ROLE role_support_ro CREATEDB",
        "GRANT role_support_ro TO role_analyst_ro",
        "GRANT role_analyst_ro TO mcp_authenticator WITH INHERIT TRUE",
        "GRANT role_support_ro TO mcp_authenticator WITH ADMIN TRUE",
        "GRANT role_support_ro TO mcp_authenticator WITH SET FALSE",
        "GRANT pg_monitor TO mcp_authenticator",
        "GRANT SELECT ON app_public.order_metrics TO role_support_ro",
        "GRANT SELECT ON app_public.orders TO role_support_ro WITH GRANT OPTION",
        "GRANT UPDATE(customer) ON app_public.orders TO role_analyst_ro",
        "GRANT TEMP ON DATABASE postgres TO PUBLIC",
        "GRANT USAGE ON SCHEMA public TO PUBLIC",
        "GRANT EXECUTE ON FUNCTION pg_catalog.lower(text) TO role_support_ro",
        "CREATE TABLE app_public.unexpected_owner (id int)",
        "GRANT USAGE ON SCHEMA restricted TO mcp_authenticator",
        "GRANT SELECT ON restricted.secrets TO PUBLIC",
        "ALTER TABLE app_public.orders OWNER TO role_analyst_ro",
        "ALTER SCHEMA restricted OWNER TO postgres",
        "CREATE SCHEMA extra_owned AUTHORIZATION role_support_ro",
        "CREATE SCHEMA extra_owned AUTHORIZATION mcp_fixture_owner",
    ],
)
def test_exact_manifest_rejects_unexpected_privileges(fixture, change):
    with psycopg.connect(DSN) as conn:
        assert verify_privileges(conn)
        conn.execute(change)
        try:
            with pytest.raises(Denied, match="PRIVILEGE_MANIFEST_MISMATCH"):
                verify_privileges(conn)
        finally:
            conn.rollback()


def test_catalog_drift_after_approval(fixture):
    snapshot, dsn = fixture
    ir = normalize("select id from app_public.orders", "ReadOnly", snapshot)
    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute("ALTER TABLE app_public.orders RENAME customer TO customer_changed")
        try:
            with pytest.raises(Denied, match="CATALOG_DRIFT_DENIED"):
                Executor(dsn, snapshot).execute(ir, "role_support_ro")
        finally:
            admin.execute("ALTER TABLE app_public.orders RENAME customer_changed TO customer")


def test_ddl_waits_for_execution_transaction(fixture, monkeypatch):
    snapshot, dsn = fixture
    locked, release = threading.Event(), threading.Event()
    real = execution.read_snapshot

    def paused(conn, names):
        locked.set()
        assert release.wait(5)
        return real(conn, names)

    monkeypatch.setattr(execution, "read_snapshot", paused)
    ir = normalize("select id from app_public.orders", "ReadOnly", snapshot)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(Executor(dsn, snapshot).execute, ir, "role_support_ro")
        try:
            assert locked.wait(2)
            with psycopg.connect(DSN) as admin:
                admin.execute("SET LOCAL lock_timeout='100ms'")
                with pytest.raises(psycopg.errors.LockNotAvailable):
                    admin.execute("ALTER TABLE app_public.orders RENAME customer TO changed")
                admin.rollback()
        finally:
            release.set()
        assert future.result()["rows"]


def test_server_side_oversize_and_bounds(fixture):
    snapshot, dsn = fixture
    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute("INSERT INTO app_public.orders VALUES (99,repeat('x',1048576),0)")
        try:
            ir = normalize(
                "select customer from app_public.orders where id=99", "ReadOnly", snapshot
            )
            with pytest.raises(Denied, match="RESULT_BYTES_EXCEEDED"):
                Executor(dsn, snapshot, Limits(max_bytes=100)).execute(ir, "role_support_ro")
        finally:
            admin.execute("DELETE FROM app_public.orders WHERE id=99")
    for mode, limits, reason in (
        ("ReadOnly", Limits(max_rows=1), "RESULT_ROWS_EXCEEDED"),
        ("PlanOnly", Limits(max_plan_bytes=1), "PLAN_BYTES_EXCEEDED"),
    ):
        ir = normalize("select id from app_public.orders", mode, snapshot)
        with pytest.raises(Denied, match=reason):
            Executor(dsn, snapshot, limits).execute(ir, "role_support_ro")


def test_timeout_releases_session_and_locks(fixture):
    snapshot, dsn = fixture
    ir = normalize("select id from app_public.orders", "ReadOnly", snapshot)
    ex = Executor(dsn, snapshot, Limits(lock_ms=5000, deadline_ms=350))
    with psycopg.connect(DSN) as admin:
        admin.execute("LOCK TABLE app_public.orders IN ACCESS EXCLUSIVE MODE")
        with pytest.raises(Denied, match="TIMEOUT"):
            ex.execute(ir, "role_support_ro")
        admin.rollback()
    assert Executor(dsn, snapshot).execute(ir, "role_support_ro")["rows"]


def test_retrieval_cancellation_releases_session(fixture):
    snapshot, dsn = fixture
    aliases = [f"o{i}" for i in range(22)]
    joins = ", ".join(f"app_public.orders {alias}" for alias in aliases)
    slow_sql = (
        f"SELECT o0.id, length(lower(o0.customer)) AS n FROM {joins} ORDER BY o0.id DESC"
    )
    ir = normalize(slow_sql, "ReadOnly", snapshot)
    ex = Executor(dsn, snapshot, Limits(lock_ms=1000, deadline_ms=200))
    with pytest.raises(Denied, match="TIMEOUT"):
        ex.execute(ir, "role_support_ro")
    clean = normalize("select id from app_public.orders order by id", "ReadOnly", snapshot)
    assert Executor(dsn, snapshot).execute(clean, "role_support_ro")["rows"] == [
        {"id": 1},
        {"id": 2},
    ]


def test_installed_stdio_retrieval_cancellation_releases_backend(fixture, tmp_path):
    snapshot, auth_dsn = fixture
    installed = os.getenv("PG_GUARD_STDIO_BIN") or shutil.which("pg-mcp-governance-guard")
    assert installed and os.path.isfile(installed) and os.access(installed, os.X_OK), (
        "Set PG_GUARD_STDIO_BIN or install pg-mcp-governance-guard on PATH"
    )
    snap_file = tmp_path / "approved.json"
    snap_file.write_text(json.dumps(snapshot.dump()) + "\n", encoding="utf-8")
    audit_log = tmp_path / "audit.jsonl"
    audit_head = tmp_path / "audit.head.json"
    args = [
        "serve",
        "--principal",
        "support",
        "--snapshot",
        str(snap_file),
        "--audit-log",
        str(audit_log),
        "--audit-head",
        str(audit_head),
        "--deadline-ms",
        "450",
    ]
    params = StdioServerParameters(
        command=installed,
        args=args,
        env={
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "PG_GUARD_DSN": auth_dsn,
            "TMPDIR": str(tmp_path),
        },
    )
    aliases = [f"o{i}" for i in range(22)]
    joins = ", ".join(f"app_public.orders {alias}" for alias in aliases)
    slow_sql = f"SELECT o0.id, length(lower(o0.customer)) AS n FROM {joins} ORDER BY o0.id DESC"

    observed_pids = []
    stop_observer = threading.Event()

    def observe():
        with psycopg.connect(DSN, autocommit=True) as obs:
            while not stop_observer.is_set():
                rows = obs.execute(
                    """
                    SELECT pid, state, query
                    FROM pg_stat_activity
                    WHERE usename = 'mcp_authenticator' AND pid <> pg_backend_pid()
                    """
                ).fetchall()
                for pid, state, query in rows:
                    if state == "active" and "FETCH" in (query or "").upper():
                        observed_pids.append(pid)
                if observed_pids:
                    return
                time.sleep(0.02)

    async def exercise():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            ok = await session.call_tool(
                "run_governed_query",
                {"sql": "SELECT id FROM app_public.orders ORDER BY id"},
            )
            assert not ok.is_error
            assert json.loads(ok.content[0].text)["rows"] == [{"id": 1}, {"id": 2}]

            thread = threading.Thread(target=observe, daemon=True)
            thread.start()
            timed_out = await session.call_tool("run_governed_query", {"sql": slow_sql})
            stop_observer.set()
            thread.join(timeout=2)
            assert timed_out.is_error and "TIMEOUT" in timed_out.content[0].text
            assert observed_pids, "Expected PG18 observer to catch active FETCH before cancellation"
            cancelled_pid = observed_pids[0]
            # Verify backend release while the stdio server remains open (before EOF teardown).
            deadline = time.monotonic() + 2.0
            with psycopg.connect(DSN, autocommit=True) as obs:
                while time.monotonic() < deadline:
                    alive = obs.execute(
                        "SELECT 1 FROM pg_stat_activity WHERE pid = %s", (cancelled_pid,)
                    ).fetchall()
                    if not alive:
                        break
                    await asyncio.sleep(0.02)
                else:
                    raise AssertionError(
                        f"Cancelled backend PID {cancelled_pid} remained active before EOF"
                    )

    asyncio.run(asyncio.wait_for(exercise(), timeout=15))
    events = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
    assert [(e["auth_decision"], e["exec_outcome"]) for e in events] == [
        ("ALLOW", "SUCCESS"),
        ("ALLOW", "TIMEOUT"),
    ]
