import threading
import time
from unittest.mock import Mock

import pytest

from pg_mcp_governance_guard.catalog import FIXTURE_CATALOG, Denied
from pg_mcp_governance_guard.executor import Executor, Limits
from pg_mcp_governance_guard.parser import normalize


def test_deadline_cancels_then_rolls_back_and_closes(monkeypatch):
    monkeypatch.setattr(Executor, "_transport", Mock(return_value=Mock()))
    conn = Mock()
    conn.info.server_version = 180007
    started, cancelled, closed = (threading.Event() for _ in range(3))
    conn.cancel.side_effect = cancelled.set
    conn.close.side_effect = closed.set
    execute = Executor(
        "unused", FIXTURE_CATALOG, Limits(deadline_ms=70), connect=lambda *a, **kw: conn
    )

    def blocked(*_):
        started.set()
        assert cancelled.wait(1)
        return {}

    monkeypatch.setattr(execute, "_transaction", blocked)
    with pytest.raises(Denied, match="TIMEOUT"):
        execute.execute(normalize("select 1", "ReadOnly", FIXTURE_CATALOG), "role_support_ro")
    assert started.is_set() and cancelled.is_set() and closed.wait(1)
    conn.execute.assert_called_once_with("ROLLBACK")


def test_connection_arriving_after_deadline_is_discarded(monkeypatch):
    monkeypatch.setattr(Executor, "_transport", Mock(return_value=Mock()))
    conn = Mock()
    closed, release = threading.Event(), threading.Event()
    conn.close.side_effect = closed.set

    def delayed_connect(*a, **kw):
        release.wait(2)
        return conn

    ex = Executor("unused", FIXTURE_CATALOG, Limits(deadline_ms=50), connect=delayed_connect)
    transaction = Mock()
    monkeypatch.setattr(ex, "_transaction", transaction)
    with pytest.raises(Denied, match="TIMEOUT"):
        ex.execute(normalize("select 1", "ReadOnly", FIXTURE_CATALOG), "role_support_ro")
    release.set()
    assert closed.wait(1)
    transaction.assert_not_called()


def test_stalled_rollback_discards_connection(monkeypatch):
    disconnected = threading.Event()
    transport = Mock()
    transport.shutdown.side_effect = lambda _: disconnected.set()
    monkeypatch.setattr(Executor, "_transport", Mock(return_value=transport))
    conn = Mock()
    closed, cancelled = threading.Event(), threading.Event()
    conn.close.side_effect = closed.set
    conn.cancel.side_effect = cancelled.set
    conn.execute.side_effect = lambda *_: disconnected.wait(2)
    ex = Executor("unused", FIXTURE_CATALOG, Limits(deadline_ms=50), connect=lambda *a, **kw: conn)
    monkeypatch.setattr(ex, "_transaction", lambda *_: cancelled.wait(2))
    start = time.monotonic()
    with pytest.raises(Denied, match="TIMEOUT"):
        ex.execute(normalize("select 1", "ReadOnly", FIXTURE_CATALOG), "role_support_ro")
    assert time.monotonic() - start < 0.8
    assert cancelled.is_set() and closed.wait(0.2)
    assert disconnected.is_set()


def test_pre_wire_projection_and_sentinel_limit():
    from unittest.mock import MagicMock

    from pglast import parse_sql
    from pglast.stream import RawStream

    conn = MagicMock()
    cur = conn.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = (None, 1048576)
    ex = Executor("unused", FIXTURE_CATALOG, Limits(max_rows=3, max_bytes=17))
    ir = normalize("select customer from app_public.orders", "ReadOnly", FIXTURE_CATALOG)
    with pytest.raises(Denied, match="RESULT_BYTES_EXCEEDED"):
        ex._rows(conn, ir, lambda: 1)
    statement = parse_sql(cur.execute.call_args.args[0].as_string())[0].stmt
    assert [col.name for col in statement.targetList] == ["payload", "row_bytes"]
    assert RawStream()(statement.targetList[0].val) == (
        "CASE WHEN octet_length(t.j) > 17 THEN NULL ELSE t.j END"
    )
    assert statement.fromClause[0].subquery.limitCount.val.ival == 4
    assert "row_to_json(_q)" in RawStream()(statement.fromClause[0].subquery)
    assert "ONLY app_public.orders" in ir.canonical_select
