"""One fresh authenticator connection per authorized request."""

import json
import math
import os
import socket
import threading
import time
from concurrent.futures import Future, TimeoutError
from dataclasses import dataclass

import psycopg
from psycopg import sql
from psycopg.types.json import set_json_loads

from .catalog import CatalogSnapshot, Denied, Relation, digest
from .models import ROLE_TABLES
from .privileges import AUTH, init_fixture, verify_privileges

__all__ = ["Executor", "Limits", "init_fixture", "read_snapshot", "verify_privileges"]


def read_snapshot(conn, names):
    relations = []
    for name in sorted(names):
        row = conn.execute(
            """
            SELECT c.oid, c.relkind, c.relispartition, c.relrowsecurity, c.relowner,
                   c.relforcerowsecurity, c.relpersistence, am.amname,
                   (SELECT count(*) FROM pg_inherits i
                    WHERE i.inhrelid=c.oid OR i.inhparent=c.oid),
                   (SELECT coalesce(json_agg(to_jsonb(p) ORDER BY p.oid)::text,'[]')
                    FROM pg_policy p WHERE p.polrelid=c.oid)
            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            LEFT JOIN pg_am am ON am.oid=c.relam WHERE n.nspname=%s AND c.relname=%s
        """,
            tuple(name.split(".")),
        ).fetchone()
        if not row or row[6:8] != ("p", "heap"):
            raise Denied("CATALOG_DRIFT_DENIED")
        attrs = conn.execute(
            """
            SELECT a.attnum, a.attname, t.typname, tn.nspname, a.atttypid, a.atttypmod,
                   a.attcollation, a.attgenerated, a.attnotnull, a.attisdropped
            FROM pg_attribute a LEFT JOIN pg_type t ON t.oid=a.atttypid
            LEFT JOIN pg_namespace tn ON tn.oid=t.typnamespace
            WHERE a.attrelid=%s AND a.attnum>0 ORDER BY a.attnum
        """,
            (row[0],),
        ).fetchall()
        visible = [a for a in attrs if not a[9]]
        if any(a[3] != "pg_catalog" or a[7] for a in visible):
            raise Denied("CATALOG_DRIFT_DENIED")
        relations.append(
            Relation(
                name,
                tuple((a[1], a[2]) for a in visible),
                row[1],
                row[2],
                row[8],
                row[3],
                digest([row, attrs]),
            )
        )
    return CatalogSnapshot(tuple(relations))


@dataclass(frozen=True)
class Limits:
    max_rows: int = 100
    max_bytes: int = 65536
    max_plan_bytes: int = 65536
    deadline_ms: int = 3000
    lock_ms: int = 500

    def __post_init__(self):
        if any(type(n) is not int or n <= 0 for n in vars(self).values()):
            raise ValueError("invalid resource limit")


class Executor:
    def __init__(self, dsn, snapshot, limits=Limits(), connect=psycopg.connect):
        self.dsn = dsn
        self.snapshot = snapshot
        self.limits = limits
        self.connect = connect

    def execute(self, ir, role):
        deadline = time.monotonic() + self.limits.deadline_ms / 1000
        if (
            ir.catalog_revision != self.snapshot.catalog_revision
            or role not in ROLE_TABLES
            or not set(ir.relations) <= ROLE_TABLES[role]
        ):
            raise Denied("execution_binding_denied")
        promise = Future()
        finished = threading.Event()
        expired = threading.Event()
        state_lock = threading.Lock()
        active = []

        def remaining():
            left = deadline - time.monotonic()
            if expired.is_set() or left <= 0:
                raise Denied("TIMEOUT")
            return left

        def worker():
            conn = None
            transport = None
            try:
                conn = self.connect(
                    self.dsn,
                    autocommit=True,
                    connect_timeout=max(2, math.ceil(remaining())),
                    client_encoding="UTF8",
                    options="-c search_path=pg_catalog -c standard_conforming_strings=on",
                )
                # The watchdog may shut down this duplicate descriptor. Only this
                # worker calls libpq's finish on the original connection.
                transport = self._transport(conn)
                with state_lock:
                    active.append((conn, transport))
                remaining()
                result = self._transaction(conn, ir, role, remaining)
                remaining()
            except Exception as exc:  # noqa: BLE001 -- propagate worker failures to the caller
                error = exc
            else:
                error = None
            finally:
                if conn is not None:
                    try:
                        conn.execute("ROLLBACK")
                    except psycopg.Error:
                        # Closing a fresh connection discards a failed transaction.
                        if error is None:
                            error = Denied("ROLLBACK_FAILED")
                    finally:
                        with state_lock:
                            active.clear()
                            if transport is not None:
                                transport.close()
                        conn.close()
                finished.set()
            if error is None:
                promise.set_result(result)
            else:
                promise.set_exception(error)

        threading.Thread(target=worker, daemon=True).start()
        try:
            return promise.result(timeout=max(0, deadline - time.monotonic()))
        except TimeoutError:
            expired.set()
            with state_lock:
                conn = active[0][0] if active else None
            if conn is not None:
                # libpq cancellation itself can block. The request never waits on that RPC.
                threading.Thread(target=self._cancel, args=(conn,), daemon=True).start()
                if not finished.wait(0.250):
                    with state_lock:
                        if active:
                            try:
                                active[0][1].shutdown(socket.SHUT_RDWR)
                            except OSError:
                                # The peer already disconnected. The worker owns final close.
                                pass
            raise Denied("TIMEOUT") from None
        except psycopg.errors.QueryCanceled:
            raise Denied("TIMEOUT") from None
        except psycopg.errors.LockNotAvailable:
            raise Denied("LOCK_TIMEOUT") from None
        except psycopg.Error:
            raise Denied("DB_ERROR") from None

    @staticmethod
    def _transport(conn):
        return socket.socket(fileno=os.dup(conn.fileno()))

    @staticmethod
    def _cancel(conn):
        try:
            conn.cancel()
        except psycopg.Error:
            pass

    def _transaction(self, conn, ir, role, remaining):
        limits = self.limits
        conn.execute("BEGIN READ ONLY")
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
        conn.execute("SET LOCAL search_path = pg_catalog")
        conn.execute(sql.SQL("SET LOCAL lock_timeout = {}").format(sql.Literal(limits.lock_ms)))
        conn.execute(
            sql.SQL("SET LOCAL statement_timeout = {}").format(
                sql.Literal(max(1, int(remaining() * 1000)))
            )
        )
        if conn.info.server_version // 10000 != 18 or conn.execute(
            "SELECT session_user,current_user,current_database()"
        ).fetchone() != (AUTH, role, "postgres"):
            raise Denied("invalid_database_identity")
        for name in ir.relations:
            try:
                conn.execute(
                    sql.SQL("LOCK TABLE {} IN ACCESS SHARE MODE").format(
                        sql.Identifier(*name.split("."))
                    )
                )
            except (
                psycopg.errors.UndefinedTable,
                psycopg.errors.InvalidSchemaName,
                psycopg.errors.WrongObjectType,
            ):
                raise Denied("CATALOG_DRIFT_DENIED") from None
        try:
            live = read_snapshot(conn, [r.name for r in self.snapshot.relations])
        except Denied:
            raise Denied("CATALOG_DRIFT_DENIED") from None
        if live.catalog_revision != ir.catalog_revision:
            raise Denied("CATALOG_DRIFT_DENIED")
        verify_privileges(conn)
        remaining()
        if ir.capability == "PlanOnly":
            # Preserve the exact PG JSON text for byte accounting before parsing it.
            set_json_loads(lambda b: bytes(b).decode("utf8"), conn)
            (plan,) = conn.execute(ir.sql).fetchone()
            if len(plan.encode("utf8")) > limits.max_plan_bytes:
                raise Denied("PLAN_BYTES_EXCEEDED")
            result = {"plan": json.loads(plan)}
        elif ir.capability == "ReadOnly":
            result = self._rows(conn, ir, remaining)
        else:
            raise Denied("invalid_capability")
        remaining()
        json.dumps(result, allow_nan=False)
        remaining()
        return result

    def _rows(self, conn, ir, remaining):
        # Literal-bound server-owned integers avoid reinterpreting '%' in canonical SQL.
        query = sql.SQL("""
            SELECT CASE WHEN octet_length(t.j) > {} THEN NULL ELSE t.j END AS payload,
                   octet_length(t.j) AS row_bytes FROM (
              SELECT row_to_json(_q)::text AS j FROM ({}) AS _q LIMIT {}
            ) AS t
        """).format(
            sql.Literal(self.limits.max_bytes),
            sql.SQL(ir.canonical_select),
            sql.Literal(self.limits.max_rows + 1),
        )
        rows = []
        total = 0
        with conn.cursor(name="guard_rows") as cur:
            cur.execute(query)
            while (row := cur.fetchone()) is not None:
                remaining()
                payload, size = row
                total += size
                if payload is None or total > self.limits.max_bytes:
                    raise Denied("RESULT_BYTES_EXCEEDED")
                if len(rows) == self.limits.max_rows:
                    raise Denied("RESULT_ROWS_EXCEEDED")
                rows.append(json.loads(payload))
        return {"rows": rows, "row_bytes": total}
