import argparse
import json
import os
import sys
from pathlib import Path

import psycopg

from .audit import AuditLog
from .catalog import FIXTURE_CATALOG, CatalogSnapshot, Denied
from .comparison import run_comparison
from .executor import Executor, Limits, init_fixture, verify_privileges
from .models import PolicyConfig
from .policy import compare_parity, parity_cases
from .server import Guard, authorize, serve


def parser():
    root = argparse.ArgumentParser(prog="pg-mcp-governance-guard")
    cmds = root.add_subparsers(dest="cmd", required=True)
    for cmd in ("serve", "check-sql"):
        p = cmds.add_parser(cmd)
        p.add_argument("--principal", default=os.getenv("PG_GUARD_PRINCIPAL"))
        p.add_argument("--snapshot", default=os.getenv("PG_GUARD_SNAPSHOT"))
        p.add_argument(
            "--policy",
            default=os.getenv("PG_GUARD_POLICY"),
            help="Trusted JSON mapping principal to allowed_roles, allowed_clusters, allowed_tools",
        )
        if cmd == "serve":
            p.add_argument("--cluster-alias", default=os.getenv("PG_GUARD_CLUSTER", "postgres"))
            p.add_argument("--audit-log", default=os.getenv("PG_GUARD_AUDIT_LOG", "audit.jsonl"))
            p.add_argument("--audit-head", default=os.getenv("PG_GUARD_AUDIT_HEAD"))
            p.add_argument(
                "--deadline-ms",
                type=int,
                default=int(os.getenv("PG_GUARD_DEADLINE_MS", str(Limits().deadline_ms))),
            )
        else:
            p.add_argument("sql")
            p.add_argument("--role")
            p.add_argument("--cluster", default="postgres")
            p.add_argument(
                "--method",
                choices=["run_governed_query", "explain_query_plan"],
                default="run_governed_query",
            )
    cmds.add_parser("init-fixture").add_argument(
        "--snapshot", help="Also write approved snapshot JSON here"
    )
    cmds.add_parser("verify-privileges")
    parity = cmds.add_parser("compare-parity")
    parity.add_argument("--lean-bin", required=True)
    parity.add_argument(
        "fixtures", nargs="*", help="Normalized v1 input files (default: built-in corpus)"
    )
    cmds.add_parser("run-comparison")
    return root


def config_for(a):
    if not a.principal:
        raise Denied("principal_required")
    snapshot = (
        CatalogSnapshot.load(json.loads(Path(a.snapshot).read_text()))
        if a.snapshot
        else FIXTURE_CATALOG
    )
    if not a.policy:
        return PolicyConfig.fixture(a.principal, snapshot)
    grants = json.loads(Path(a.policy).read_text()).get(a.principal)
    if not grants:
        raise Denied("unknown_principal")
    return PolicyConfig(
        a.principal,
        frozenset(grants["allowed_roles"]),
        frozenset(grants["allowed_clusters"]),
        frozenset(grants["allowed_tools"]),
        snapshot,
    )


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        if a.cmd in ("serve", "check-sql"):
            config = config_for(a)
            if a.cmd == "serve":
                dsn = os.getenv("PG_GUARD_DSN")
                if dsn and not a.snapshot:
                    raise Denied("approved_snapshot_required")
                execute = (
                    Executor(dsn, config.catalog_snapshot, Limits(deadline_ms=a.deadline_ms))
                    if dsn
                    else None
                )
                serve(Guard(config, AuditLog(a.audit_log, a.audit_head), execute, a.cluster_alias))
                return 0
            role = a.role
            if role is None and len(config.allowed_roles) == 1:
                role = next(iter(config.allowed_roles))
            _, out = authorize(config, a.method, a.sql, role or "", a.cluster)
        elif a.cmd == "compare-parity":
            docs = [json.loads(Path(p).read_text()) for p in a.fixtures] or parity_cases()
            out = {"decisions": [compare_parity(d, a.lean_bin) for d in docs]}
        elif a.cmd == "run-comparison":
            out = run_comparison()
        else:
            dsn = os.getenv("PG_GUARD_TEST_DSN") or os.getenv("PG_DSN")
            if not dsn:
                raise Denied("fixture_dsn_required")
            if a.cmd == "init-fixture":
                out = init_fixture(dsn, os.getenv("PG_GUARD_AUTH_PASSWORD")).dump()
                if a.snapshot:
                    Path(a.snapshot).write_text(json.dumps(out, indent=2) + "\n")
            else:
                with psycopg.connect(dsn) as conn:
                    out = {"verified": verify_privileges(conn)}
        print(json.dumps(out, sort_keys=True))
        return out.get("exit_code", 0)
    except Denied as exc:
        print(json.dumps({"decision": "DENY", "reason_code": str(exc)}), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, psycopg.Error):
        print("Guard configuration or database operation failed", file=sys.stderr)
        return 1
