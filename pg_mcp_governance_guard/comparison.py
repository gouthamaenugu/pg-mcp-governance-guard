"""Offline, deterministic corpus. Latency is measured locally in nanoseconds."""

import re
from time import perf_counter_ns

from .models import PolicyConfig
from .server import authorize

READ = "run_governed_query"
PLAN = "explain_query_plan"
ORDER_BY_ID = re.compile(r"SELECT id FROM app_public\.orders WHERE id = ([0-9]{1,9})")
CASES = (
    (READ, "SELECT id FROM app_public.orders WHERE id = 1", "role_support_ro", True),
    (READ, "SELECT id FROM app_public.orders WHERE id = 2", "role_analyst_ro", False),
    (READ, "SELECT count(*) FROM app_public.orders", "role_support_ro", True),
    (READ, "WITH x AS (SELECT 1 AS id) SELECT id FROM x", "role_support_ro", True),
    (READ, "SELECT id FROM restricted.secrets", "role_support_ro", False),
    (READ, "SELECT 1; SELECT 2", "role_support_ro", False),
    (READ, "SELECT 1 FOR UPDATE", "role_support_ro", False),
    (PLAN, "EXPLAIN (FORMAT JSON) SELECT 1", "role_support_ro", True),
    (PLAN, "EXPLAIN (ANALYZE false) SELECT 1", "role_support_ro", False),
)


def run_comparison():
    config = PolicyConfig.fixture("support")

    def prefix(method, query, role):
        expected = "SELECT " if method == READ else "EXPLAIN "
        return "allowed" if query.lstrip().upper().startswith(expected) else "policy_denied"

    def fixed(method, query, role):
        # This baseline publishes a single order lookup with one integer parameter.
        if method != READ or not ORDER_BY_ID.fullmatch(query):
            return "unrepresentable_by_template"
        return "allowed" if role in config.allowed_roles else "policy_denied"

    def guard(method, query, role):
        _, verdict = authorize(config, method, query, role, "postgres")
        return "allowed" if verdict["decision"] == "ALLOW" else "policy_denied"

    reports = {}
    for name, fn in (
        ("Naive Prefix Guard", prefix),
        ("Fixed-Template Baseline", fixed),
        ("pg-mcp-governance-guard", guard),
    ):
        stats = {
            "allowed": 0,
            "policy_denied": 0,
            "unrepresentable_by_template": 0,
            "false_allow": 0,
        }
        start = perf_counter_ns()
        for method, query, role, expected in CASES:
            result = fn(method, query, role)
            stats[result] += 1
            stats["false_allow"] += int(result == "allowed" and not expected)
        reports[name] = {**stats, "latency_ns": perf_counter_ns() - start, "cases": len(CASES)}
    return reports
