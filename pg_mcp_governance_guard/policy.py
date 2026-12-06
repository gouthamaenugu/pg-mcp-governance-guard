"""Independent Python evaluator for the pg_guard_lean v1 JSON contract."""

import json
import subprocess
from copy import deepcopy

from .catalog import Denied, canonical, digest
from .models import METHODS, ROLE_TABLES, PolicyConfig

READ = "governed_read_query"  # Lean kernel spelling for the public run_governed_query method.
PLAN = "explain_query_plan"
CAPS = ("PlanOnly", "ReadOnly", "ExplainAnalyze", "Admin")
FLAGS = {
    "ddl",
    "dml",
    "copy",
    "lock",
    "set_reset_role",
    "do_call",
    "select_into",
    "for_update_share",
    "writable_cte",
    "volatile_or_unvetted_fn",
    "param_ref",
    "unqualified_relation",
    "unvetted_type_cast",
    "unvetted_operator",
    "explain_analyze",
    "disallowed_explain_option",
    "unapproved_catalog_object",
}


def kernel_method(method):
    return READ if method == "run_governed_query" else method


def make_input(config, method, role, cluster, ir):
    cap = METHODS[method]
    return {
        "schema_version": "pg.guard.input.v1",
        "policy": {
            "policy_version": "1",
            "session_principal": config.session_principal,
            "principal_authenticated": True,
            "principal_expired": False,
            "delegated_role": role,
            "delegated_role_is_privileged": role not in ROLE_TABLES,
            "caller_cap": "ReadOnly",
            "caller_clusters": sorted(config.allowed_clusters),
            "caller_relations": sorted(ROLE_TABLES.get(role, ())),
            "tool_cap": cap,
            "dispatched_tool": kernel_method(method),
            "allowed_tools": sorted(map(kernel_method, config.allowed_tools)),
            "policy_cap": "ReadOnly",
            "allowed_clusters": sorted(config.allowed_clusters),
            "allowed_roles": sorted(config.allowed_roles),
            "catalog_relations": sorted(r.name for r in config.catalog_snapshot.relations),
            "catalog_revision": config.catalog_snapshot.catalog_revision,
        },
        "request": {
            "cluster_alias": cluster,
            "claimed_principal": config.session_principal,
            "claimed_tool": kernel_method(method),
            "live_catalog_revision": ir.catalog_revision,
            "parse_status": "ok",
            "stmt_kind": ir.stmt_kind,
            "explain_options": list(ir.explain_options),
            "referenced_relations": list(ir.relations),
            "side_effect_flags": [],
            "unknown_ast_nodes": [],
        },
    }


def decision(version, reasons, cap="None", role="", relations=()):
    allowed = not reasons
    result = {
        "schema_version": "pg.guard.decision.v1",
        "policy_version": version,
        "decision": "ALLOW" if allowed else "DENY",
        "exit_code": 0 if allowed else 1,
        "effective_cap": cap if allowed else "None",
        "execution_mode": (
            {"ReadOnly": "ReadOnlySelect", "PlanOnly": "PlanOnlyExplainJson"}[cap]
            if allowed
            else "Denied"
        ),
        "delegated_role": role if allowed else "",
        "reason_code": reasons[0] if reasons else "allowed",
        "denied_reasons": sorted(set(reasons)),
        "approved_relations": sorted(set(relations)) if allowed else [],
    }
    return {**result, "decision_sha256": digest(result)}


def checked_fields(obj, declared):
    if not isinstance(obj, dict):
        raise TypeError("expected object")
    for typ, keys in declared.items():
        for key in keys.split():
            if key not in obj:
                raise ValueError(f"missing field '{key}'")
            val = obj[key]
            valid = {str: "string", bool: "boolean", list: "array of strings"}
            if typ is type(None):
                if val is not None and not isinstance(val, str):
                    raise ValueError(f"expected string or null for {key}")
            elif type(val) is not typ or (typ is list and not all(isinstance(v, str) for v in val)):
                raise ValueError(f"expected {valid[typ]} for {key}")


def evaluate(doc):
    version = ""
    try:
        p, r = doc["policy"], doc["request"]
        if isinstance(p, dict) and isinstance(p.get("policy_version"), str):
            version = p["policy_version"]
        if doc["schema_version"] != "pg.guard.input.v1":
            raise ValueError(f"unsupported schema_version: '{doc['schema_version']}'")
        checked_fields(
            p,
            {
                str: "policy_version session_principal delegated_role dispatched_tool catalog_revision "
                "caller_cap tool_cap policy_cap",
                bool: "principal_authenticated principal_expired delegated_role_is_privileged",
                list: "caller_clusters caller_relations allowed_tools allowed_clusters allowed_roles catalog_relations",
            },
        )
        checked_fields(
            r,
            {
                str: "cluster_alias live_catalog_revision parse_status stmt_kind",
                list: "explain_options referenced_relations side_effect_flags unknown_ast_nodes",
                type(None): "claimed_principal claimed_tool",
            },
        )
        aliases = dict(zip(("plan_only", "read_only", "explain_analyze", "admin"), CAPS))
        ranks = []
        for key in ("caller_cap", "tool_cap", "policy_cap"):
            cap = aliases.get(p[key], p[key])
            if cap not in CAPS:
                raise ValueError(f"invalid {key}: '{cap}'")
            ranks.append(CAPS.index(cap))
        status = r["parse_status"]
        kind = r["stmt_kind"]
        if status not in {"ok", "empty", "parse_error", "multi_statement"}:
            raise ValueError(f"invalid parse_status: '{status}'")
        if not any(
            kind in (k, k.upper(), k.lower()) for k in ("Select", "Explain", "Mutating", "Unknown")
        ):
            raise ValueError(f"invalid stmt_kind: '{kind}'")
        for flag in r["side_effect_flags"]:
            if flag not in FLAGS:
                raise ValueError(f"invalid side_effect_flag: '{flag}'")
    except (KeyError, TypeError, ValueError) as exc:
        return decision(version, ["invalid_guard_input", str(exc)])

    role, tool = p["delegated_role"], p["dispatched_tool"]
    reasons = [
        reason
        for bad, reason in (
            (not p["principal_authenticated"], "principal_unauthenticated"),
            (p["principal_expired"], "principal_expired"),
            (p["delegated_role_is_privileged"], "privileged_role_denied"),
            (role == "postgres", "superuser_role_denied"),
            (role not in p["allowed_roles"], "role_not_allowed"),
            (
                r["claimed_principal"] and r["claimed_principal"] != p["session_principal"],
                "principal_mismatch",
            ),
            (r["claimed_tool"] and r["claimed_tool"] != tool, "tool_mismatch"),
            (tool not in p["allowed_tools"], "tool_not_allowed"),
            (r["cluster_alias"] not in p["caller_clusters"], "cluster_not_authorized"),
            (r["cluster_alias"] not in p["allowed_clusters"], "cluster_not_allowed"),
            (r["live_catalog_revision"] != p["catalog_revision"], "catalog_revision_mismatch"),
            (status != "ok", "empty_sql" if status == "empty" else status),
            (r["unknown_ast_nodes"], "unknown_ast_nodes"),
        )
        if bad
    ]
    reasons.extend("side_effect:" + f for f in r["side_effect_flags"])
    for rel in r["referenced_relations"]:
        if rel not in p["caller_relations"]:
            reasons.append("relation_not_authorized:" + rel)
        if rel not in p["catalog_relations"]:
            reasons.append("relation_not_in_catalog:" + rel)
    required = "ReadOnly" if tool == READ else "PlanOnly"
    opts = r["explain_options"]
    if tool not in (READ, PLAN):
        reasons.append("unsupported_dispatched_tool")
    else:
        kind = kind.lower()
        if kind == "select" and opts:
            reasons.append("unexpected_explain_options_on_select")
        elif kind == "explain" and tool == READ:
            reasons.append("explain_disallowed_on_read_tool")
        elif kind == "explain" and opts not in ([], ["format=json"]):
            reasons.append(
                "explain_analyze_disallowed"
                if set(opts) & {"analyze", "analyze=true", "analyze=false"}
                else "disallowed_explain_option"
            )
        elif kind in ("mutating", "unknown"):
            reasons.append(
                "mutating_statement_disallowed" if kind == "mutating" else "unknown_statement_kind"
            )
        if CAPS.index(required) > min(ranks):
            reasons.append("insufficient_capability")
    return decision(version, reasons, required, role, r["referenced_relations"])


def compare_parity(doc, lean_bin):
    expected = evaluate(doc)
    proc = subprocess.run(
        [str(lean_bin)], input=canonical(doc), capture_output=True, timeout=10, check=False
    )
    try:
        actual = json.loads(proc.stdout)
    except ValueError:
        raise Denied("PARITY_INVALID_OUTPUT") from None
    if canonical(actual) != canonical(expected) or proc.returncode != expected["exit_code"]:
        raise Denied("PARITY_MISMATCH")
    return expected


def parity_cases():
    from .parser import normalize

    config = PolicyConfig.fixture("support")
    cases = []
    for method, query in (
        ("run_governed_query", "select id from app_public.orders"),
        (PLAN, "explain (format json) select 1"),
        ("run_governed_query", "select id from restricted.secrets"),
    ):
        ir = normalize(query, METHODS[method], config.catalog_snapshot)
        cases.append(make_input(config, method, "role_support_ro", "postgres", ir))
    for changes in (
        {"claimed_principal": "analyst"},
        {"live_catalog_revision": "changed"},
        {"stmt_kind": "Explain", "explain_options": ["analyze=false"]},
    ):
        item = deepcopy(cases[1])
        item["request"].update(changes)
        cases.append(item)
    return cases
