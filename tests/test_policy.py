import json
import os
from copy import deepcopy
from unittest.mock import Mock

import pytest

from pg_mcp_governance_guard.audit import AuditLog
from pg_mcp_governance_guard.catalog import Denied, digest
from pg_mcp_governance_guard.comparison import run_comparison
from pg_mcp_governance_guard.models import PolicyConfig
from pg_mcp_governance_guard.policy import compare_parity, evaluate, parity_cases
from pg_mcp_governance_guard.server import Guard


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"principal": "analyst"}, "principal_mismatch"),
        ({"principal": ""}, "principal_mismatch"),
        ({"tool_id": "explain_query_plan"}, "tool_mismatch"),
        ({"tool_id": "governed_read_query"}, "tool_mismatch"),
        ({"role": "role_analyst_ro"}, "role_not_allowed"),
        ({"cluster": "other"}, "cluster_not_allowed"),
        ({"sql": "select id from restricted.secrets"}, "relation_not_authorized"),
        ({"sql": "select 1; select 2"}, "single_statement_required"),
    ],
)
def test_early_denial_zero_database_calls(tmp_path, kwargs, reason):
    executor = Mock()
    audit = AuditLog(tmp_path / "log")
    guard = Guard(PolicyConfig.fixture("support"), audit, executor)
    with pytest.raises(Denied, match=reason):
        guard.call("run_governed_query", **{"sql": "select 1", **kwargs})
    assert executor.mock_calls == []
    record = json.loads(audit.path.read_text())
    assert (record["auth_decision"], record["exec_outcome"]) == ("DENY", "NOT_RUN")


def test_failures_after_authorization(tmp_path):
    audit = AuditLog(tmp_path / "log")
    executor = Mock()
    executor.execute.side_effect = Denied("TIMEOUT")
    guard = Guard(PolicyConfig.fixture("support"), audit, executor)
    with pytest.raises(Denied, match="TIMEOUT"):
        guard.call("run_governed_query", sql="select 1")
    record = json.loads(audit.path.read_text())
    assert (record["auth_decision"], record["exec_outcome"]) == ("ALLOW", "TIMEOUT")
    executor.execute.side_effect = None
    executor.execute.return_value = {"rows": [{"result": "private-data"}]}
    guard.call("run_governed_query", sql="select 1")
    assert "private-data" not in audit.path.read_text()


def test_no_ack_until_checkpoint(tmp_path, monkeypatch):
    audit = AuditLog(tmp_path / "log")
    audit.verify()
    executor = Mock()
    executor.execute.return_value = {"rows": [{"s": "private-data"}]}
    monkeypatch.setattr(audit, "_checkpoint", Mock(side_effect=Denied("AUDIT_CHECKPOINT_FAILED")))
    with pytest.raises(Denied, match="AUDIT_CHECKPOINT_FAILED"):
        Guard(PolicyConfig.fixture("analyst"), audit, executor).call(
            "run_governed_query", sql="select 1"
        )
    assert executor.execute.call_count == 1
    assert "private-data" not in audit.path.read_text()


def test_expected_v1_decisions_and_hashes():
    expected = [
        "allowed",
        "allowed",
        "relation_not_authorized:restricted.secrets",
        "principal_mismatch",
        "catalog_revision_mismatch",
        "explain_analyze_disallowed",
    ]
    for doc, reason in zip(parity_cases(), expected, strict=True):
        out = evaluate(doc)
        assert out["schema_version"] == "pg.guard.decision.v1" and out["reason_code"] == reason
        assert out.pop("decision_sha256") == digest(out)
        assert out["decision"] == ("ALLOW" if reason == "allowed" else "DENY")


def test_parity_against_lean():
    bin_path = os.getenv("PG_GUARD_LEAN_BIN")
    if not bin_path:
        pytest.skip("set PG_GUARD_LEAN_BIN to the built pg_guard_lean")
    for doc in parity_cases():
        compare_parity(doc, bin_path)


def test_parity_sabotage(monkeypatch):
    doc = parity_cases()[0]
    altered = deepcopy(evaluate(doc))
    altered["delegated_role"] = "role_analyst_ro"
    altered["decision_sha256"] = digest(
        {k: v for k, v in altered.items() if k != "decision_sha256"}
    )
    monkeypatch.setattr(
        "pg_mcp_governance_guard.policy.subprocess.run",
        Mock(return_value=Mock(stdout=json.dumps(altered), returncode=0)),
    )
    with pytest.raises(Denied, match="PARITY_MISMATCH"):
        compare_parity(doc, "pg_guard_lean")


def test_baseline_counts():
    counts = run_comparison()
    assert [
        (v["allowed"], v["unrepresentable_by_template"], v["policy_denied"], v["false_allow"])
        for v in counts.values()
    ] == [(8, 0, 1, 5), (1, 7, 1, 0), (4, 0, 5, 0)]
    assert all(v["latency_ns"] >= 0 for v in counts.values())


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("side_effect_flags", ["unknown"]),
        ("parse_status", "nonsense"),
        ("referenced_relations", {}),
    ],
)
def test_invalid_input_fails_closed(key, value):
    doc = parity_cases()[0]
    doc["request"][key] = value
    assert evaluate(doc)["reason_code"] == "invalid_guard_input"


def test_cli_rejects_corrupted_lean_digest(tmp_path):
    import shlex

    from pg_mcp_governance_guard.cli import main

    doc = parity_cases()[0]
    invalid = {**evaluate(doc), "decision_sha256": "0" * 64}
    fake = tmp_path / "broken-digest"
    fake.write_text("#!/bin/sh\nprintf '%s\\n' " + shlex.quote(json.dumps(invalid)) + "\n")
    fake.chmod(0o700)
    case = tmp_path / "input.json"
    case.write_text(json.dumps(doc))
    assert main(["compare-parity", "--lean-bin", str(fake), str(case)]) == 1
