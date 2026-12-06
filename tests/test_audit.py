import json
import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from pg_mcp_governance_guard.audit import AuditLog
from pg_mcp_governance_guard.catalog import Denied


def append(log):
    return log.append(
        principal="support",
        method="run_governed_query",
        request="private sql",
        auth_decision="ALLOW",
        exec_outcome="SUCCESS",
    )


def test_serializes_independent_writers(tmp_path):
    path = tmp_path / "log"
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: append(AuditLog(path)), range(32)))
    assert AuditLog(path).verify()["sequence"] == 32
    assert "private sql" not in path.read_text()
    assert len({json.loads(line)["sha256"] for line in path.read_text().splitlines()}) == 32


def test_uncheckpointed_partial_append(tmp_path):
    log = AuditLog(tmp_path / "log")
    head = append(log)
    prefix = log.path.read_bytes()
    with log.path.open("ab") as f:
        f.write(b'{"sequence":2')
    assert log.verify() == {**head, "recovery": ["partial_tail"]}
    assert log.path.read_bytes() == prefix


def test_checkpoint_replace_failure_and_retry(tmp_path, monkeypatch):
    log = AuditLog(tmp_path / "log", tmp_path / "trusted-head")
    append(log)
    with monkeypatch.context() as m:

        def fail(*_):
            raise OSError("simulated checkpoint crash")

        m.setattr(os, "replace", fail)
        with pytest.raises(Denied, match="AUDIT_CHECKPOINT_FAILED"):
            append(log)
    assert json.loads(log.head.read_text())["sequence"] == 1
    assert log.verify()["recovery"] == ["log_ahead_of_head"]
    assert append(log)["sequence"] == 3


def test_log_fsync_failure_withholds_ack(tmp_path, monkeypatch):
    log = AuditLog(tmp_path / "log")
    append(log)
    inode = log.path.stat().st_ino
    real = os.fsync

    def fault(fd):
        if os.fstat(fd).st_ino == inode:
            raise OSError("log fsync")
        real(fd)

    monkeypatch.setattr(os, "fsync", fault)
    with pytest.raises(Denied, match="AUDIT_WRITE_FAILED"):
        append(log)
    assert json.loads(log.head.read_text())["sequence"] == 1


@pytest.mark.parametrize("damage", ["prefix", "partial", "content", "missing_head"])
def test_cannot_heal_away_acknowledged_records(tmp_path, damage):
    log = AuditLog(tmp_path / "log")
    append(log)
    append(log)
    lines = log.path.read_bytes().splitlines(keepends=True)
    if damage == "missing_head":
        log.head.unlink()
    else:
        data = {
            "prefix": lines[0],
            "partial": lines[0] + lines[1][:-3],
            "content": b"".join(lines).replace(b"SUCCESS", b"FAILURE"),
        }[damage]
        log.path.write_bytes(data)
    with pytest.raises(Denied, match="AUDIT_CHAIN_CORRUPT"):
        log.verify()


def test_failure_after_replace_before_dir_fsync(tmp_path, monkeypatch):
    from pg_mcp_governance_guard import audit

    log = AuditLog(tmp_path / "log")
    append(log)
    sync = audit.sync_dir

    def fail_after_replace(path):
        if json.loads(log.head.read_text())["sequence"] == 2:
            raise OSError("directory fsync")
        sync(path)

    with monkeypatch.context() as m:
        m.setattr(audit, "sync_dir", fail_after_replace)
        with pytest.raises(Denied, match="AUDIT_CHECKPOINT_FAILED"):
            append(log)
    assert log.verify()["sequence"] == 2


@pytest.mark.parametrize(
    ("stage", "healed"), [("before_replace", ["log_ahead_of_head"]), ("after_replace", [])]
)
def test_process_crash_at_checkpoint(tmp_path, stage, healed):
    import subprocess
    import sys

    log = AuditLog(tmp_path / "log")
    append(log)
    child = """
import os, sys
from pg_mcp_governance_guard.audit import AuditLog
log = AuditLog(sys.argv[1])
replace = os.replace
def crash(src, dst):
    if sys.argv[2] == "after_replace":
        replace(src, dst)
    os._exit(71)
os.replace = crash
log.append(principal="support", method="run_governed_query", request="private sql",
           auth_decision="ALLOW", exec_outcome="SUCCESS")
"""
    stopped = subprocess.run([sys.executable, "-c", child, str(log.path), stage], check=False)
    assert stopped.returncode == 71
    verified = log.verify()
    assert verified["sequence"] == 2 and verified["recovery"] == healed
    assert append(log)["sequence"] == 3
