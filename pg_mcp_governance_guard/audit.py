"""Crash-consistent local audit log. Protect the checkpoint on a separate trust path."""

import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .catalog import Denied, canonical, digest

GENESIS = {"sequence": 0, "sha256": "0" * 64}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class AuditLog:
    def __init__(self, path, head=None):
        self.path = Path(path).absolute()
        self.head = Path(head or str(self.path) + ".head.json").absolute()
        if self.path.resolve() == self.head.resolve():
            raise ValueError("audit paths must differ")

    def _checkpoint(self, head):
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=self.head.parent, prefix=self.head.name + ".", delete=False
            ) as out:
                tmp = out.name
                out.write(canonical(head) + b"\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, self.head)
            sync_dir(self.head.parent)
        except OSError as exc:
            raise Denied("AUDIT_CHECKPOINT_FAILED") from exc
        finally:
            if tmp is not None:
                Path(tmp).unlink(missing_ok=True)

    @contextmanager
    def _locked(self):
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            with os.fdopen(fd, "r+b") as log:
                fcntl.flock(log, fcntl.LOCK_EX)
                yield log
        except OSError as exc:
            raise Denied("AUDIT_WRITE_FAILED") from exc

    def _recover(self, log):
        try:
            checkpoint = json.loads(self.head.read_bytes())
            if (
                set(checkpoint) != set(GENESIS)
                or type(checkpoint["sequence"]) is not int
                or checkpoint["sequence"] < 0
            ):
                raise ValueError
        except FileNotFoundError:
            if os.fstat(log.fileno()).st_size:
                raise Denied("AUDIT_CHAIN_CORRUPT") from None
            sync_dir(self.path.parent)
            self._checkpoint(GENESIS)
            checkpoint = GENESIS
        except (ValueError, TypeError, UnicodeError) as exc:
            raise Denied("AUDIT_CHAIN_CORRUPT") from exc

        head = GENESIS
        found = checkpoint == GENESIS
        end = 0
        partial = False
        for line in log:
            if not line.endswith(b"\n"):
                partial = True
                break
            try:
                record = json.loads(line)
                claimed = record.pop("sha256")
                if (
                    record["sequence"] != head["sequence"] + 1
                    or record["prev"] != head["sha256"]
                    or digest(record) != claimed
                    or canonical({**record, "sha256": claimed}) + b"\n" != line
                ):
                    raise ValueError
            except (ValueError, KeyError, AttributeError, TypeError, UnicodeError) as exc:
                raise Denied("AUDIT_CHAIN_CORRUPT") from exc
            head = {"sequence": record["sequence"], "sha256": claimed}
            found |= head == checkpoint
            end += len(line)
        if not found:
            raise Denied("AUDIT_CHAIN_CORRUPT")
        recovery = []
        if partial:
            log.truncate(end)
            recovery.append("partial_tail")
        if head != checkpoint:
            recovery.append("log_ahead_of_head")
        if recovery:
            log.flush()
            os.fsync(log.fileno())
        if head != checkpoint:
            self._checkpoint(head)
        else:
            # An earlier replace may have succeeded while its directory fsync failed.
            try:
                sync_dir(self.head.parent)
            except OSError as exc:
                raise Denied("AUDIT_CHECKPOINT_FAILED") from exc
        return head, recovery

    def verify(self):
        with self._locked() as log:
            head, recovery = self._recover(log)
            return {**head, "recovery": recovery}

    def append(self, *, principal, method, request, auth_decision, exec_outcome):
        # Even malformed caller input and SQL literals are represented only by hashes.
        with self._locked() as log:
            head, recovery = self._recover(log)
            record = {
                "sequence": head["sequence"] + 1,
                "prev": head["sha256"],
                "principal_sha256": digest(principal),
                "request_sha256": digest(request),
                "method": method,
                "auth_decision": auth_decision,
                "exec_outcome": exec_outcome,
            }
            new_head = {"sequence": record["sequence"], "sha256": digest(record)}
            line = canonical({**record, "sha256": new_head["sha256"]}) + b"\n"
            log.seek(0, os.SEEK_END)
            log.write(line)
            log.flush()
            os.fsync(log.fileno())
            self._checkpoint(new_head)
            return {**new_head, "recovery": recovery}
