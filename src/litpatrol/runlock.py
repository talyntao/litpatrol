"""Single-instance run lock.

Two `run` invocations on the same data directory (a cron overlap, an
operator double-run) would interleave writes — two archives racing
one SQLite store, two briefs, one reconciliation that cannot tell
whose counts it is checking. So a run takes an exclusive lockfile,
`<root>/.litpatrol.lock`, before it writes anything at all (before
even the trace file exists), and holds it until it exits.

The lock is a plain file created with O_CREAT | O_EXCL: creation is
the atomic test-and-set. It records the holder's pid and start time.
A lock younger than STALE_AFTER_S is respected — the second run
aborts with exit code 4 and records nothing. A lock that is stale
(a crashed or killed -9 holder never released it) or unreadable
(empty, garbled — e.g. the holder died between create and write) is
taken over, so a dead run can never brick the patrol forever.

A lock whose recorded pid is provably dead on this host is taken
over immediately, whatever its age: a killed -9 run is the common
case, and making the operator wait out the 6 h staleness window
(or delete the file by hand) for a holder that demonstrably no
longer exists serves nothing. "Provably dead" is strict — the pid
must parse and os.kill(pid, 0) must raise ProcessLookupError. A
live pid, a pid owned by another user (PermissionError — it
exists), an unparseable pid, or any doubt keeps the current
behaviour. (A dead holder's pid can in principle have been reused
by an unrelated live process; then the lock is respected — the
safe direction.)

This is an advisory lock between cooperating LitPatrol processes:
it prevents accidental overlap, not a hostile co-tenant who ignores
or deletes the file.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

LOCK_NAME = ".litpatrol.lock"
STALE_AFTER_S = 6 * 3600  # 6 hours


class LockHeld(Exception):
    """A fresh lock is held by another run."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_started(content: str) -> datetime | None:
    for line in content.splitlines():
        if line.startswith("started="):
            try:
                return datetime.fromisoformat(
                    line[len("started="):].strip().replace("Z", "+00:00"))
            except ValueError:
                return None
    return None


def _parse_pid(content: str) -> int | None:
    for line in content.splitlines():
        if line.startswith("pid="):
            try:
                pid = int(line[len("pid="):].strip())
            except ValueError:
                return None
            return pid if pid > 0 else None
    return None


def _pid_provably_dead(pid: int) -> bool:
    """True only when this host can prove no such process exists.
    PermissionError means the process EXISTS but is another user's
    — alive. Any other OS error is doubt, and doubt is not proof."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    except OSError:
        return False
    return False


class RunLock:
    def __init__(self, root: str):
        self.path = os.path.join(root, LOCK_NAME)
        self._fd: int | None = None

    def _existing_is_takeable(self) -> bool:
        """True if the existing lock's holder is provably dead, or
        the lock is stale or unreadable."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                content = fh.read()
        except OSError:
            return True  # unreadable — take it over
        pid = _parse_pid(content)
        if pid is not None and _pid_provably_dead(pid):
            return True  # holder demonstrably gone — take it over now
        started = _parse_started(content)
        if started is None:
            return True  # no parseable start time — take it over
        return (_now() - started).total_seconds() >= STALE_AFTER_S

    def _holder_note(self) -> str:
        try:
            with open(self.path, encoding="utf-8") as fh:
                content = " ".join(fh.read().split())
        except OSError:
            content = "(unreadable)"
        return (f"lock file {self.path} is held by another run "
                f"({content or '(empty)'}). If no LitPatrol run is "
                f"actually active, deleting {self.path} is safe — "
                f"the next run recreates it.")

    def acquire(self):
        """Take the lock or raise LockHeld. On success the lock file
        contains the pid and start time of this run."""
        for _attempt in range(2):
            try:
                fd = os.open(self.path,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                if self._existing_is_takeable():
                    try:
                        os.unlink(self.path)
                    except OSError:
                        raise LockHeld(self._holder_note())
                    continue  # retry the exclusive create once
                raise LockHeld(self._holder_note())
            try:
                os.write(fd, f"pid={os.getpid()}\n"
                             f"started={_now().isoformat()}\n".encode())
            except OSError:
                os.close(fd)
                raise
            self._fd = fd
            return
        raise LockHeld(self._holder_note())

    def release(self):
        """Release the lock. Safe to call when not holding it."""
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(self.path)
            except OSError:
                pass  # already gone (e.g. taken over as stale)

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
        return False
