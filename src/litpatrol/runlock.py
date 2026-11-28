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


class RunLock:
    def __init__(self, root: str):
        self.path = os.path.join(root, LOCK_NAME)
        self._fd: int | None = None

    def _existing_is_takeable(self) -> bool:
        """True if the existing lock is stale or unreadable."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                started = _parse_started(fh.read())
        except OSError:
            return True  # unreadable — take it over
        if started is None:
            return True  # no parseable start time — take it over
        return (_now() - started).total_seconds() >= STALE_AFTER_S

    def _holder_note(self) -> str:
        try:
            with open(self.path, encoding="utf-8") as fh:
                content = " ".join(fh.read().split())
        except OSError:
            content = "(unreadable)"
        return f"{self.path} held: {content or '(empty)'}"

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
