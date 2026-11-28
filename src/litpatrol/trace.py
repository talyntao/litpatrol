"""Append-only JSONL audit trail.

Every run writes one file, traces/<run_id>.jsonl. Each line is one event
with the input hash so a judge can reconstruct exactly what the agent saw,
decided, called and got back. Trace files are never rewritten or truncated.

Lines are hash-chained: each record carries `prev`, the SHA-256 of the
previous line's raw bytes ("GENESIS" for the first line of a file), so
editing, inserting or deleting a line in the middle of a finished trace
breaks the chain at that point and `verify_trace_file()` — exposed as
`python -m litpatrol verify-traces` — reports the first broken line.
The chain is tamper-EVIDENT, not tamper-proof: it cannot detect edits
to the final line (nothing references it yet), and an attacker who
rewrites a whole file can recompute a fresh chain. It raises the cost
of quietly tidying history; it does not make history immutable.

Trace files written before chaining existed have no `prev` field.
They still parse, and verify reports them as "legacy, unchained"
rather than failing them.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone

GENESIS = "GENESIS"


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


def input_hash(title: str, body: str) -> str:
    """SHA-256 of the (title, body) the agent actually saw."""
    return hashlib.sha256(f"{title or ''}\n{body or ''}".encode("utf-8")).hexdigest()


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _line_hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def verify_trace_file(path: str) -> dict:
    """Recompute the hash chain of one trace file.

    Returns {"status", "line", "lines", "message"} where status is:
      - "ok": every line's `prev` matches the hash of the line before
        it (and the first line's `prev` is GENESIS);
      - "broken": verification failed; "line" is the first line whose
        content no longer matches the hash the following line recorded
        for it (or which is itself unparseable / missing `prev`);
      - "legacy": no chain present (pre-chaining file, or an empty
        file) — parses fine, reported unchained rather than failed.
    """
    with open(path, "rb") as fh:
        raw = fh.read()
    chunks = raw.split(b"\n")
    if chunks and chunks[-1] == b"":
        chunks.pop()  # the trailing newline, not a line
    if not chunks:
        return {"status": "legacy", "line": None, "lines": 0,
                "message": "empty file — no events, nothing chained"}
    prev_hash = GENESIS
    for idx, chunk in enumerate(chunks):
        lineno = idx + 1
        try:
            record = json.loads(chunk.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {"status": "broken", "line": lineno,
                    "lines": len(chunks),
                    "message": f"line {lineno} is not valid JSON"}
        if not isinstance(record, dict) or "prev" not in record:
            if idx == 0:
                return {"status": "legacy", "line": None,
                        "lines": len(chunks),
                        "message": "no hash chain (pre-chaining trace)"}
            return {"status": "broken", "line": lineno,
                    "lines": len(chunks),
                    "message": f"line {lineno} has no prev field"}
        if record["prev"] != prev_hash:
            # The chain says the previous line should hash to
            # record["prev"]; it doesn't — the first line whose
            # content fails verification is the previous one (or
            # line 1 itself when the GENESIS marker was altered).
            broken = lineno - 1 if idx > 0 else 1
            return {"status": "broken", "line": broken,
                    "lines": len(chunks),
                    "message": (f"chain broken at line {broken}: "
                                f"line {lineno}'s prev does not match "
                                f"the hash of line {broken}")}
        prev_hash = _line_hash(chunk)
    return {"status": "ok", "line": None, "lines": len(chunks),
            "message": f"chain intact over {len(chunks)} line(s)"}


class TraceWriter:
    def __init__(self, traces_dir: str, run_id: str):
        self.run_id = run_id
        self.path = os.path.join(traces_dir, f"{run_id}.jsonl")
        os.makedirs(traces_dir, exist_ok=True)
        # Append-only: a fresh run_id means a fresh file; never open with "w"
        # on an existing trace.
        self._prev = self._existing_tail_hash()
        self._fh = open(self.path, "a", encoding="utf-8")

    def _existing_tail_hash(self) -> str:
        """Hash of the last line already in the file (a run_id reuse
        continues the chain instead of restarting it), or GENESIS."""
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read()
        except OSError:
            return GENESIS
        lines = [ln for ln in raw.split(b"\n") if ln.strip()]
        if not lines:
            return GENESIS
        return _line_hash(lines[-1])

    def event(self, step: str, item_id: str = "", decision: str = "",
              reason: str = "", action: str = "", title: str = "",
              body: str = "", validation: str = "", extra: dict | None = None):
        record = {
            "ts": utcnow_iso(),
            "run_id": self.run_id,
            "prev": self._prev,
            "step": step,
            "item_id": item_id,
            "input_hash": input_hash(title, body) if (title or body) else "",
            "decision": decision,
            "reason": reason,
            "action": action,
            "validation": validation,
        }
        if extra:
            record.update(extra)
        line = json.dumps(record, ensure_ascii=False)
        self._fh.write(line + "\n")
        self._fh.flush()
        self._prev = _line_hash(line.encode("utf-8"))

    def close(self):
        self._fh.close()
