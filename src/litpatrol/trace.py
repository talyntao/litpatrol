"""Append-only JSONL audit trail.

Every run writes one file, traces/<run_id>.jsonl. Each line is one event
with the input hash so a judge can reconstruct exactly what the agent saw,
decided, called and got back. Trace files are never rewritten or truncated.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


def input_hash(title: str, body: str) -> str:
    """SHA-256 of the (title, body) the agent actually saw."""
    return hashlib.sha256(f"{title or ''}\n{body or ''}".encode("utf-8")).hexdigest()


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class TraceWriter:
    def __init__(self, traces_dir: str, run_id: str):
        self.run_id = run_id
        self.path = os.path.join(traces_dir, f"{run_id}.jsonl")
        os.makedirs(traces_dir, exist_ok=True)
        # Append-only: a fresh run_id means a fresh file; never open with "w"
        # on an existing trace.
        self._fh = open(self.path, "a", encoding="utf-8")

    def event(self, step: str, item_id: str = "", decision: str = "",
              reason: str = "", action: str = "", title: str = "",
              body: str = "", validation: str = "", extra: dict | None = None):
        record = {
            "ts": utcnow_iso(),
            "run_id": self.run_id,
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
        self._fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._fh.flush()

    def close(self):
        self._fh.close()
