"""Live monitoring: status.json, status.html, and the human run report.

status.json is updated as the run progresses (current step, counts so
far, last result). status.html is a static page regenerated each run.
Neither is the audit trail — that is the JSONL trace. These are the
human-readable surface: what the agent is doing right now, and what
it did last.
"""

from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone

from .archive import _atomic_write
from .trace import utcnow_iso


class Monitor:
    def __init__(self, root: str):
        self.root = root
        self.status_path = os.path.join(root, "status.json")
        self.html_path = os.path.join(root, "status.html")
        self.state: dict = {
            "run_id": "",
            "step": "idle",
            "started_at": "",
            "counts": {"archive": 0, "skip": 0, "quarantine": 0, "review": 0},
            "intake": 0,
            "last_result": "",
            "review_queue_size": 0,
            "updated_at": utcnow_iso(),
        }

    def _write(self):
        self.state["updated_at"] = utcnow_iso()
        _atomic_write(self.status_path, json.dumps(self.state, indent=2) + "\n")

    def start(self, run_id: str):
        self.state.update({"run_id": run_id, "step": "scanning",
                           "started_at": utcnow_iso(),
                           "counts": {"archive": 0, "skip": 0,
                                      "quarantine": 0, "review": 0},
                           "intake": 0, "last_result": "running"})
        # A previous run's trace anchor must not linger into this
        # run's status: it is replaced at finish() with this run's.
        self.state.pop("trace_anchor", None)
        self._write()

    def step(self, name: str, **extra):
        self.state["step"] = name
        self.state.update(extra)
        self._write()

    def count(self, action: str):
        self.state["counts"][action] = self.state["counts"].get(action, 0) + 1
        self._write()

    def finish(self, result: str, review_queue_size: int,
               anchor: dict | None = None):
        self.state["step"] = "done"
        self.state["last_result"] = result
        self.state["review_queue_size"] = review_queue_size
        if anchor is not None:
            # The finished run's trace anchor (cross-run chaining,
            # trace.py): the head + line count an external copy of
            # the anchor record can be checked against.
            self.state["trace_anchor"] = {
                "file": f"{self.state['run_id']}.jsonl",
                "head": anchor["head"], "lines": anchor["lines"]}
        self._write()
        self._write_html()

    def _write_html(self):
        counts = self.state["counts"]
        rows = "".join(
            f"<tr><td>{html.escape(k)}</td>"
            f"<td>{html.escape(str(v))}</td></tr>"
            for k, v in counts.items())
        page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>LitPatrol status</title></head><body>
<h1>LitPatrol — last run</h1>
<p>Run: {html.escape(self.state['run_id'])}<br>
Started: {html.escape(self.state['started_at'])}<br>
Result: <strong>{html.escape(self.state['last_result'])}</strong><br>
Intake: {self.state['intake']} items · Review queue: {self.state['review_queue_size']} items</p>
<table><tr><th>Action</th><th>Count</th></tr>{rows}</table>
<p>Full audit trail: traces/{html.escape(self.state['run_id'])}.jsonl ·
Human queue: review.md · Library: library/brief.md</p>
</body></html>
"""
        _atomic_write(self.html_path, page)


def human_report(run_id: str, counts: dict, intake: int, result: str,
                 review_size: int, duration_s: float,
                 alert: str | None = None) -> str:
    lines = [
        f"LitPatrol run {run_id} — {result}",
        f"  Looked at {intake} items in {duration_s:.1f}s.",
        f"  Archived {counts.get('archive', 0)}, skipped "
        f"{counts.get('skip', 0)}, quarantined {counts.get('quarantine', 0)}, "
        f"sent {counts.get('review', 0)} to the human review queue.",
        f"  Review queue now holds {review_size} item(s) — see review.md.",
    ]
    if alert:
        lines.append(f"  ⚠ TRACE WARNING: {alert}")
    if counts.get("quarantine", 0):
        lines.append("  Quarantined items were NOT archived and NOT acted on. "
                     "See quarantine/ for the matched snippets.")
    lines.append("  Full trace: traces/" + run_id + ".jsonl")
    return "\n".join(lines)
