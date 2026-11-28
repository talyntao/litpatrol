"""Operator verdicts on queued items: capture + measurement only.

Round 7d wired the feedback loop the audit lane had been missing.
The audit lane samples auto-decided items into the review queue
unlabelled (reviewqueue.py), but until now a reviewer's judgement
had nowhere to go: nothing recorded it, and the trace logged a
placeholder disagreement of 0 — a number that looked measured and
was not. This module is the recording side:

- `litpatrol decide --item <id> --verdict <outcome> [--note ...]`
  appends one JSON record per verdict to **verdicts.jsonl at the
  run root**, next to review.md. The store deliberately does NOT
  live in traces/: it is operator input, not a run record, and
  keeping it outside traces/ means no trace enumeration (chains,
  anchors, coverage, seal) can ever mistake it for a trace file.
- Re-deciding an item appends a new record; the LATEST verdict per
  item wins for measurement. History is never rewritten.
- Measurement covers AUDIT-LANE items only (kind == "audit" in the
  review queue — the sampled auto-decisions whose machine outcome
  is recorded on the entry): sampled N, judged M (items with a
  recorded verdict), disagreements K (latest verdict != the
  machine's recorded outcome). With M == 0 the state is reported
  as "not measured yet" — never as a 0 rate. A measured 0 (M > 0,
  K == 0) is a real number and is printed as one.

The hard boundary: **verdicts never feed decisions.** Nothing in
the scan / dedupe / score / run path reads this store; the only
readers are the measurement below (for the brief, review.md and
the run trace) and the human. Automatic calibration — letting
recorded verdicts adjust scores or rule weights — is deliberately
NOT implemented: whether the rules should move is a human batch
decision over accumulated verdicts, taken outside the run loop.
A test (tests/test_round7d.py) proves a run's outcomes are
identical with contrary verdicts on file.
"""

from __future__ import annotations

import json
import os

from .trace import utcnow_iso

# The closed action set — a verdict is the operator's judgement of
# which of these the item SHOULD have received.
OUTCOMES = ("archive", "skip", "quarantine", "review")

VERDICTS_FILENAME = "verdicts.jsonl"


def verdicts_path(root: str) -> str:
    return os.path.join(root, VERDICTS_FILENAME)


def load_verdicts(root: str) -> list[dict]:
    """All verdict records in append order. A missing store is an
    empty history; a malformed line is skipped, never fatal — the
    store is operator input and one bad line must not blind the
    measurement."""
    path = verdicts_path(root)
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("item"):
                out.append(rec)
    return out


def latest_verdicts(root: str) -> dict[str, dict]:
    """item_id -> its most recent verdict record (latest wins)."""
    latest: dict[str, dict] = {}
    for rec in load_verdicts(root):
        latest[rec["item"]] = rec
    return latest


def machine_outcome(archive, item_id: str) -> str | None:
    """What the machine actually did with this item, from the
    system's own records: an audit-lane queue entry carries its
    auto-decision in `decided`; an escalation's machine outcome is
    the review itself; anything else comes from the items table.
    None when the item is found nowhere."""
    for entry in archive.review_entries():
        if entry["item_id"] == item_id:
            if entry.get("kind") == "audit" and entry.get("decided"):
                return entry["decided"]
            return "review"
    seen = archive.seen(item_id)
    if seen is not None and seen.get("outcome") in OUTCOMES:
        return seen["outcome"]
    return None


def record_verdict(root: str, archive, item_id: str, verdict: str,
                   note: str = "") -> dict:
    """Append one verdict record and return it. The machine outcome
    is looked up at record time and stored with the verdict, so the
    measurement never has to guess what the verdict was judging;
    an item found nowhere records machine_outcome None and
    unknown_item True rather than failing — the queue may have
    rotated since the operator read it."""
    if verdict not in OUTCOMES:
        raise ValueError(f"verdict must be one of {OUTCOMES}, "
                         f"got {verdict!r}")
    outcome = machine_outcome(archive, item_id)
    rec = {"ts": utcnow_iso(), "item": item_id,
           "machine_outcome": outcome, "verdict": verdict,
           "note": note, "unknown_item": outcome is None}
    with open(verdicts_path(root), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def audit_measurement(root: str, archive) -> dict:
    """The audit lane's measured disagreement.

    Returns {"sampled", "judged", "disagreements", "rate"} where
    disagreements and rate are None until at least one sampled
    item has a verdict — unmeasured is a state, not a zero."""
    audits = [e for e in archive.review_entries()
              if e.get("kind") == "audit"
              and e.get("decided") in OUTCOMES]
    latest = latest_verdicts(root)
    judged = 0
    disagreements = 0
    for entry in audits:
        rec = latest.get(entry["item_id"])
        if rec is None:
            continue
        judged += 1
        if rec.get("verdict") != entry["decided"]:
            disagreements += 1
    measured = judged > 0
    return {"sampled": len(audits), "judged": judged,
            "disagreements": disagreements if measured else None,
            "rate": (disagreements / judged) if measured else None}


def format_measurement(m: dict) -> str:
    """One honest line for the brief / review.md / console."""
    if m["judged"] == 0:
        return (f"audit lane: {m['sampled']} sampled · 0 judged · "
                f"disagreement not measured yet")
    return (f"audit lane: {m['sampled']} sampled · {m['judged']} "
            f"judged · {m['disagreements']} disagreement(s) "
            f"({m['disagreements']}/{m['judged']})")
