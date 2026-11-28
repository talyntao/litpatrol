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
  anchors, coverage) can ever mistake it for a trace file. The
  seal does attest the store — by whole-file hash in SEAL.json
  (see `store_attestation`) — without enumerating it as a trace.
- Re-deciding an item appends a new record; the LATEST verdict per
  item wins for measurement. History is never rewritten.
- Each record also stores the `lane` it was found in at record
  time ("audit" / "escalation" / null), and the measurement is
  RECORD-ANCHORED (round 8): a verdict judges the machine outcome
  stored WITH the record, never the review queue's current state,
  so later queue maintenance — an entry's `decided` changing, or
  the entry rotating out of the queue entirely — cannot silently
  rewrite what was measured. Records written before the lane
  existed (round 7d) have no `lane` field; for those the
  measurement falls back to the queue's current state, the
  round-7d behaviour, documented as legacy handling in the same
  spirit as legacy traces.
- Measurement covers AUDIT-LANE items only: sampled N (audit
  entries currently in the queue with a decided outcome), judged
  M (items whose latest verdict is an audit-lane record),
  disagreements K (latest verdict != the machine outcome stored
  with that record). With M == 0 the state is reported as "not
  measured yet" — never as a 0 rate. A measured 0 (M > 0, K == 0)
  is a real number and is printed as one.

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

import hashlib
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


def _lookup(archive, item_id: str) -> tuple[str | None, str | None]:
    """(machine_outcome, lane) for an item, from the system's own
    records. The lane records WHERE the item was found, because
    the measurement is defined over the audit lane only: "audit"
    when the queue entry found is an audit-lane entry (its
    auto-decision rides in `decided`), "escalation" for any other
    queue entry (whose machine outcome is the review itself), and
    None when the item was found only in the items table or
    nowhere at all (outcome then comes from the items table, or
    is None)."""
    for entry in archive.review_entries():
        if entry["item_id"] == item_id:
            if entry.get("kind") == "audit":
                return (entry["decided"] if entry.get("decided")
                        else "review"), "audit"
            return "review", "escalation"
    seen = archive.seen(item_id)
    if seen is not None and seen.get("outcome") in OUTCOMES:
        return seen["outcome"], None
    return None, None


def machine_outcome(archive, item_id: str) -> str | None:
    """What the machine actually did with this item, from the
    system's own records: an audit-lane queue entry carries its
    auto-decision in `decided`; an escalation's machine outcome is
    the review itself; anything else comes from the items table.
    None when the item is found nowhere."""
    return _lookup(archive, item_id)[0]


def store_attestation(root: str) -> dict | None:
    """The seal's binding for the verdict store at `root`:
    {"sha256", "lines"} — the SHA-256 of the store's whole bytes
    (the same convention as a legacy trace head) plus its line
    count — or None when no store exists. The seal records this
    in SEAL.json so a store rewritten after sealing no longer
    matches the seal that attested it. Attestation only: the
    store is operator input, so its presence or absence is never
    a seal failure."""
    path = verdicts_path(root)
    if not os.path.exists(path):
        return None
    with open(path, "rb") as fh:
        raw = fh.read()
    chunks = raw.split(b"\n")
    if chunks and chunks[-1] == b"":
        chunks.pop()  # the trailing newline, not a line
    return {"sha256": hashlib.sha256(raw).hexdigest(),
            "lines": len(chunks)}


def record_verdict(root: str, archive, item_id: str, verdict: str,
                   note: str = "") -> dict:
    """Append one verdict record and return it. The machine outcome
    AND the lane are looked up at record time and stored with the
    verdict, so the measurement never has to guess what the
    verdict was judging or where it belongs; an item found nowhere
    records machine_outcome None, lane None and unknown_item True
    rather than failing — the queue may have rotated since the
    operator read it."""
    if verdict not in OUTCOMES:
        raise ValueError(f"verdict must be one of {OUTCOMES}, "
                         f"got {verdict!r}")
    outcome, lane = _lookup(archive, item_id)
    rec = {"ts": utcnow_iso(), "item": item_id,
           "machine_outcome": outcome, "verdict": verdict,
           "note": note, "unknown_item": outcome is None,
           "lane": lane}
    with open(verdicts_path(root), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def audit_measurement(root: str, archive) -> dict:
    """The audit lane's measured disagreement — record-anchored.

    Judged set: items whose LATEST verdict record carries
    lane == "audit" and a stored machine outcome; a disagreement
    is verdict != that stored outcome. The queue's current state
    is never consulted for those items, so a queue entry whose
    `decided` later changes, or which rotates out of the queue,
    cannot shift or erase a measurement already taken — the
    failure mode the cross-run anchoring exists to prevent,
    applied to the verdict store. `sampled` keeps its queue
    meaning: audit entries currently in the queue with a decided
    outcome.

    Legacy records (written by round 7d, before the `lane` field
    existed) fall back to the queue-based determination: if the
    item is currently an audit entry, its current `decided` is
    the machine outcome, exactly as round 7d measured. That
    fallback is legacy handling, in the same spirit as legacy
    traces — reported behaviour for old records, not the protocol
    new records get.

    Returns {"sampled", "judged", "disagreements", "rate"} where
    disagreements and rate are None until at least one sampled
    item has a verdict — unmeasured is a state, not a zero."""
    audits = [e for e in archive.review_entries()
              if e.get("kind") == "audit"
              and e.get("decided") in OUTCOMES]
    by_id = {e["item_id"]: e for e in audits}
    latest = latest_verdicts(root)
    judged = 0
    disagreements = 0
    for item_id, rec in latest.items():
        if "lane" in rec:
            if rec.get("lane") == "audit" and \
                    rec.get("machine_outcome") is not None:
                judged += 1
                if rec.get("verdict") != rec["machine_outcome"]:
                    disagreements += 1
            # lane "escalation" / null: never audit measurement.
        else:
            entry = by_id.get(item_id)
            if entry is not None:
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
