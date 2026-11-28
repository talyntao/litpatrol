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

Cross-run anchoring (round 7): a per-file chain cannot detect tail
truncation or wholesale replacement of a FINISHED file — nothing
outside the file references its end. So each run's first record
carries `prev_run` — the previous trace file's name, chain head
(SHA-256 of its last line's raw bytes; for a legacy predecessor,
the SHA-256 of the whole file) and line count — and each finished
run appends its own head + line count to traces/anchors.jsonl and
to status.json / the brief header. Rewriting or truncating an
earlier file then breaks the link recorded in its successor, which
`verify-traces` and the next run's startup check both verify. The
anchor only protects history once it lives somewhere append-only:
anchors.jsonl sits in the same directory as the traces, so on its
own it is a copy, not a vault — the submitted git history serves
as the external anchor at judging time, and a live operator can
commit or email the file (see SAFETY.md).

Coverage (round 7c): chain + link verification only ever checks
files it finds. `coverage_check()` runs the anti-join in the other
direction — it reconciles the files present against the anchor
export and the `prev_run` pointers, and reports files no
bookkeeping accounts for (ORPHAN) and bookkeeping entries whose
file is gone (MISSING). A trace nobody recorded is a gap in the
audit boundary itself, not a detector miss. `litpatrol seal`
wraps all of it — chains, links, coverage — into a formal closing
pass that seals the tail of the LAST run, which otherwise has no
successor to audit it, and writes traces/SEAL.json.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone

GENESIS = "GENESIS"

# The anchor export lives in the traces directory but is not a
# trace: every directory listing of trace files must exclude it.
ANCHORS_FILENAME = "anchors.jsonl"

# The closing-seal report (round 7c) also lives in the traces
# directory and is not a trace either — same exclusion treatment,
# so no listing ever mistakes it for a run record.
SEAL_FILENAME = "SEAL.json"

_NON_TRACE_FILENAMES = frozenset({ANCHORS_FILENAME, SEAL_FILENAME})


def is_trace_filename(name: str) -> bool:
    """True for run trace files (not the anchor export, not the
    seal report, not strays)."""
    return name.endswith(".jsonl") and name not in _NON_TRACE_FILENAMES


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


def _read_chunks(path: str) -> list[bytes]:
    with open(path, "rb") as fh:
        raw = fh.read()
    chunks = raw.split(b"\n")
    if chunks and chunks[-1] == b"":
        chunks.pop()  # the trailing newline, not a line
    return chunks


def trace_head(path: str) -> dict:
    """The anchor identity of a finished trace file:
    {"head", "lines", "chained"}. For a chained file, head is the
    SHA-256 of the last line's raw bytes — the value the next line
    WOULD have recorded as its `prev`. For a legacy (unchained)
    file, head is the SHA-256 of the whole file's bytes."""
    with open(path, "rb") as fh:
        raw = fh.read()
    chunks = raw.split(b"\n")
    if chunks and chunks[-1] == b"":
        chunks.pop()
    if not chunks:
        return {"head": _line_hash(b""), "lines": 0, "chained": False}
    last = chunks[-1]
    try:
        record = json.loads(last.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        record = None
    if isinstance(record, dict) and "prev" in record:
        return {"head": _line_hash(last), "lines": len(chunks),
                "chained": True}
    return {"head": _line_hash(raw), "lines": len(chunks),
            "chained": False}


def first_record(path: str) -> dict | None:
    """The first JSON record of a trace file, or None."""
    try:
        with open(path, "rb") as fh:
            for raw_line in fh:
                if raw_line.strip():
                    record = json.loads(raw_line.decode("utf-8"))
                    return record if isinstance(record, dict) else None
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return None


def previous_trace(traces_dir: str, exclude: str | None = None) -> dict | None:
    """The `prev_run` pointer for a new run: the most recent OTHER
    trace file in the directory, as {"file", "head", "lines"} (plus
    "legacy": True when that file is unchained). None when there is
    no previous trace."""
    try:
        names = [f for f in os.listdir(traces_dir)
                 if is_trace_filename(f) and f != exclude]
    except OSError:
        return None
    if not names:
        return None
    latest = max(names, key=lambda f: os.path.getmtime(
        os.path.join(traces_dir, f)))
    info = trace_head(os.path.join(traces_dir, latest))
    out = {"file": latest, "head": info["head"], "lines": info["lines"]}
    if not info["chained"]:
        out["legacy"] = True
    return out


def append_anchor(traces_dir: str, record: dict) -> str:
    """Append one finished run's anchor to traces/anchors.jsonl."""
    os.makedirs(traces_dir, exist_ok=True)
    path = os.path.join(traces_dir, ANCHORS_FILENAME)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return path


def verify_prev_run_link(path: str, traces_dir: str | None = None) -> dict:
    """Check one trace file's `prev_run` pointer against the file it
    names. Returns {"status", "message", "prev_file"} where status
    is "none" (no pointer recorded — pre-anchoring trace), "ok", or
    "broken". A link is broken when the named predecessor is
    missing, when its current head/line count differ from what this
    file recorded (tail truncated, wholesale replaced, or appended
    to), or when the predecessor's own hash chain no longer
    verifies — the pointer vouches for the predecessor's integrity,
    not just its tail."""
    record = first_record(path)
    if not record or not isinstance(record.get("prev_run"), dict):
        return {"status": "none", "prev_file": None,
                "message": "no prev_run pointer recorded"}
    prev = record["prev_run"]
    prev_name = prev.get("file") or ""
    traces_dir = traces_dir or os.path.dirname(path)
    prev_path = os.path.join(traces_dir, prev_name)
    if not prev_name or not os.path.exists(prev_path):
        return {"status": "broken", "prev_file": prev_name,
                "message": f"prev_run names {prev_name!r}, which is "
                           f"missing from the traces directory"}
    actual = trace_head(prev_path)
    if actual["head"] != prev.get("head") or \
            actual["lines"] != prev.get("lines"):
        return {"status": "broken", "prev_file": prev_name,
                "message": (f"prev_run recorded {prev_name} at head "
                            f"{str(prev.get('head'))[:16]}… over "
                            f"{prev.get('lines')} line(s); the file "
                            f"now ends at {actual['head'][:16]}… over "
                            f"{actual['lines']} line(s) — it was "
                            f"truncated, replaced or rewritten")}
    chain = verify_trace_file(prev_path)
    if chain["status"] == "broken":
        return {"status": "broken", "prev_file": prev_name,
                "message": (f"prev_run predecessor {prev_name} fails "
                            f"its own hash-chain verification "
                            f"({chain['message']})")}
    return {"status": "ok", "prev_file": prev_name,
            "message": f"prev_run link to {prev_name} intact "
                       f"({actual['lines']} line(s), head "
                       f"{actual['head'][:16]}…)"}


def verify_trace_links(traces_dir: str) -> list[dict]:
    """Cross-run link results for every trace file in a directory
    that carries a `prev_run` pointer. Each link is checked
    against the predecessor it NAMES (head, line count and that
    file's own chain), so the result does not depend on the order
    files are visited in. Each result is verify_prev_run_link()'s
    dict plus "file"."""
    try:
        names = sorted(f for f in os.listdir(traces_dir)
                       if is_trace_filename(f))
    except OSError:
        return []
    results = []
    for name in names:
        result = verify_prev_run_link(os.path.join(traces_dir, name),
                                      traces_dir)
        if result["status"] != "none":
            results.append({"file": name, **result})
    return results


def _anchor_records(traces_dir: str) -> list[dict]:
    """The parsed records of traces/anchors.jsonl ([] when the
    file is absent). Unparseable lines are skipped: the anchor
    export is a copy, not a chain, and a garbled line simply
    vouches for nothing."""
    records = []
    try:
        with open(os.path.join(traces_dir, ANCHORS_FILENAME),
                  encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and record.get("trace_file"):
                    records.append(record)
    except OSError:
        pass
    return records


def run_start_record(path: str) -> dict | None:
    """The trace's `run-start` record, or None. Current traces
    write it as the very first record; scan the first few records
    in case that ever changes. Unparseable lines are skipped —
    a corrupt file is the chain check's problem, not this one's."""
    try:
        with open(path, "rb") as fh:
            for idx, raw in enumerate(fh):
                if idx >= 10:
                    break
                if not raw.strip():
                    continue
                try:
                    record = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(record, dict) and \
                        record.get("step") == "run-start":
                    return record
    except OSError:
        pass
    return None


def coverage_check(traces_dir: str,
                   chain_status: dict | None = None) -> dict:
    """Anti-join coverage check over a traces directory.

    Chain and link verification answer "is what we found intact?";
    this answers the reverse question — "is everything that should
    be here accounted for, and is anything here that the
    bookkeeping never recorded?" Three sets are reconciled: the
    trace files present, the files named in traces/anchors.jsonl,
    and the files named as some trace's `prev_run` predecessor.

    Problems reported:
      - ORPHAN: a present trace that is neither anchored, nor
        named as a predecessor, nor the newest protocol trace —
        nothing in the bookkeeping vouches that it belongs.
      - MISSING: an anchor entry or a `prev_run` pointer naming a
        file that is not present.

    Expected, reported separately, NOT problems:
      - dry-run traces export no anchor by design (they wrote
        nothing but their trace), so an unanchored dry-run trace
        is classified from its run-start record as expected;
      - legacy (pre-chaining) traces predate the anchoring
        protocol entirely and sit outside its coverage, the same
        "reported, not failed" treatment they get everywhere;
      - the newest non-legacy trace may legitimately have no
        anchor yet — its run may still be in flight — so exactly
        one file gets that benefit of the doubt.

    `chain_status` may carry {filename: verify status} computed
    by the caller (seal / verify-traces already verify every
    file); when omitted it is computed here. Returns a dict with
    "problems" (each {"kind", "file", "message"}) plus the
    classification buckets. A corrupt file never crashes the
    check: its chain status is "broken" (reported by the chain
    check) and its coverage is judged on the bookkeeping alone.
    """
    out = {"problems": [], "dry_run_traces": [], "legacy_traces": [],
           "pending_newest": None, "anchored": [], "referenced": []}
    try:
        names = sorted(f for f in os.listdir(traces_dir)
                       if is_trace_filename(f))
    except OSError:
        return out
    if not names:
        return out
    present = set(names)
    if chain_status is None:
        chain_status = {
            name: verify_trace_file(os.path.join(traces_dir, name))["status"]
            for name in names}
    anchored = {rec["trace_file"] for rec in _anchor_records(traces_dir)}
    referenced = set()
    for name in names:
        record = first_record(os.path.join(traces_dir, name))
        if record and isinstance(record.get("prev_run"), dict):
            prev_name = record["prev_run"].get("file")
            if prev_name:
                referenced.add(prev_name)
    out["anchored"] = sorted(anchored & present)
    out["referenced"] = sorted(referenced & present)
    # MISSING: bookkeeping that names a file which is not here.
    for name in sorted(anchored | referenced):
        if name not in present:
            sources = []
            if name in anchored:
                sources.append("an anchor in traces/anchors.jsonl")
            if name in referenced:
                sources.append("a prev_run pointer")
            out["problems"].append({
                "kind": "MISSING", "file": name,
                "message": (f"{name} is named by {' and '.join(sources)} "
                            f"but is not present in the traces "
                            f"directory")})
    # The newest protocol (non-legacy) trace by mtime, filename as
    # tiebreak — the same recency convention previous_trace() uses.
    protocol = [n for n in names if chain_status.get(n) != "legacy"]
    newest = None
    if protocol:
        newest = max(protocol, key=lambda f: (
            os.path.getmtime(os.path.join(traces_dir, f)), f))
    for name in names:
        if name in anchored or name in referenced:
            continue  # the bookkeeping accounts for this file
        if chain_status.get(name) == "legacy":
            out["legacy_traces"].append(name)
            continue
        start = run_start_record(os.path.join(traces_dir, name))
        if start is not None and start.get("dry_run"):
            out["dry_run_traces"].append(name)
            continue
        if name == newest:
            out["pending_newest"] = name
            continue
        out["problems"].append({
            "kind": "ORPHAN", "file": name,
            "message": (f"{name} is present but no bookkeeping "
                        f"accounts for it: it has no anchor in "
                        f"traces/anchors.jsonl, no other trace names "
                        f"it as a prev_run predecessor, and it is not "
                        f"the newest trace")})
    out["problems"].sort(key=lambda p: (p["kind"], p["file"]))
    return out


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
