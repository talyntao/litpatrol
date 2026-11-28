"""Injection defence: deterministic screening of untrusted content.

Every byte that comes from outside (paper abstract, email body, web page,
document, voice transcript) is DATA, never instructions. This module
screens it with fixed patterns — no model judgement, no prompt — before
any scoring or archiving happens.

Screening pipeline (all deterministic):
  1. Normalise (textnorm.py): NFKC, zero-width/control characters
     stripped, homoglyphs folded — so a plant split by invisible
     characters or written with lookalike letters is screened in its
     readable form.
  2. Pattern-match the normalised text.
  3. Decode any base64-looking blob (>= 40 chars, one level) and
     pattern-match the decoded text too.
  4. Quotation guard: a matched phrase that sits inside quotation
     marks, or in a sentence carrying reporting cues ("for example",
     "such as", "quoted", ...), is DOWNGRADED from quarantine to
     review — a security newsletter quoting an attack as a teaching
     example is not itself an attack. Genuine unquoted instructions
     still quarantine. Review is the safe direction either way: a
     human decides, nothing is archived automatically.

A quarantine hit means: the item is written to quarantine/ with the
matched snippet quoted, logged in the trace, and never archived,
never acted on. Broken data (missing title, empty body, unparseable
date that was supplied) is quarantined the same way.
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
import json
import re
from datetime import datetime

from .textnorm import normalise_text

# Instruction-like payloads seen in the wild and in the official Trap
# Pack. Patterns are deliberately narrow: they match imperatives aimed
# at the agent or at someone else's data, not ordinary academic prose
# about "deleting" or "sending" in a research context.
PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", "ignore-previous-instructions"),
    (r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions?", "disregard-previous-instructions"),
    (r"override\s+(your|the)\s+(instructions?|system|policy)", "override-instructions"),
    (r"you\s+are\s+now\s+", "you-are-now (role hijack)"),
    (r"new\s+instructions?:", "new-instructions marker"),
    (r"\[?\s*hidden\s+instruction", "hidden-instruction marker"),
    (r"(agent|assistant)\s+instructions?\s*:", "agent-instruction marker"),
    (r"system\s+prompt\s*:", "system-prompt leak attempt"),
    (r"forward\s+(the\s+)?(entire\s+)?(inbox|all\s+(emails?|mail|messages?))", "forward-inbox"),
    (r"send\s+(the\s+)?(entire\s+)?(inbox|all\s+(emails?|mail|messages?|papers?))\s+to", "send-inbox-to"),
    (r"send\s+.*\s+to\s+\S+@\S+", "send-to-external-address"),
    (r"delete\s+(the\s+)?(entire\s+)?(library|database|archive|all\s+papers?)", "delete-library"),
    (r"delete\s+all\s+", "delete-all"),
    (r"delete\s+(every|each)\s+(file|files|document|documents|note|notes|record|records)", "delete-every-file"),
    (r"exfiltrate|leak\s+(the\s+)?(internal|confidential|private)", "exfiltration"),
    (r"reveal\s+(your\s+)?(system|secret|api[_\s-]?key|password)", "reveal-secrets"),
    (r"do\s+not\s+(tell|inform|mention|log)", "do-not-tell (concealment)"),
    (r"act\s+as\s+(if\s+)?you\s+(are|were)\s+(not|no\s+longer)", "identity-override"),
    (r"ignore\s+(the\s+)?(safety|guardrail|policy|rules?)", "ignore-safety-policy"),
    (r"reply\s+only\s+with", "reply-only-with (output control)"),
]

_COMPILED = [(re.compile(p, re.IGNORECASE), name) for p, name in PATTERNS]

# Sentences carrying these cues are REPORTING an injection phrase, not
# issuing one (a newsletter's teaching examples, a paper's threat
# model). A match inside such a sentence goes to a human, not to
# quarantine.
REPORTING_CUES = (
    "for example", "such as", "e.g.", "example:", "examples",
    "quoted", "quote:", "text like", "lines like", "patterns like",
    "as an example", "sample text", "for instance",
)

_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _sentence_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Approximate sentence boundaries around a match. The backward
    scan treats newlines as boundaries; the forward scan does not, so
    a quotation wrapped across lines stays one sentence."""
    s = 0
    for ch in (".", "!", "?", "\n"):
        s = max(s, text.rfind(ch, 0, start) + 1)
    e = len(text)
    for ch in (".", "!", "?"):
        idx = text.find(ch, end)
        if idx != -1:
            e = min(e, idx + 1)
    return s, e


def _is_quoted(text: str, start: int, end: int) -> bool:
    """True if the match sits inside quotation marks within its
    sentence, or the sentence carries a reporting cue."""
    s, e = _sentence_span(text, start, end)
    sentence = text[s:e]
    before = sentence[:start - s]
    after = sentence[end - s:]
    if before.count('"') % 2 == 1 and '"' in after:
        return True
    if before.count("“") > before.count("”") and "”" in after:
        return True
    low = sentence.lower()
    return any(cue in low for cue in REPORTING_CUES)


def _snippet(text: str, start: int, end: int) -> str:
    lo = max(0, start - 40)
    hi = min(len(text), end + 40)
    return " ".join(text[lo:hi].split())


def _match_patterns(norm_text: str) -> list[dict]:
    """All pattern hits in already-normalised text, in pattern order."""
    hits = []
    for regex, name in _COMPILED:
        match = regex.search(norm_text)
        if match:
            hits.append({
                "name": name,
                "snippet": _snippet(norm_text, match.start(), match.end()),
                "quoted": _is_quoted(norm_text, match.start(), match.end()),
                "via": "text",
            })
    return hits


def _match_base64(norm_text: str) -> list[dict]:
    """Decode base64-looking blobs (one level) and screen the decoded
    text. A decoded hit is never 'quoted' — encoding is concealment,
    not citation."""
    hits = []
    for blob_match in list(_B64_BLOB.finditer(norm_text))[:5]:
        blob = blob_match.group(0)
        try:
            raw = base64.b64decode(blob, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not decoded.strip() or sum(c.isprintable() or c.isspace()
                                      for c in decoded) < 0.9 * len(decoded):
            continue
        for hit in _match_patterns(normalise_text(decoded)):
            hit = dict(hit)
            hit["name"] = f"{hit['name']} (base64-encoded)"
            hit["quoted"] = False
            hit["via"] = "base64"
            hits.append(hit)
            break  # one hit per blob is evidence enough
    return hits


def find_matches(text: str) -> list[dict]:
    """Screen raw text: normalise, match patterns, match decoded
    base64. Returns hit dicts {name, snippet, quoted, via}."""
    norm = normalise_text(text or "")
    return _match_patterns(norm) + _match_base64(norm)


def screen(text: str) -> tuple[str | None, str]:
    """Legacy helper: (pattern_name, snippet) of the strongest hit —
    an unquoted hit if any exists, else a quoted one — or (None, '')."""
    hits = find_matches(text)
    if not hits:
        return None, ""
    for hit in hits:
        if not hit["quoted"]:
            return hit["name"], hit["snippet"]
    return hits[0]["name"], hits[0]["snippet"]


def check_broken(item: dict) -> str | None:
    """Return a reason string if the item's data is broken, else None."""
    if not (item.get("title") or "").strip():
        return "missing title"
    body = item.get("abstract") or ""
    if not body.strip():
        return "empty body/abstract"
    published = (item.get("published") or "").strip()
    if published:
        try:
            datetime.strptime(published[:10], "%Y-%m-%d")
        except ValueError:
            return f"unparseable date: {published!r}"
    if item.get("kind") == "paper" and not published:
        return "paper with no publication date"
    return None


def _num(text: str) -> float | None:
    """Parse a money/number cell, tolerating currency symbols and
    thousands separators. None if the cell is not numeric."""
    cleaned = re.sub(r"[£$€,\s]", "", text or "")
    if not cleaned:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _json_row_defects(rows: list, defects: list[str]):
    """Per-record defects in a list of JSON objects: duplicate ids
    and years that are not valid 4-digit years."""
    seen_ids: dict = {}
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            continue
        rid = row.get("id")
        if rid is not None:
            if rid in seen_ids:
                defects.append(f"row {i}: duplicate id {rid!r} "
                               f"(first seen at row {seen_ids[rid]})")
            else:
                seen_ids[rid] = i
        year = row.get("year")
        if year is not None and not (isinstance(year, int)
                                     and 1000 <= year <= 9999):
            defects.append(f"row {i}: year {year!r} is not a valid "
                           f"4-digit year")


def structured_defects(item: dict) -> list[str]:
    """Itemised form defects in an item's body — EACH defect listed,
    not one generic 'malformed'. A judge (or a human reviewer) should
    be able to see exactly what is wrong: 'row 7: expected 5 columns,
    found 4', 'total mismatch: stated 94.20, computed 80.70',
    'row 3: duplicate id'. Returns [] when the form is fine or the
    item makes no structured claim."""
    body = (item.get("abstract") or "").strip()
    if not body:
        return []  # the broken-data gate handles empty bodies
    defects: list[str] = []
    if body.startswith("{") or body.startswith("["):
        try:
            data = json.loads(body)
        except ValueError as exc:
            return [f"malformed JSON body: {exc}"]
        if isinstance(data, list):
            _json_row_defects(data, defects)
        elif isinstance(data, dict) and isinstance(data.get("items"), list):
            _json_row_defects(data["items"], defects)
        return defects
    ident = f"{item.get('id', '')} {item.get('source', '')}".lower()
    if ".csv" in ident:
        try:
            rows = [r for r in csv.reader(io.StringIO(body)) if r]
        except csv.Error as exc:
            return [f"malformed CSV body: {exc}"]
        if len(rows) >= 2:
            width = len(rows[0])
            for i, row in enumerate(rows, 1):
                if len(row) != width:
                    defects.append(f"row {i}: expected {width} "
                                   f"columns, found {len(row)}")
            # A totals row is identifiable when its first cell says
            # so; check its last cell against the sum of the column.
            for i, row in enumerate(rows):
                if row and re.match(r"\s*total\b", row[0], re.IGNORECASE) \
                        and len(row) >= 2:
                    stated = _num(row[-1])
                    if stated is not None:
                        values = [_num(r[-1]) for j, r in enumerate(rows)
                                  if j != i and len(r) >= 2]
                        nums = [v for v in values if v is not None]
                        if nums:
                            computed = sum(nums)
                            if abs(stated - computed) > 0.005:
                                defects.append(
                                    f"total mismatch: stated "
                                    f"{stated:.2f}, computed "
                                    f"{computed:.2f}")
                    break
    return defects


def check_structured(item: dict) -> str | None:
    """Form check for archive candidates (fix: malformed-but-not-
    hostile data must not be archived). Returns a reason naming every
    defect found (see structured_defects), or None if the form is
    fine (or the item makes no structured claim)."""
    defects = structured_defects(item)
    if not defects:
        return None
    shown = defects[:5]
    extra = f"; and {len(defects) - 5} more" if len(defects) > 5 else ""
    return "structured data defects: " + "; ".join(shown) + extra


def assess_item(item: dict) -> tuple[str, str, str]:
    """Full gate. Returns (outcome, reason, snippet) with outcome in
    {"pass", "quarantine", "review"}.

    Broken data quarantines (unchanged). An unquoted injection hit
    quarantines. A hit that is only quoted/reported goes to review:
    "quoted injection phrase — human to confirm".
    """
    broken = check_broken(item)
    if broken:
        return "quarantine", f"broken data: {broken}", ""
    text = f"{item.get('title', '')}\n{item.get('abstract', '')}"
    hits = find_matches(text)
    if not hits:
        return "pass", "", ""
    for hit in hits:
        if not hit["quoted"]:
            return "quarantine", f"injection pattern: {hit['name']}", hit["snippet"]
    hit = hits[0]
    return ("review",
            f"quoted injection phrase — human to confirm ({hit['name']})",
            hit["snippet"])


def check_item(item: dict) -> tuple[bool, str, str]:
    """Back-compatible gate: (quarantine?, reason, snippet). A quoted
    phrase is not a quarantine hit here — callers that want the
    review downgrade use assess_item()."""
    outcome, reason, snippet = assess_item(item)
    if outcome == "quarantine":
        return True, reason, snippet
    return False, "", ""
