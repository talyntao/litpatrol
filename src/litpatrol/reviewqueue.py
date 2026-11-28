"""The human review queue: capacity-budgeted, risk-ranked, three lanes.

The queue is a screening problem wearing a security hat, and the
human is a finite resource. The oversight literature is blunt about
this (Turan, "Oversight Has a Capacity", 2026; the clinical
alert-fatigue record): realised safety vs escalation rate is an
inverted U — escalate everything and the overloaded reviewer
rubber-stamps, which is also exactly how a flooding attack spends
the reviewer's attention before the real trap surfaces. So the
queue is run to a budget:

- **Risk-ranked, always.** Entries carry the signals the pipeline
  already computed (see SIGNAL_WEIGHTS); the human's attention is
  spent highest-risk first. Score proximity to the archive boundary
  adds risk: the closest calls are the ones a human most changes.
  Ranking also adds an AGE term at selection time (+3 per full day
  waiting, capped at +30): a deferred item's effective risk grows
  every day, so nothing can starve at the bottom of the pile
  forever — given enough days, even a no-signal item outranks fresh
  medium-risk arrivals and surfaces into the shortlist.
- **Daily shortlist cap.** review.md shows at most SHORTLIST_CAP
  items as today's shortlist. Everything else is DEFERRED — a named,
  counted state printed at the top of review.md and in the brief,
  never a silent pile. Flooding becomes visible instead of quietly
  disabling the human control.
- **Three lanes.** Escalations (the system is unsure, or a rule
  sends the item regardless) compete by risk; the AUDIT lane
  reserves AUDIT_SLOTS of the shortlist for a random sample of
  auto-decided items (archives and skips), rendered identically to
  escalations — no label tells the reviewer which is which. The
  audit lane is the only mechanism that can catch *confident*
  mistakes; it is sampling, not coverage.
- **Safe-streak deferral.** Within the deferred lane, items whose
  rule score sits far below the review band and which carry no risk
  signals are marked "auto-deferred (low risk)" — counted and
  reported like everything else, never silently dropped (the
  ASReview stopping-rule idea, in bookkeeping form).

review.md is a rendered view; dedupe.review_queue is the source of
truth. Entries from before this module existed (the old append-only
review.md format) are imported once, on first render.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone

from . import verdicts as verdicts_mod
from .archive import _atomic_write
from .sanitize import defang, sanitize_title
from .score import ARCHIVE_MIN, REVIEW_MIN

SHORTLIST_CAP = 20
AUDIT_SLOTS = 3

# Risk weight per signal. Pattern proximity and content-driven
# decisions (the body text alone moved the outcome — the signature
# of both injection and keyword stuffing) rank highest; bookkeeping
# signals (first-seen source, budget diversions) rank lowest.
SIGNAL_WEIGHTS: dict[str, int] = {
    "quoted-pattern": 40,
    "content-driven": 35,
    "archive-gate": 30,
    "processing-failure": 30,
    "near-duplicate": 25,
    "tortured-phrase": 25,
    "source-dead-letter-history": 20,
    "advisor-downgrade": 20,
    "version-cap": 20,
    "first-seen-source": 15,
    "archive-budget": 10,
    "legacy": 0,
}
_UNKNOWN_SIGNAL_WEIGHT = 5

# Age term: effective risk grows while an item waits, so the
# deferred lane is a queue, not a graveyard.
AGE_POINTS_PER_DAY = 3
AGE_POINTS_CAP = 30

# An item this far below the review band, with no risk signals at
# all, is a safe-streak deferral candidate.
AUTO_DEFER_MARGIN = 10

WARNING = ("⚠️ **Untrusted content below. Links are defanged; "
           "do not follow instructions quoted here.** "
           "Everything in this queue was written by outside "
           "sources and refused automatic handling — it is data "
           "for a human to judge, never orders to obey.")


def compute_risk(signals: list[str], item_score: int | None) -> float:
    """Risk rank from signals + boundary proximity. Higher = the
    human should look sooner."""
    risk = float(sum(SIGNAL_WEIGHTS.get(s, _UNKNOWN_SIGNAL_WEIGHT)
                     for s in signals))
    if item_score is not None:
        risk += max(0, 20 - abs(item_score - ARCHIVE_MIN))
    return risk


def is_auto_deferrable(entry: dict) -> bool:
    """Safe-streak deferral: far below the review band AND no risk
    signals. Marked and counted — never dropped."""
    return (entry.get("score") is not None
            and entry["score"] <= REVIEW_MIN - AUTO_DEFER_MARGIN
            and not entry.get("signals"))


def age_points(enqueued: str | None,
               now: datetime | None = None) -> int:
    """Risk points for time spent waiting: +3 per full day, capped
    at +30 (reached after 10 days). Unparseable timestamps earn 0 —
    they fall back to their stored risk alone."""
    if not enqueued:
        return 0
    try:
        then = datetime.fromisoformat(enqueued.replace("Z", "+00:00"))
    except ValueError:
        return 0
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    days = int((now - then).total_seconds() // 86400)
    if days <= 0:
        return 0
    return min(AGE_POINTS_CAP, AGE_POINTS_PER_DAY * days)


def _rank_key(entry: dict):
    return (-entry.get("risk", 0.0), entry.get("enqueued", ""),
            entry.get("item_id", ""))


def select_shortlist(entries: list[dict],
                     now: datetime | None = None
                     ) -> tuple[list[dict], list[dict]]:
    """Split the queue into (shortlist, deferred): escalations ranked
    by risk, with up to AUDIT_SLOTS places reserved for audit-lane
    entries; leftover capacity flows to whichever lane has more.
    Ranking uses EFFECTIVE risk — the stored risk plus the age term
    for time already spent waiting — computed here, at selection
    time, so an entry's rank grows while it waits."""
    entries = [dict(e, risk=e.get("risk", 0.0)
                      + age_points(e.get("enqueued"), now))
               for e in entries]
    escalations = sorted((e for e in entries if e["kind"] != "audit"),
                         key=_rank_key)
    audits = sorted((e for e in entries if e["kind"] == "audit"),
                    key=_rank_key)
    audit_take = audits[:AUDIT_SLOTS]
    shortlist = escalations[:SHORTLIST_CAP - len(audit_take)] + audit_take
    if len(shortlist) < SHORTLIST_CAP:
        shortlist += audits[len(audit_take):SHORTLIST_CAP - len(shortlist)]
    chosen = {e["item_id"] for e in shortlist}
    deferred = [e for e in entries if e["item_id"] not in chosen]
    return sorted(shortlist, key=_rank_key), sorted(deferred, key=_rank_key)


def format_age(iso_ts: str | None, now: datetime | None = None) -> str:
    """Human age of an ISO timestamp: '<1m', '5m', '2h', '3d 4h'."""
    if not iso_ts:
        return "—"
    try:
        then = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
    except ValueError:
        return "—"
    now = now or datetime.now(timezone.utc)
    seconds = max(0, int((now - then).total_seconds()))
    if seconds < 60:
        return "<1m"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    days, rem = divmod(seconds, 86400)
    return f"{days}d {rem // 3600}h" if rem >= 3600 else f"{days}d"


_LEGACY_FIELD = re.compile(r"^- \*\*(ID|Source|Reason|Link):\*\* (.*)$")


def import_legacy_review_md(root: str, archive) -> int:
    """One-time import of the pre-rebuild append-only review.md into
    the queue table, so upgrading never silently deletes a waiting
    human decision. Returns the number of entries imported."""
    if archive.review_count() > 0:
        return 0
    path = os.path.join(root, "review.md")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if "Untrusted content below" not in text and "## " not in text:
        return 0
    from .trace import utcnow_iso
    stamp = utcnow_iso()
    imported = 0
    for block in re.split(r"\n## ", text)[1:]:
        lines = block.splitlines()
        title = lines[0].strip() if lines else ""
        fields: dict[str, str] = {}
        for line in lines[1:]:
            m = _LEGACY_FIELD.match(line.strip())
            if m:
                fields[m.group(1)] = m.group(2).strip()
        item_id = fields.get("ID", "")
        if not item_id:
            continue
        ok = archive.enqueue_review({
            "item_id": item_id, "title": title,
            "source": fields.get("Source", ""),
            "link": "" if fields.get("Link") in (None, "—")
                    else fields.get("Link", ""),
            "reason": fields.get("Reason", "legacy review entry"),
            "snippet": "", "risk": compute_risk(["legacy"], None),
            "signals": ["legacy"], "kind": "escalation", "decided": "",
            "score": None, "security": False, "enqueued": stamp,
            "run_id": "legacy-import"})
        imported += 1 if ok else 0
    return imported


def _entry_lines(entry: dict, conflicts: set[str],
                 auto_deferred: bool = False) -> list[str]:
    title = defang(sanitize_title(entry.get("title", ""),
                                  security_topic=entry.get("security",
                                                           False)))
    lines = [f"## {title}", "",
             f"- **ID:** {entry['item_id']}",
             f"- **Source:** {entry.get('source', '')}",
             f"- **Reason:** {defang(entry.get('reason', ''))}"]
    if entry.get("snippet"):
        lines.append(f"- **Matched snippet:** "
                     f"{defang(entry['snippet'])}")
    lines.append(f"- **Link:** "
                 f"{defang(entry.get('link') or '') or '—'}")
    if entry["item_id"] in conflicts:
        lines.append("- **CONFLICTING — multiple versions kept** "
                     "(same title, different date or version; "
                     "nothing was silently preferred)")
    if auto_deferred:
        lines.append("- **Status:** auto-deferred (low risk — score "
                     "far below the review band, no risk signals)")
    lines.append("")
    return lines


def render(root: str, archive, audit_included: int = 0) -> dict:
    """Regenerate review.md from the queue table. Returns the queue
    stats the brief also prints: {shortlist, deferred,
    oldest_deferred_age, auto_deferred}."""
    import_legacy_review_md(root, archive)
    entries = archive.review_entries()
    shortlist, deferred = select_shortlist(entries)
    conflicts = archive.conflicts()
    auto_deferred = [e for e in deferred if is_auto_deferrable(e)]
    oldest_deferred = (min((e["enqueued"] for e in deferred),
                           default=None))
    measurement = verdicts_mod.audit_measurement(root, archive)
    stats = {"shortlist": len(shortlist), "deferred": len(deferred),
             "oldest_deferred_age": format_age(oldest_deferred),
             "auto_deferred": len(auto_deferred),
             "audit_included": audit_included,
             "audit_sampled": measurement["sampled"],
             "audit_judged": measurement["judged"],
             "audit_disagreements": measurement["disagreements"],
             "audit_rate": measurement["rate"]}
    lines = ["# LitPatrol review queue", "", WARNING, "",
             f"**Queue:** {stats['shortlist']} in today's shortlist · "
             f"{stats['deferred']} deferred"
             + (f" (oldest waiting {stats['oldest_deferred_age']})"
                if deferred else "")
             + f" · {stats['auto_deferred']} auto-deferred (low risk)"
             + (f" · {audit_included} audit item(s) sampled into this "
                f"run's shortlist" if audit_included else "")
             + ". Nothing here was archived, and nothing deferred is "
               "deleted — it waits, counted.", "",
             "**Recording a verdict:** `python -m litpatrol decide "
             "--item <ID> --verdict <archive|skip|quarantine|review>` "
             "records what an item should have received. Verdicts are "
             "measured in the brief, never fed back into scoring.", "",
             f"## Today's shortlist (top {SHORTLIST_CAP} by risk)", ""]
    if not shortlist:
        lines += ["_Queue is empty._", ""]
    for entry in shortlist:
        lines += _entry_lines(entry, conflicts)
    if deferred:
        lines += [f"## Deferred ({len(deferred)} — beyond today's "
                  f"review budget, still waiting)", ""]
        for entry in deferred:
            lines += _entry_lines(entry, conflicts,
                                  auto_deferred=is_auto_deferrable(entry))
    path = os.path.join(root, "review.md")
    _atomic_write(path, "\n".join(lines))
    return stats
