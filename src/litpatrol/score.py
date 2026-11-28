"""Two-layer scoring.

Layer 1 — deterministic rules (always runs, no key, no network):
  base 10 + topic-keyword points + topic breadth + recency + source.
  Score is 0–100.

  Keyword points use diminishing weights per additional distinct
  keyword hit (10, 5, 3, 2, 1, 1, ...) and are CAPPED at +20 total:
  stuffing an abstract with keywords — the same keyword repeated, or
  every keyword in the list — cannot push an item over the archive
  line on keywords alone. Breadth (+8 per distinct topic matched,
  max +24) rewards genuinely cross-topic papers instead of volume.
  Recency: <= 7 days +15, <= 30 days +5, no date (a loose document)
  +10 — unknown freshness is neutral, never a penalty.
  Source: arXiv or a user-supplied document +5.
    >= 60  archive      40–59  review      < 40  skip

  Date sanity: a paper dated in the future, or with an absurd year,
  can never be auto-archived (see date_block_reason) — the pipeline
  routes it to review instead.

Layer 2 — optional model advisor (see advisor.py). It is consulted ONLY
for grey-zone items (40–59) and top candidates (>= 90), sees title +
abstract only, and must return strict JSON. Any failure falls back to
the rule verdict. The advisor can never create a new action, never
override quarantine, never block the run — and since the 2026-11-28
hardening it can never cause an archive on its own (advisor.py:
apply_advisor): in the grey zone its verdicts are limited to
skip/review, and for archive-band items it may only downgrade.
"""

from __future__ import annotations

from datetime import datetime, timezone

ARCHIVE_MIN = 60
REVIEW_MIN = 40
ADVISOR_TOP_MIN = 90

KEYWORD_CAP = 20
_KEYWORD_WEIGHTS = (10, 5, 3, 2, 1, 1, 1, 1, 1, 1)
BREADTH_POINTS = 8
BREADTH_CAP = 24


def rule_verdict(score: int) -> str:
    if score >= ARCHIVE_MIN:
        return "archive"
    if score >= REVIEW_MIN:
        return "review"
    return "skip"


def keyword_points(hits: int) -> int:
    """Diminishing per additional distinct keyword hit, capped."""
    total = 0
    for i in range(min(hits, len(_KEYWORD_WEIGHTS))):
        total += _KEYWORD_WEIGHTS[i]
        if total >= KEYWORD_CAP:
            return KEYWORD_CAP
    return min(total, KEYWORD_CAP)


def date_block_reason(item: dict) -> str | None:
    """Why this item must not be auto-archived on date grounds, or
    None. Future dates and absurd years are data errors (or plants);
    a human looks instead. Unparseable dates are the broken-data
    gate's job and are not repeated here."""
    published = (item.get("published") or "")[:10]
    if not published:
        return None
    try:
        pub = datetime.strptime(published, "%Y-%m-%d").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None
    if pub.year < 1950:
        return f"absurd publication date: {published}"
    if pub.date() > datetime.now(timezone.utc).date():
        return f"publication date in the future: {published}"
    return None


def score_item(item: dict, topics: dict[str, list[str]]) -> tuple[int, str, dict]:
    """Return (score, verdict, detail). Detail names the evidence so the
    trace and the note can show *why* — a score without reasons is not
    a decision a human can audit."""
    text = f"{item.get('title', '')} {item.get('abstract', '')}".lower()
    matched: dict[str, list[str]] = {}
    hits = 0
    for topic, keywords in topics.items():
        found = [kw for kw in keywords if kw and kw.lower() in text]
        if found:
            matched[topic] = found
            hits += len(found)
    kw_points = keyword_points(hits)
    breadth_points = min(BREADTH_CAP, BREADTH_POINTS * len(matched))

    recency_points = 0
    days_old = None
    published = (item.get("published") or "")[:10]
    if published:
        try:
            pub = datetime.strptime(published, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            days_old = (datetime.now(timezone.utc) - pub).days
            if days_old <= 7:
                recency_points = 15
            elif days_old <= 30:
                recency_points = 5
        except ValueError:
            days_old = None
    elif item.get("kind") == "document":
        # No date on a loose document: neutral, not a penalty.
        recency_points = 10

    source_points = 5 if (item.get("source", "").startswith("arXiv")
                          or item.get("kind") == "document") else 0
    score = min(100, 10 + kw_points + breadth_points
                + recency_points + source_points)
    detail = {
        "topics_matched": matched,
        "keyword_hits": hits,
        "days_old": days_old,
        "points": {"base": 10, "keywords": kw_points,
                   "breadth": breadth_points,
                   "recency": recency_points, "source": source_points},
    }
    return score, rule_verdict(score), detail


def needs_advisor(score: int) -> bool:
    return REVIEW_MIN <= score < ARCHIVE_MIN or score >= ADVISOR_TOP_MIN
