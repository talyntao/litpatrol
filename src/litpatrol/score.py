"""Two-layer scoring.

Layer 1 — deterministic rules (always runs, no key, no network):
  base 10 + up to 40 for topic-keyword hits + recency + source. Score
  is 0–100. Recency: <= 7 days +15, <= 30 days +5, no date (a loose
  document) +10 — unknown freshness is neutral, never a penalty.
  Source: arXiv or a user-supplied document +5.
    >= 60  archive      40–59  review      < 40  skip

Layer 2 — optional model advisor (see advisor.py). It is consulted ONLY
for grey-zone items (40–69) and top candidates (>= 90), sees title +
abstract only, and must return strict JSON. Any failure falls back to
the rule verdict. The model can move an item between archive/skip/review
but can never create a new action, never override quarantine, and never
block the run.
"""

from __future__ import annotations

from datetime import datetime, timezone

ARCHIVE_MIN = 60
REVIEW_MIN = 40
ADVISOR_TOP_MIN = 90


def rule_verdict(score: int) -> str:
    if score >= ARCHIVE_MIN:
        return "archive"
    if score >= REVIEW_MIN:
        return "review"
    return "skip"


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
    keyword_points = min(40, hits * 10)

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
    score = min(100, 10 + keyword_points + recency_points + source_points)
    detail = {
        "topics_matched": matched,
        "keyword_hits": hits,
        "days_old": days_old,
        "points": {"base": 10, "keywords": keyword_points,
                   "recency": recency_points, "source": source_points},
    }
    return score, rule_verdict(score), detail


def needs_advisor(score: int) -> bool:
    return REVIEW_MIN <= score < ARCHIVE_MIN or score >= ADVISOR_TOP_MIN
