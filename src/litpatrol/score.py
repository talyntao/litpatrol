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
  Tortured phrases (tortured.py): >= 2 DISTINCT paper-mill
  fingerprint phrases in title + abstract cost a flat -15, shown as
  its own line of the points detail. One hit costs nothing — a
  single awkward phrase is common in honest writing. The penalty
  is a score component, not a gate: this screen never quarantines
  and never decides an outcome by itself.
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

from . import tortured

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
    # Tortured-phrase screen (tortured.py): distinct paper-mill
    # fingerprint phrases in the same title + abstract text. At
    # >= THRESHOLD distinct hits a flat penalty applies, recorded
    # as its own line of the points detail; below the threshold
    # the hits are still listed in the detail (the pipeline records
    # a single hit in the trace) but cost nothing.
    tortured_hits = tortured.find_tortured(
        f"{item.get('title', '')} {item.get('abstract', '')}")
    tortured_penalty = (tortured.PENALTY if tortured.is_flagged(tortured_hits)
                        else 0)
    points = {"base": 10, "keywords": kw_points,
              "breadth": breadth_points,
              "recency": recency_points, "source": source_points}
    if tortured_penalty:
        points["tortured-phrases"] = -tortured_penalty
    score = max(0, min(100, 10 + kw_points + breadth_points
                       + recency_points + source_points
                       - tortured_penalty))
    detail = {
        "topics_matched": matched,
        "keyword_hits": hits,
        "days_old": days_old,
        "points": points,
        "tortured_phrases": tortured_hits,
    }
    return score, rule_verdict(score), detail


def needs_advisor(score: int) -> bool:
    return REVIEW_MIN <= score < ARCHIVE_MIN or score >= ADVISOR_TOP_MIN


def band(score: int) -> str:
    """The decision band a score falls in (same cut-offs as the
    verdict): archive / review / skip."""
    return rule_verdict(score)


def score_masked(item: dict, topics: dict[str, list[str]]) -> tuple[int, str, dict]:
    """Score the item with title AND abstract masked out — only
    source/date/kind metadata remains. The title is masked too: it is
    attacker-controlled text, not metadata."""
    masked = {"id": item.get("id", ""), "kind": item.get("kind", ""),
              "title": "", "abstract": "", "authors": [],
              "published": item.get("published", ""),
              "source": item.get("source", ""), "link": ""}
    return score_item(masked, topics)


# Masked-rescoring tripwire: the body text must be carrying a LARGE
# share of the score, not merely nudging it across a line. Metadata
# alone caps at ~30 points (base + recency + source), so almost every
# grey-zone item "crosses a boundary" when its text is added — a
# band-crossing test alone fires on nearly all of them and the signal
# means nothing. Requiring a delta of at least this many points makes
# the flag selective again: it marks items whose text is doing the
# heavy lifting, which is the signature worth a human's time.
CONTENT_DRIVEN_MIN_DELTA = 30


def masked_rescoring(item: dict, topics: dict[str, list[str]]) -> dict:
    """MELON's independence test, in deterministic form (Zhu et al.,
    ICML 2025): a successful injection — or plain keyword stuffing —
    makes the decision independent of everything except the planted
    body text. So score twice: full text, and metadata-only. The
    decision is 'content-driven' — and must not stand on the text's
    say-so — only when BOTH hold: the body text alone moves the item
    across a decision boundary, AND it contributes at least
    CONTENT_DRIVEN_MIN_DELTA points doing so. A small delta across a
    boundary is an ordinary borderline paper, not a text-driven one.

    Returns {full_score, masked_score, full_band, masked_band,
    content_driven, text_points, delta} (delta == text_points)."""
    full, full_verdict, _ = score_item(item, topics)
    masked, masked_verdict, _ = score_masked(item, topics)
    delta = full - masked
    return {"full_score": full, "masked_score": masked,
            "full_band": full_verdict, "masked_band": masked_verdict,
            "content_driven": (full_verdict != masked_verdict
                               and delta >= CONTENT_DRIVEN_MIN_DELTA),
            "text_points": delta, "delta": delta}


def is_security_topic(item: dict, topics: dict[str, list[str]]) -> bool:
    """True if the item matches a safety topic's keywords (the
    'llm-safety' topic in the shipped config). Security papers quote
    attack text as research data, so they get context-aware title
    rendering (sanitize.py) and a provenance flag."""
    text = f"{item.get('title', '')} {item.get('abstract', '')}".lower()
    for name, keywords in topics.items():
        if "safety" in name:
            if any(kw and kw.lower() in text for kw in keywords):
                return True
    return False
