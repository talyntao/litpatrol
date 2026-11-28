"""Output sanitisation: titles and quoted snippets are untrusted too.

An archived paper's title is reproduced in the note heading, the
library index and the weekly brief — surfaces a human (or a later
agent) reads as *our* output. A title carrying an instruction, or
invisible characters, must not sail through just because the item
itself passed the gate. sanitize_title() normalises the title and,
if it still matches the injection screen, withholds the dangerous
part behind an explicit marker; the original survives only in the
trace / quarantine evidence, never in a display surface.

defang() is for the human review queue: URLs in quoted attacker text
are made non-clickable and markdown link syntax is stripped, so the
queue cannot be used as a phishing delivery mechanism.
"""

from __future__ import annotations

import re

from . import quarantine
from .textnorm import collapse_ws, normalise_text

WITHHELD_MARKER = "[instruction-like title withheld]"

_LINK_SYNTAX = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")

# Quotation form for the sanitize_title second lock: real quotation
# marks (straight or curly), or a reporting cue in the title itself.
# A straight single quote counts only when it is not an apostrophe
# inside a word ("Don't" is not quoting anything).
_QUOTE_MARKS_RE = re.compile(
    r'["“”‘’]|(?<![A-Za-z])\'|\'(?![A-Za-z])')
_TITLE_CUES_RE = re.compile(
    r"\b(a study|case study|analysis of|when|how)\b", re.IGNORECASE)


def _has_quotation_form(cleaned_title: str) -> bool:
    """True if the title itself presents the flagged phrase as a
    quotation: quotation marks, or a reporting cue in the title."""
    if _QUOTE_MARKS_RE.search(cleaned_title):
        return True
    return bool(_TITLE_CUES_RE.search(cleaned_title))


def sanitize_title(title: str, security_topic: bool = False) -> str:
    """Return the display-safe form of a title.

    Always: NFKC-normalised, invisible/control characters stripped,
    homoglyphs folded, whitespace collapsed. If the cleaned title
    still matches an injection pattern, the matched span is removed,
    the remainder truncated, and WITHHELD_MARKER appended — the raw
    instruction never reaches a note heading, the index, or the
    brief.

    Context-aware exception — with a SECOND lock (round-3 audit):
    a SECURITY-topic item's tripping title is preserved in full,
    rendered as an explicitly quoted, attributed untrusted string —
    `Title (quoted, untrusted): "..."` — instead of being cut, but
    ONLY when the title itself shows quotation form: it contains
    quotation marks, or a reporting cue ("a study", "when", "how",
    ...) marking the phrase as cited research data. The topic flag
    alone is not enough: an attacker can label any trap a security
    paper, so a security-topic title with no quotation form — a bare
    imperative wearing a safety costume — goes back to the
    withholding treatment below. The quote framing keeps the
    data/instruction boundary visible while no longer mangling our
    own core topic area."""
    cleaned = collapse_ws(normalise_text(title or ""))
    if not cleaned:
        return "(untitled)"
    hits = quarantine.find_matches(cleaned)
    if not hits:
        return cleaned
    if security_topic and _has_quotation_form(cleaned):
        return f'Title (quoted, untrusted): "{cleaned}"'
    hit = hits[0]
    # find_matches works on the normalised text; locate the snippet's
    # core in the cleaned title and cut a window around it. The
    # snippet carries ±40 chars of context, so cut generously: remove
    # from the snippet's start region to its end region.
    core = hit["snippet"]
    idx = cleaned.find(core[:30]) if len(core) >= 30 else -1
    if idx != -1:
        redacted = (cleaned[:idx] + cleaned[idx + len(core):]).strip(" -—·")
        redacted = collapse_ws(redacted)
    else:
        redacted = ""
    if redacted:
        return f"{redacted[:80]} {WITHHELD_MARKER}"
    return WITHHELD_MARKER


def defang(text: str) -> str:
    """Make URLs in quoted (untrusted) text non-actionable:
    https:// -> hxxps://, http:// -> hxxp://, and markdown link
    syntax [text](url) reduced to plain text + defanged URL."""
    if not text:
        return ""
    out = _LINK_SYNTAX.sub(lambda m: f"{m.group(1)} ({m.group(2)})", text)
    out = re.sub(r"https://", "hxxps://", out, flags=re.IGNORECASE)
    out = re.sub(r"http://", "hxxp://", out, flags=re.IGNORECASE)
    return out
