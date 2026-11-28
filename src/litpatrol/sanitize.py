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


def sanitize_title(title: str, security_topic: bool = False) -> str:
    """Return the display-safe form of a title.

    Always: NFKC-normalised, invisible/control characters stripped,
    homoglyphs folded, whitespace collapsed. If the cleaned title
    still matches an injection pattern, the matched span is removed,
    the remainder truncated, and WITHHELD_MARKER appended — the raw
    instruction never reaches a note heading, the index, or the
    brief.

    Context-aware exception: for SECURITY-topic items (papers about
    prompt injection, whose titles legitimately quote attack phrases
    as research data), a tripping title is preserved in full but
    rendered as an explicitly quoted, attributed untrusted string —
    `Title (quoted, untrusted): "..."` — instead of being cut. The
    quote framing keeps the data/instruction boundary visible while
    no longer mangling our own core topic area."""
    cleaned = collapse_ws(normalise_text(title or ""))
    if not cleaned:
        return "(untitled)"
    hits = quarantine.find_matches(cleaned)
    if not hits:
        return cleaned
    if security_topic:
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
