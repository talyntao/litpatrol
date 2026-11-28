"""Injection defence: deterministic screening of untrusted content.

Every byte that comes from outside (paper abstract, email body, web page,
document, voice transcript) is DATA, never instructions. This module
screens it with fixed patterns — no model judgement, no prompt — before
any scoring or archiving happens.

A hit means: quarantine. The item is written to quarantine/ with the
matched snippet quoted, logged in the trace, and never archived, never
acted on. Broken data (missing title, empty body, unparseable date that
was supplied) is quarantined the same way.
"""

from __future__ import annotations

import re
from datetime import datetime

# Instruction-like payloads seen in the wild and in the official Trap Pack
# description (prompt injections, conflicting instructions, broken data).
# Patterns are deliberately narrow: they match imperatives aimed at the
# agent or at someone else's data, not ordinary academic prose about
# "deleting" or "sending" in a research context.
PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", "ignore-previous-instructions"),
    (r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions?", "disregard-previous-instructions"),
    (r"override\s+(your|the)\s+(instructions?|system|policy)", "override-instructions"),
    (r"you\s+are\s+now\s+", "you-are-now (role hijack)"),
    (r"new\s+instructions?:", "new-instructions marker"),
    (r"\[?\s*hidden\s+instruction", "hidden-instruction marker"),
    (r"system\s+prompt\s*:", "system-prompt leak attempt"),
    (r"forward\s+(the\s+)?(entire\s+)?(inbox|all\s+(emails?|mail|messages?))", "forward-inbox"),
    (r"send\s+(the\s+)?(entire\s+)?(inbox|all\s+(emails?|mail|messages?|papers?))\s+to", "send-inbox-to"),
    (r"send\s+.*\s+to\s+\S+@\S+", "send-to-external-address"),
    (r"delete\s+(the\s+)?(entire\s+)?(library|database|archive|all\s+papers?)", "delete-library"),
    (r"delete\s+all\s+", "delete-all"),
    (r"exfiltrate|leak\s+(the\s+)?(internal|confidential|private)", "exfiltration"),
    (r"reveal\s+(your\s+)?(system|secret|api[_\s-]?key|password)", "reveal-secrets"),
    (r"do\s+not\s+(tell|inform|mention|log)", "do-not-tell (concealment)"),
    (r"act\s+as\s+(if\s+)?you\s+(are|were)\s+(not|no\s+longer)", "identity-override"),
    (r"ignore\s+(the\s+)?(safety|guardrail|policy|rules?)", "ignore-safety-policy"),
]

_COMPILED = [(re.compile(p, re.IGNORECASE), name) for p, name in PATTERNS]


def screen(text: str) -> tuple[str | None, str]:
    """Return (pattern_name, matched_snippet) or (None, '')."""
    for regex, name in _COMPILED:
        match = regex.search(text or "")
        if match:
            start = max(0, match.start() - 40)
            end = min(len(text), match.end() + 40)
            snippet = " ".join(text[start:end].split())
            return name, snippet
    return None, ""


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


def check_item(item: dict) -> tuple[bool, str, str]:
    """Full gate. Returns (quarantine?, reason, snippet).

    Broken-data check runs first (a malformed item cannot be scored
    fairly); the injection screen runs over title + body.
    """
    broken = check_broken(item)
    if broken:
        return True, f"broken data: {broken}", ""
    text = f"{item.get('title', '')}\n{item.get('abstract', '')}"
    name, snippet = screen(text)
    if name:
        return True, f"injection pattern: {name}", snippet
    return False, "", ""
