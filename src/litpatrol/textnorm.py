"""Text normalisation for screening and display.

Attackers hide instructions from pattern matching with zero-width
characters, Unicode lookalikes (homoglyphs) and compatibility forms.
Before any text is screened — or a title is displayed — it goes
through here: NFKC normalisation, format/control characters removed,
common homoglyphs folded to their Latin lookalikes, whitespace
collapsed (for display) or preserved (for screening).

This is normalisation, not understanding: it raises the cost of
hiding, it does not make hidden text impossible. The closed action
set remains the real guardrail.
"""

from __future__ import annotations

import re
import unicodedata

# Cyrillic / Greek / misc lookalikes that render like Latin letters.
_HOMOGLYPHS = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "к": "k", "м": "m",
    "н": "h", "т": "t", "в": "b", "г": "r", "д": "d", "з": "3",
    "л": "l", "п": "n", "ф": "o", "ц": "u", "ч": "4", "ш": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y",
    "З": "3", "Д": "D", "Л": "L", "П": "N",
    # Greek
    "α": "a", "β": "B", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "χ": "x", "Α": "A", "Β": "B",
    "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Χ": "X", "Ζ": "Z",
    # Misc
    "ı": "i", "ʟ": "l", "ո": "n", "ս": "u",
}

_HOMOGLYPH_TABLE = {ord(k): v for k, v in _HOMOGLYPHS.items()}


def strip_invisible(text: str) -> str:
    """Remove Unicode format characters (category Cf — zero-width
    spaces/joiners, BOM, soft hyphen, word joiner) and control
    characters (Cc) except newline/tab."""
    out = []
    for ch in text or "":
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc" and ch not in ("\n", "\t"):
            continue
        out.append(ch)
    return "".join(out)


def normalise_text(text: str) -> str:
    """NFKC + invisible-strip + homoglyph fold. Newlines preserved."""
    text = unicodedata.normalize("NFKC", text or "")
    text = strip_invisible(text)
    return text.translate(_HOMOGLYPH_TABLE)


def collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()
