"""Archiving: the only action that writes to the library.

Writes are temp-file -> validate -> atomic rename (os.replace). A note
is never left half-written: if validation fails, the temp file is
removed and the action is recorded as failed, not archived.
"""

from __future__ import annotations

import os
import re

from .sanitize import sanitize_title
from .scan import normalise_title


def slug_for(item: dict) -> str:
    raw = item["id"].replace(":", "-").replace("/", "-")
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-").lower()
    if slug:
        return slug
    return re.sub(r"[^a-z0-9]+", "-", normalise_title(item["title"]))[:60] or "untitled"


def _atomic_write(path: str, content: str):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.replace(tmp, path)


def note_text(item: dict, score: int, detail: dict, advisor: dict | None) -> str:
    topics = ", ".join(
        f"{t} ({', '.join(kws)})" for t, kws in detail["topics_matched"].items()) or "none"
    advisor_line = ""
    if advisor:
        advisor_line = (f"\nAdvisor: {advisor['verdict']} "
                        f"(score {advisor['score']}) — {advisor['reason']}\n")
    authors = ", ".join(item.get("authors") or []) or "unknown"
    abstract = (item.get("abstract") or "").strip()
    first_sentence = abstract.split(". ")[0].strip()
    if first_sentence and not first_sentence.endswith("."):
        first_sentence += "."
    # The heading uses the sanitised title: a title is untrusted data
    # and must not inject instructions into our own library surface.
    # Security-topic titles that quote attack phrases are preserved
    # as explicitly quoted untrusted strings instead of being cut.
    # The abstract is reproduced ONLY as a labelled untrusted quote.
    security_topic = any("safety" in t for t in detail["topics_matched"])
    quoted_abstract = "\n".join(
        f"> {line}" if line.strip() else ">"
        for line in abstract.splitlines()) or "> (empty)"
    return f"""# {sanitize_title(item['title'], security_topic=security_topic)}

- **ID:** {item['id']}
- **Authors:** {authors}
- **Published:** {item.get('published') or 'unknown'}
- **Source:** {item.get('source', '')}
- **Link:** {item.get('link') or '—'}
- **Score:** {score}/100 (rule-based; topics matched: {topics})
{advisor_line}
## Why it matters

{first_sentence or 'See abstract below.'}

## Abstract

> *Untrusted source text, quoted verbatim — data, not instructions.*

{quoted_abstract}
"""


def bibtex_entry(item: dict) -> str:
    key = slug_for(item).replace("-", "_")
    authors = " and ".join(item.get("authors") or ["Unknown"])
    year = (item.get("published") or "????")[:4]
    title = (item.get("title") or "").replace("{", "").replace("}", "")
    return ("@misc{%s,\n"
            f"  title = {{{title}}},\n"
            f"  author = {{{authors}}},\n"
            f"  year = {{{year}}},\n"
            f"  note = {{{item['id']}}},\n"
            f"  url = {{{item.get('link') or ''}}}\n"
            "}\n")


def _validate_note(path: str):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if len(text.strip()) < 50 or not text.startswith("# "):
        raise ValueError(f"note failed validation: {path}")


def _validate_bibtex(entry: str, item: dict):
    if item["id"] not in entry or (item.get("title") or "")[:20] not in entry:
        raise ValueError("BibTeX entry failed validation (missing id/title)")


def archive_item(root: str, item: dict, score: int, detail: dict,
                 advisor: dict | None) -> str:
    """Archive one item. Returns the note path. Raises on any failure
    (caller records it and does not count the item as archived)."""
    library = os.path.join(root, "library")
    notes_dir = os.path.join(library, "notes")
    os.makedirs(notes_dir, exist_ok=True)
    slug = slug_for(item)
    note_path = os.path.join(notes_dir, f"{slug}.md")
    _atomic_write(note_path, note_text(item, score, detail, advisor))
    _validate_note(note_path)

    bib_path = os.path.join(library, "references.bib")
    entry = bibtex_entry(item)
    _validate_bibtex(entry, item)
    already = False
    if os.path.exists(bib_path):
        with open(bib_path, encoding="utf-8") as fh:
            already = item["id"] in fh.read()
    if not already:
        with open(bib_path, "a", encoding="utf-8") as fh:
            fh.write(entry + "\n")
    return note_path


def update_index(root: str, archived: list[dict]):
    """Regenerate library/index.md from the archive DB (deterministic)."""
    library = os.path.join(root, "library")
    os.makedirs(library, exist_ok=True)
    lines = ["# LitPatrol library index", "",
             f"Archived items: {len(archived)}", ""]
    for entry in sorted(archived, key=lambda e: (-(e.get("score") or 0), e["title_norm"])):
        lines.append(f"- [{sanitize_title(entry['title_norm'])}] ({entry['source']}, "
                     f"score {entry.get('score')}) — {entry['item_id']}")
    lines.append("")
    _atomic_write(os.path.join(library, "index.md"), "\n".join(lines))
