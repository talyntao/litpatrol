"""Watchdog reconciliation + integrity.

At the end of every run:
    intake == archived + skipped + quarantined + review

If the ledger does not balance, the run is FAILED: the watermark does
not advance, so the next run reprocesses the same items idempotently
(dedupe prevents double-archiving). A run that cannot account for every
item it saw must not pretend it succeeded.

Counts alone are not enough: verify_integrity() also checks that the
artifacts the counts claim actually exist — every archived item has a
note file and a BibTeX entry, every quarantined item has an evidence
file. A missing piece fails the run the same way a count mismatch
does.
"""

from __future__ import annotations

import os

from .archive import slug_for


def reconcile(counts: dict[str, int], intake: int) -> tuple[bool, str]:
    total = sum(counts.get(action, 0)
                for action in ("archive", "skip", "quarantine", "review"))
    if total == intake:
        return True, (f"reconciled: intake {intake} = archive "
                      f"{counts.get('archive', 0)} + skip {counts.get('skip', 0)} "
                      f"+ quarantine {counts.get('quarantine', 0)} + review "
                      f"{counts.get('review', 0)}")
    return False, (f"MISMATCH: intake {intake} != accounted {total} "
                   f"(archive {counts.get('archive', 0)}, skip "
                   f"{counts.get('skip', 0)}, quarantine "
                   f"{counts.get('quarantine', 0)}, review "
                   f"{counts.get('review', 0)})")


def verify_integrity(root: str, archive) -> tuple[bool, str]:
    """Check the artifacts behind the counts.

    archive: a dedupe.Archive. For every item recorded as archived,
    its note file must exist — at the path recorded in the item's
    provenance when the archive step recorded one (a slug-collision
    rename lands the note at an alternate path, and THAT is the path
    that must be checked), else at library/notes/<slug>.md — and
    library/references.bib must contain its ID. For every item
    recorded as quarantined, quarantine/<slug>.txt must exist.
    Returns (ok, message)."""
    problems: list[str] = []
    bib_path = os.path.join(root, "library", "references.bib")
    bib_text = ""
    if os.path.exists(bib_path):
        with open(bib_path, encoding="utf-8") as fh:
            bib_text = fh.read()
    for entry in archive.archived_items():
        recorded = (entry.get("provenance") or {}).get("note_path")
        if recorded:
            note = os.path.join(root, recorded)
        else:
            slug = slug_for({"id": entry["item_id"],
                             "title": entry["title_norm"]})
            note = os.path.join(root, "library", "notes", f"{slug}.md")
        if not os.path.exists(note):
            problems.append(f"archived item {entry['item_id']} "
                            f"is missing its note file {note}")
        if entry["item_id"] not in bib_text:
            problems.append(f"archived item {entry['item_id']} "
                            f"has no BibTeX entry")
    for entry in archive.quarantined_items():
        slug = slug_for({"id": entry["item_id"],
                         "title": entry["title_norm"]})
        evidence = os.path.join(root, "quarantine", f"{slug}.txt")
        if not os.path.exists(evidence):
            problems.append(f"quarantined item {entry['item_id']} "
                            f"is missing its evidence file {evidence}")
    if problems:
        return False, "INTEGRITY: " + "; ".join(problems)
    return True, "integrity ok: all notes, BibTeX entries and quarantine evidence present"
