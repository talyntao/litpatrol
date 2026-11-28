"""Watchdog reconciliation.

At the end of every run:
    intake == archived + skipped + quarantined + review

If the ledger does not balance, the run is FAILED: the watermark does
not advance, so the next run reprocesses the same items idempotently
(dedupe prevents double-archiving). A run that cannot account for every
item it saw must not pretend it succeeded.
"""

from __future__ import annotations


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
