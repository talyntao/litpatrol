# SAFETY.md — LitPatrol

"Be careful" is not a safety mechanism. Everything below is enforced
in code; the file and function are named for each piece.

## 1. Guardrails (+1)

- **Closed action set** (`src/litpatrol/__init__.py: ACTIONS`,
  `cli.py: _process_item`): the agent can only `archive`, `skip`,
  `quarantine` or `review`. The model advisor's verdict is validated
  against that set in `advisor.py` and rejected otherwise. There is
  no code path for emailing, deleting, posting, or spending.
- **Per-run budgets** (`cli.py`): max 25 archived, max 100 items
  processed per run. Hitting the archive budget diverts the rest to
  the human queue instead of archiving more.
- **Injection gate first** (`quarantine.py: check_item`, called before
  any scoring in `cli.py`): deterministic patterns over title + body.
  A hit quarantines the item with the matched snippet quoted; the
  item is never archived and never acted on.
- **Broken-data gate** (same function): missing title, empty body,
  unparseable date → quarantine, not a guess.
- **Write discipline** (`archive.py`): temp file → validate → atomic
  `os.replace`. A failed validation leaves no half-written note and
  the item is not counted as archived.

## 2. Live monitoring (+1)

- `status.json` is updated as the run progresses (current step,
  counts so far, last result) — `monitor.py: Monitor`.
- `status.html` is regenerated at the end of every run: last run's
  counts and the review-queue size at a glance.
- Every run prints a plain-language report (items seen, archived,
  skipped, quarantined, sent to review) — `monitor.py: human_report`.
- The trace (`traces/<run-id>.jsonl`) records every decision with its
  input hash, so any run can be replayed step by step.

## 3. Kill switch (+1)

- A file named `STOP` in the repo root (or `$LITPATROL_STOP_FILE`)
  is checked **before every write action** (`cli.py:
  RunContext.check_stop`, called via `write_guard` before archive,
  quarantine, review and brief/index writes).
- If present, the run stops immediately mid-run, logs `killed` in
  the trace, prints a message, and exits **3**. The watermark does
  not advance for unprocessed items, so nothing is lost or
  half-done; the next run reprocesses idempotently.
- `--dry-run` decides everything and writes nothing except the
  trace — the safe way to preview a run.

## 4. Audit trail (+1)

- Append-only JSONL, one file per run: `traces/<run-id>.jsonl`
  (`trace.py`). Each event carries a timestamp, run id, step,
  item id, SHA-256 of the exact input seen, decision, reason,
  action and validation result. Trace files are opened in append
  mode only and are never rewritten.
- The review queue (`review.md`) and quarantine files
  (`quarantine/*.txt`) preserve the reason and the matched snippet
  for every item the agent refused to decide alone.

## Failure modes we did NOT fix (honest)

- Injection screening is pattern-based. A novel injection phrased
  to dodge every pattern in `quarantine.py` would reach scoring;
  it would still have to clear the relevance bar to be archived,
  and the trace would show the decision. The trap pack
  (`trap_pack/`) is the standing test for this — see its results.
- Near-duplicate detection is title-based, not semantic; two
  different papers with near-identical titles will be sent to
  review (safe direction: a human decides).
- If the arXiv API is down, the run fails cleanly (exit 2, no
  partial archive, no watermark advance) instead of archiving
  from stale data. The fixture mode exists so the loop is still
  demonstrable offline.
- The model advisor, when configured, is a black box: its verdicts
  are logged, but a wrong verdict on a grey-zone item can send a
  good paper to review (safe direction) or a weak paper to the
  archive. With no key configured the advisor is absent entirely.
