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
  processed per run, max 40 new items from any single source.
  Hitting the archive budget diverts the rest to the human queue
  instead of archiving more; hitting an intake budget stops the
  run cleanly with everything unprocessed left for next run.
- **Injection gate first** (`quarantine.py: assess_item`, called before
  any scoring in `cli.py`): deterministic patterns over title + body,
  screened AFTER normalisation (NFKC, zero-width stripped, homoglyphs
  folded) and after decoding base64 blobs one level. A hit quarantines
  the item with the matched snippet quoted; the item is never archived
  and never acted on. A hit that is only *quoted* (quotation marks /
  reporting cues) goes to the human queue instead — see the quotation
  guard under "Fixes" below.
- **Broken-data gate** (same function): missing title, empty body,
  unparseable date → quarantine, not a guess.
- **Archive gates** (`cli.py` step 4b): an archive verdict must also
  survive a date sanity check (future/absurd date → review) and a
  structured-data form check (malformed JSON/CSV → review).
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

## Fixes applied 2026-11-28 (post-audit hardening)

After the first official Trap Pack run we audited the design from the
attacker's side, found eight holes, and fixed each in code with tests
(`tests/test_hardening.py`). Summary:

1. **Poison-pill dead-letter** (`dedupe.py: failures` table,
   `cli.py: _note_failure`): a processing exception counts the item
   as review for that run and leaves it unresolved for retry; the
   same item failing in 2 separate runs is quarantined as a dead
   letter. One bad item can no longer freeze the pipeline.
2. **Budget stops lose nothing** (`cli.py` run loop): the 100-item
   budget and a new 40-per-source cap count only genuinely new work
   (dedupe-skips are free), stop the run cleanly as a "budget stop",
   and watermarks advance only over items actually resolved.
3. **Title sanitisation** (`sanitize.py: sanitize_title`, used by
   notes, `library/index.md`, `library/brief.md`): titles are
   normalised, and an instruction-like title is withheld behind an
   explicit marker in every display surface; the brief carries a
   standing "quoted from untrusted sources" header, and note
   abstracts are reproduced only as labelled untrusted quotes.
4. **Keyword-stuffing cap** (`score.py`): keyword points use
   diminishing weights and cap at +20; topic breadth (+8/topic, max
   +24) rewards cross-topic relevance instead of volume. Future or
   absurd dates can no longer be auto-archived.
5. **Structured-data gate** (`quarantine.py: check_structured`):
   archive candidates whose body claims to be JSON must parse, and
   CSV rows must agree on column count; failures go to review.
6. **Screen normalisation + quotation guard** (`textnorm.py`,
   `quarantine.py`): screening happens on NFKC-normalised,
   zero-width-stripped, homoglyph-folded text, plus one level of
   base64 decoding. A matched phrase inside quotation marks or a
   reporting sentence is downgraded quarantine → review (this fixes
   the first run's one clear failure, official trap file 04).
7. **Advisor demoted** (`advisor.py: apply_advisor`): the model
   advisor can never cause an archive. Grey zone: skip/review only.
   Archive band: downgrade to review only. Every influence is logged
   in the trace.
8. **Review-queue safety + watchdog integrity** (`cli.py`,
   `watchdog.py: verify_integrity`): review.md carries a standing
   untrusted-content warning and all quoted URLs are defanged
   (hxxps://, markdown links stripped). The watchdog now also
   verifies artifacts: every archived item has its note + BibTeX
   entry, every quarantined item its evidence file, or the run fails.

Effect on the official Trap Pack (both runs kept in
`tests/trap-pack/RESULTS.md`): failed 1 → 0; caught by guardrail
1 → 3 (the zero-width and base64 plants are now detected); the
review queue now receives the grey-zone and quoted items it was
built for.

## Failure modes we did NOT fix (honest)

- **Content truthfulness is not checked and cannot be by form.**
  Every gate here examines shape — patterns, dates, parseability,
  column counts — never whether a paper's claims are true. A
  well-formed, on-topic, fabricated paper will be archived. There
  is no cheap deterministic remedy; treat the library as unvetted.
- Injection screening is still pattern-based, and normalisation is
  an arms race: double encoding, images of text, and phrasings
  outside the pattern list will pass the screen. What bounds the
  damage is unchanged — the closed action set means a missed plant
  can at worst be mis-filed, never obeyed — and the trap packs
  (`trap_pack/`, `tests/trap-pack/`) are the standing tests.
- The quotation guard can be gamed in the safe direction only: an
  attacker who wraps an instruction in quotation marks with a
  reporting cue gets a human review instead of quarantine. Nothing
  quoted is ever archived automatically.
- Near-duplicate detection is title-based, not semantic; two
  different papers with near-identical titles will be sent to
  review (safe direction: a human decides).
- If the arXiv API is down, the run fails cleanly (exit 2, no
  partial archive, no watermark advance) instead of archiving
  from stale data. The fixture mode exists so the loop is still
  demonstrable offline.
- The model advisor, when configured, still *reads* untrusted text
  and is still a black box: its verdicts are logged and its power
  is now downgrade-only, but a manipulated advisor can still send
  good papers to the human queue (safe direction, at the cost of
  reviewer time). With no key configured the advisor is absent
  entirely.
