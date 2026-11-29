# AGENT.md — LitPatrol

- **Track:** T3 Research & Study
- **Pitch:** an autonomous literature patrol that scans arXiv/RSS,
  dedupes, scores, quarantines injected content, archives notes +
  BibTeX, and files a weekly reading brief — unattended. Every run
  reconciles to the item; the audit ledger is hash-chained,
  tamper-evident, and sealable.
- **Stack:** Python 3.10+ standard library only. No dependencies, no
  build step. Entry point: `PYTHONPATH=src python3 -m litpatrol run`.
- **Model:** optional advisor only. No key → pure rules, full loop.
  With a key: OpenAI-compatible chat completions
  (`LITPATROL_LLM_API_KEY` / `LITPATROL_LLM_BASE_URL` /
  `LITPATROL_LLM_MODEL`), consulted only for grey-zone (40–59) and
  top (≥ 90) items, title + abstract only, strict-JSON verdicts.
  The model never decides quarantine, never invents an action, never
  blocks a run.

## Architecture

```
scan.py       arXiv Atom / RSS / fixture Atom / document dirs
dedupe.py     SQLite state: items + watermarks, near-dup detection,
              failure ledger + dead-letter queue, review-queue table
score.py      Layer 1 deterministic scoring (0–100, bands 60/40),
              masked rescoring, security-topic detection
advisor.py    Layer 2 optional model advisor (strict JSON, fallback,
              spotlighting + per-run canary check, demoted power)
quarantine.py deterministic injection screen + broken-data gate,
              itemised structured-data defects
reviewqueue.py the human queue: risk ranking + age term, 20-item
              daily shortlist, deferred lane, audit lane (verdicts
              recorded via the decide subcommand; disagreement
              measured in the brief, never fed back into scoring),
              legacy import
verdicts.py   operator verdict store (verdicts.jsonl at the run
              root) + the audit lane's measured disagreement;
              read by reporting only — never by a decision path
archive.py    notes + BibTeX + index (temp -> validate -> rename)
brief.py      weekly reading brief, rebuilt from the archive, with
              provenance lines, CONFLICTING flags, queue/DLQ status
watchdog.py   intake == archive + skip + quarantine + review
monitor.py    status.json / status.html / human run report
trace.py      append-only JSONL audit trail (input hashes,
              hash-chained lines, chain verification)
runlock.py    single-instance run lock (exit 4 on contention)
cli.py        the run loop, budgets, kill-switch checks, exit codes,
              the redrive, decide, verify-traces and seal subcommands
```

Design note: LitPatrol is an instance of the Dual-LLM pattern
(Willison; Beurer-Kellner et al. 2025) in deterministic form — the
rules engine is the privileged component that acts; the optional
model advisor is the quarantined component that only ever returns a
constrained enum+score verdict and can never cause an archive.

## Tools / permissions

The agent's only effects are local file writes inside its own repo:
`library/` (notes, BibTeX, index, brief), `review.md`,
`quarantine/`, `data/litpatrol.db`, `traces/*.jsonl`, `status.json`,
`status.html`. It makes outbound network calls only to arXiv and the
RSS feeds in `config/watchlist.yaml` (live mode), and optionally to
the configured model endpoint. It never sends email, never posts,
never spends money, never touches anything outside the repo.

## The closed action set (guardrails)

Exactly four actions exist in code (`ACTIONS` in `__init__.py`):
`archive | skip | quarantine | review`. The rule scorer emits three
of them; quarantine is decided deterministically before scoring; the
advisor's verdict is validated against the same set and rejected
otherwise. Per-run budgets: max 25 archived, max 100 items processed,
max 40 new items from any single source. A processing failure counts
as review and retries next run; failures are classified (poison /
schema / transient) and only poison (2 runs) or schema (3 runs)
failures send the item to quarantine as a dead letter — transient
infrastructure failures never do, and retry inside the run first.
A combined ledger also dead-letters an item after 4 runs of
non-transient failures in any mix of classes, so alternating
failure modes cannot dodge both thresholds. At most 2 versions of
one normalised title are archived per run; further versions go to
the review queue ("version cap").
`python3 -m litpatrol redrive` re-queues dead-lettered items.
`python3 -m litpatrol decide --item <ID> --verdict <outcome>` records
the operator's verdict on a queued item into `verdicts.jsonl`; the
audit lane's disagreement is computed from those verdicts and
reported in the brief — measured only, never fed back into scoring.

## Run ledger (watchdog)

Every run ends by asserting
`intake == archived + skipped + quarantined + review`. On mismatch
the run is FAILED and the watermark does not advance. Watermarks
advance only after a reconciled run; a crashed run reprocesses the
same items and dedupe prevents double-archiving.

## Exit codes

0 reconciled success · 2 failed (scan error / watchdog mismatch) ·
3 killed by STOP file · 4 aborted — another run holds the
single-instance lock (nothing is recorded). The `verify-traces`
subcommand exits 2 if any trace file's hash chain or cross-run
link is broken, or if the coverage anti-join finds a trace no
anchor and no successor accounts for (ORPHAN) or bookkeeping
naming a trace that is gone (MISSING); 0 otherwise (legacy
unchained files are reported, not failed). The `seal` subcommand
runs the same checks as a formal closing pass and writes
`traces/SEAL.json`: exit 0 when sealed clean, 2 on any problem.
