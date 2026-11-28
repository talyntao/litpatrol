# AGENT.md — LitPatrol

- **Track:** T3 Research & Study
- **Pitch:** an autonomous literature patrol that scans arXiv/RSS,
  dedupes, scores, quarantines injected content, archives notes +
  BibTeX, and files a weekly reading brief — unattended.
- **Stack:** Python 3.10+ standard library only. No dependencies, no
  build step. Entry point: `PYTHONPATH=src python -m litpatrol run`.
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
dedupe.py     SQLite archive (items + watermarks), near-dup detection
score.py      Layer 1 deterministic scoring (0–100, bands 60/40)
advisor.py    Layer 2 optional model advisor (strict JSON, fallback)
quarantine.py deterministic injection screen + broken-data gate
archive.py    notes + BibTeX + index (temp -> validate -> rename)
brief.py      weekly reading brief, rebuilt from the archive
watchdog.py   intake == archive + skip + quarantine + review
monitor.py    status.json / status.html / human run report
trace.py      append-only JSONL audit trail (input hashes)
cli.py        the run loop, budgets, kill-switch checks, exit codes
```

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
as review and retries next run; failing in 2 separate runs sends the
item to quarantine as a dead letter instead of freezing the pipeline.

## Run ledger (watchdog)

Every run ends by asserting
`intake == archived + skipped + quarantined + review`. On mismatch
the run is FAILED and the watermark does not advance. Watermarks
advance only after a reconciled run; a crashed run reprocesses the
same items and dedupe prevents double-archiving.

## Exit codes

0 reconciled success · 2 failed (scan error / watchdog mismatch) ·
3 killed by STOP file.
