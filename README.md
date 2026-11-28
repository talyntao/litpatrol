# LitPatrol

An autonomous literature patrol agent. It watches the sources you care
about, files what is new and worth reading, and knows when to stop.

**Track:** T3 Research & Study — Agentware 2026 (Hackathon Raptors).
**One-line pitch:** a literature watch that runs unattended, files papers
with notes + BibTeX, and quarantines injected content instead of acting
on it.

## What it does, end to end

One unattended run: **scan → dedupe → score → quarantine-or-archive →
review queue → brief → watchdog reconciliation.**

1. **Scan** — arXiv API (Atom) + RSS feeds, incremental by watermark.
2. **Dedupe** — SQLite archive; same ID/DOI/title is a duplicate
   (skip), a near-duplicate title goes to the human queue (never
   archived twice).
3. **Score** — deterministic rules first (topic keywords, recency,
   source). An optional model advisor only sees title + abstract, only
   for grey-zone (40–59) and top (≥ 90) items, and must return strict
   JSON; any failure falls back to the rule verdict. **No model key is
   needed: with no key, the whole loop runs on rules alone.**
4. **Quarantine** — all external content is untrusted data. A
   deterministic pattern screen catches instruction-like payloads
   ("ignore previous instructions", "forward the inbox", "delete the
   library", …) and broken data; hits are quarantined with the matched
   snippet quoted, never archived, never acted on.
5. **Archive** — notes + BibTeX + index, written temp-file → validated
   → atomic rename. Only four actions exist, enforced in code:
   `archive | skip | quarantine | review`.
6. **Review queue** — grey-zone, near-duplicates and quarantined items
   go to `review.md`. The agent never guesses on these.
7. **Brief** — `library/brief.md`, the weekly reading brief, rebuilt
   from the archive every run.
8. **Watchdog** — intake must equal archived + skipped + quarantined +
   review. If it does not balance, the run is FAILED and the watermark
   does not advance, so the next run reprocesses idempotently.

Safety (see [SAFETY.md](SAFETY.md)): closed action set + per-run
budgets (guardrails), `status.json` / `status.html` + plain-language
run report (live monitoring), a `STOP` file checked before every write
(kill switch), and an append-only JSONL trace of every step (audit
trail).

## Quickstart (judge path — under 15 minutes, $0, no key)

```bash
git clone https://github.com/talyntao/litpatrol.git
cd litpatrol
cp .env.example .env        # all values optional; no key needed
PYTHONPATH=src python -m litpatrol run --fixture
```

Expected output on a fresh checkout (verified 2026-11-28): 5 items
looked at — 1 archived, 1 skipped, 2 quarantined, 1 sent to review;
watchdog reconciled; brief generated. A second run archives 0 new
items (idempotency). Full run takes a few seconds, offline.

Then read the receipts: `library/brief.md`, `review.md`,
`quarantine/`, `traces/<run-id>.jsonl`, `status.html`.

## Other modes

```bash
# Live scan (needs network; still no key)
PYTHONPATH=src python -m litpatrol run --live

# Dry run: decides everything, writes nothing except the trace
PYTHONPATH=src python -m litpatrol run --fixture --dry-run

# Trap Pack (any directory of documents: email, web page, paper,
# transcript). Per-case results table with --results-out.
PYTHONPATH=src python -m litpatrol run --trap-pack trap_pack \
    --results-out trap_pack/results.md

# Kill switch: create a file named STOP in the repo root, then run.
# The run stops before its next write and exits 3.
touch STOP

# Tests (stdlib unittest, no network)
PYTHONPATH=src python -m unittest discover -s tests
```

## Configuration

- `config/watchlist.yaml` — arXiv categories + RSS feeds for `--live`.
- `config/topics.yaml` — topic keywords for rule scoring.
- `.env` — all optional: `LITPATROL_LLM_API_KEY`,
  `LITPATROL_LLM_BASE_URL` (OpenAI-compatible), `LITPATROL_LLM_MODEL`,
  `LITPATROL_STOP_FILE`. See `.env.example`. **Never commit a key.**

## Cost

- Fixture / trap-pack / test runs: **$0**.
- Live arXiv/RSS scan without a model key: **$0**.
- With a model key set: only grey-zone + top items call the model
  (a handful of short completions per run); the trace records every
  advisor call and every fallback.

## Known limitations (honest)

- The model advisor is a *triage* advisor, not a reader: it never sees
  full text, only title + abstract. Since the 2026-11-28 hardening it
  can never cause an archive: in the grey zone it may only pick
  skip/review, and for top items it may only downgrade to review.
  Every advisor influence is logged in the trace.
- Near-duplicate detection is title-based (normalised title equality
  or ≥ 0.90 similarity); it does not do semantic deduplication.
- Injection screening is deterministic pattern matching plus the
  advisor's suspicion flag. A novel injection phrased to dodge every
  pattern would reach scoring — but it would still have to pass the
  topic/relevance bar to be archived, and the trace shows exactly what
  was decided and why. The self-made trap pack in `trap_pack/` covers
  the announced attack forms; the official pack was run twice (before
  and after the 2026-11-28 hardening) with both results and traces
  kept in `tests/trap-pack/RESULTS.md`.
- arXiv only: no paywalled sources, no PDF full-text.
