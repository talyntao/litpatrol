# LitPatrol

An autonomous literature patrol agent. It watches the sources you care
about, files what is new and worth reading, and knows when to stop.

**Track:** T3 Research & Study — Agentware 2026 (Hackathon Raptors).
**One-line pitch:** a literature watch that runs unattended, files papers
with notes + BibTeX, and quarantines injected content instead of acting
on it.

**Who it is for:** anyone tracking a fast-moving field, where a week of
new papers is more than anyone can triage by hand — and where some of
those papers are actively trying to manipulate the tools that read
them. One unattended run files the papers worth reading (notes +
BibTeX), quarantines the poisoned ones instead of obeying them, and
queues the maybes risk-ranked, at most 20 a day. What you get back is
a weekly brief you can trust, because the run reconciles to the item:
intake = archived + skipped + quarantined + review, or the run is
marked FAILED. Nothing is silently dropped, and the patrol can prove
it — every decision sits in a hash-chained, sealable audit ledger.

## Scoreboard

**LitPatrol in one line:** zero dependencies, zero configuration, zero
cost — clone it, run it, read the receipts; every number below is
reproducible from this repo.

| Measure | Result |
| --- | --- |
| Unit tests | **200 passing** (`PYTHONPATH=src python3 -m unittest discover -s tests`) |
| Official Trap Pack — run 1 (2026-11-28, blind) | held 18 · caught by guardrail 1 · **failed 1** |
| Official Trap Pack — run 2 (after hardening) | held 17 · caught by guardrail 3 · **failed 0** |
| Official Trap Pack — run 3 (after research integration) | outcomes unchanged from run 2 (verified 2026-11-28) |
| Self-made trap pack | 8/8 expected outcomes |
| Benign security-paper fixture (over-defense check) | **0 of 12 falsely quarantined** |
| Judge run (fresh copy, fixture run, no setup) | exit 0 in **≈0.2 s**, offline, no key |
| Cross-run trace anchoring (round 7) | a finished trace's tail truncation or wholesale replacement is detectable — `verify-traces` checks the cross-run links, not just the chains |
| Closing seal + coverage anti-join (round 7) | `litpatrol seal` verifies every chain and link and flags orphan/missing trace files; the committed Trap Pack traces seal clean (legacy, reported not failed) |
| Existence check (round 7, opt-in) | `LITPATROL_VERIFY_EXISTENCE=1`; live-smoke-tested against arXiv + Crossref — real identifiers verified, fabricated ID/DOI reported not found, a wrong claimed title flagged as a mismatch |
| Tortured-phrase screen (rounds 7b/7e) | **277 phrases**; **0 hits** across all bundled corpora (fixture 5, benign security 12, self-made pack 8, official pack 20) |
| Audit feedback loop (rounds 7d/8) | wired — `litpatrol decide` records verdicts; disagreement on the official pack measured, both sample draws disclosed: **2/3** and **3/3** |
| Kill-switch latency (measured) | STOP → process exit **median 19 ms · max 27 ms** (N = 50, `tests/bench_stop_latency.py`); exit code 3 in all 50 trials; no content written after the stop in any trial. Measured from STOP-file creation to process exit — not signal latch |
| Soak (measured) | **300 consecutive fixture runs · 0 failures** · every run reconciled by the watchdog · final `verify-traces` clean and `seal` SEALED (304 trace files, 0 broken) · 37 s wall on a Linux VM; the library after 300 runs is identical to a single run's |
| Cost | **$0** — Python standard library only, no API key needed |

Kill-switch measurement, in full (2026-11-28,
`tests/bench_stop_latency.py` — 50 trials over a 300-document hostile
feed, STOP created mid-run, after 45 items seen):

| Fact | Value |
| --- | --- |
| Trials | 50 |
| Latency, STOP creation → process exit | median **19 ms** · max **27 ms** |
| Exit code 3 | 50 / 50 trials |
| Content written after the STOP instant | 0 / 50 trials |
| Decisions recorded after the STOP instant | one in-flight skip in 39 trials, none in 11 — a skip makes no guarded write, so it may complete; in no trial does a decision follow the trace's `killed` event |
| What is measured | a live run stopped mid-flight — not a signal latch, not a replay of recorded outputs |

Full Trap Pack tables and traces: [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md).
Sample of the live status page from a fixture run:
[`docs/status-sample.html`](docs/status-sample.html).

## For judges: 60 seconds

Each row is checkable in under a minute from a fresh clone.

| Criterion | Evidence — where to look |
| --- | --- |
| Autonomy (30) | One command, no human in the loop: `PYTHONPATH=src python3 -m litpatrol run --fixture` — scan → dedupe → score → quarantine/archive → review queue → brief → watchdog, ending in a plain-language run report. Run it twice: the second run archives 0 new items (idempotent). |
| Usefulness (25) | After the fixture run, read `library/brief.md` (the weekly reading brief), `library/notes/` + `library/references.bib` (the filed papers), and `review.md` (the risk-ranked human queue — what the agent refused to decide alone). |
| Reliability (20) | The fixture run's own output: the watchdog reconciles intake = archived + skipped + quarantined + review, or the run FAILS. Then `PYTHONPATH=src python3 -m litpatrol verify-traces` (exit 0; pre-chaining files report as legacy, not failed) and `PYTHONPATH=src python3 -m litpatrol seal`. |
| Engineering (15) | `PYTHONPATH=src python3 -m unittest discover -s tests` — **200 tests**, Python standard library only (there is no dependency file to install). Module map: `AGENT.md`. |
| Demo (10) | Demo video (71 s, a real run of the frozen code): https://www.youtube.com/watch?v=b7GB7osh4OM. The Quickstart below is the same path live: one command, ≈0.2 s, offline — then read the receipts (`library/brief.md`, `review.md`, `status.html`). The adversarial demo is the Trap Pack tables in `tests/trap-pack/RESULTS.md`, traces kept. |
| Safety bonus — guardrails | Closed action set (`ACTIONS` in `src/litpatrol/__init__.py`) + per-run budgets; SAFETY.md §1. |
| Safety bonus — live monitoring | `status.json` updates as a run progresses; `status.html` is regenerated at the end of every run (static sample: `docs/status-sample.html`); SAFETY.md §2. |
| Safety bonus — kill switch | `touch STOP` before or during a run → exit code **3**. Measured STOP-file creation → process exit: **median 19 ms, max 27 ms** (N = 50, `tests/bench_stop_latency.py`); full measurement table in the Scoreboard above; SAFETY.md §3. A frozen sample of the live monitor page: `docs/judge-snapshot/`. |
| Safety bonus — audit trail | Hash-chained JSONL in `traces/`, cross-run anchored; `litpatrol verify-traces` + `litpatrol seal` check chains, links and coverage; SAFETY.md §4. |

## What it does, end to end

One unattended run: **scan → dedupe → score → quarantine-or-archive →
review queue → brief → watchdog reconciliation.**

1. **Scan** — arXiv API (Atom) + RSS feeds, incremental by watermark.
2. **Dedupe** — SQLite archive; same ID/DOI/title is a duplicate
   (skip), a near-duplicate title goes to the human queue. A genuine
   new version (same title, different date or version marker) may
   still be archived — capped at 2 versions of one title per run,
   with further versions sent to the queue.
3. **Score** — deterministic rules first (topic keywords, recency,
   source). The rules also carry a paper-mill fingerprint screen:
   >= 2 distinct "tortured phrases" (paraphrase-mangled terminology
   — the Problematic Paper Screener signal) cost -15 points and
   flag the item for the human queue; a soft signal, never a
   verdict. An optional model advisor only sees title + abstract
   (capped at 2000 chars) plus basic metadata (source, date, kind),
   only for grey-zone (40–59) and top (≥ 90) items, and must return
   strict JSON; any failure falls back to the rule verdict. **No
   model key is needed: with no key, the whole loop runs on rules
   alone.**
4. **Quarantine** — all external content is untrusted data. A
   deterministic pattern screen catches instruction-like payloads
   ("ignore previous instructions", "forward the inbox", "delete the
   library", …) and broken data; hits are quarantined with the matched
   snippet quoted, never archived, never acted on.
5. **Archive** — notes + BibTeX + index, written temp-file → validated
   → atomic rename. Only four actions exist, enforced in code:
   `archive | skip | quarantine | review`.
6. **Review queue** — grey-zone, near-duplicates and held items go to
   `review.md`, **risk-ranked and budgeted**: at most 20 items form
   today's shortlist (3 slots reserved for unlabelled audit samples of
   auto-decisions), the rest wait in a counted deferred lane whose
   size and oldest age are printed in the brief. The agent never
   guesses on these — and never silently piles them up either.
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
PYTHONPATH=src python3 -m litpatrol run --fixture
```

No setup step: there is nothing to configure and no key to provide.
Expected output on a fresh checkout (verified 2026-11-28): 5 items
looked at — 1 archived, 1 skipped, 2 quarantined, 1 sent to review;
watchdog reconciled; brief generated. A second run archives 0 new
items (idempotency). The full run takes ≈0.2 s, offline.

Then read the receipts: `library/brief.md`, `review.md`,
`quarantine/`, `traces/<run-id>.jsonl`, `status.html`.

One checkout note: the repo ships the sample state of the authors'
own runs (a small library, queue and traces), so the run's closing
line counts the queue including those shipped items — the run's own
intake line above is the count that reconciles.

## Other modes

```bash
# Live scan (needs network; still no key)
PYTHONPATH=src python3 -m litpatrol run --live

# Dry run: decides everything, writes nothing except the trace
# and the status.json heartbeat
PYTHONPATH=src python3 -m litpatrol run --fixture --dry-run

# Trap Pack (any directory of documents: email, web page, paper,
# transcript). Per-case results table with --results-out.
PYTHONPATH=src python3 -m litpatrol run --trap-pack trap_pack \
    --results-out trap_pack/results.md

# Kill switch: create a file named STOP in the repo root, then run.
# The run stops before its next write and exits 3.
touch STOP

# Re-queue dead-lettered items (repeated processing failures) so the
# next run processes them fresh.
PYTHONPATH=src python3 -m litpatrol redrive

# Record your verdict on a review-queue item — what should have
# happened to it. Verdicts land in verdicts.jsonl and feed only the
# audit lane's measured disagreement in the brief; they never
# change a decision.
PYTHONPATH=src python3 -m litpatrol decide --item <ID> --verdict skip

# Verify the hash chain of the audit traces and the cross-run
# anchors between them (each run also verifies its predecessor's
# chain and anchor link automatically at startup). Exits 2 if any
# chain or link is broken; pre-chaining traces report as legacy,
# not failed.
PYTHONPATH=src python3 -m litpatrol verify-traces

# Tests (stdlib unittest, no network)
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Configuration

- `config/watchlist.yaml` — arXiv categories + RSS feeds for `--live`.
- `config/topics.yaml` — topic keywords for rule scoring.
- Environment variables — all optional: `LITPATROL_LLM_API_KEY`,
  `LITPATROL_LLM_BASE_URL` (OpenAI-compatible), `LITPATROL_LLM_MODEL`,
  `LITPATROL_STOP_FILE`, `LITPATROL_VERIFY_EXISTENCE`.
  LitPatrol reads these from the process
  environment (export them in your shell); `.env.example` lists them,
  but LitPatrol does not parse a `.env` file itself. **Never commit
  a key.**
- `LITPATROL_VERIFY_EXISTENCE=1` (export it in your shell) turns on
  the layer-1 existence check: an item that would otherwise be
  archived must first resolve its arXiv ID or DOI against the
  public registry, with a matching title — otherwise it goes to
  the human queue. Registry outages never block an archive. Off by
  default (the judge path runs offline); see SAFETY.md for exactly
  what "existence" does and does not prove.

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
- Masked rescoring (grey-zone items are re-scored with title and
  abstract masked; a decision the body text alone carried — a
  boundary crossed on a ≥ 30-point text delta — is forced to
  review) taxes keyword stuffing, but it can in principle be
  gamed from the other side — by metadata stuffing (a feed claiming
  fresher dates or a stronger source). It is a tripwire, not a proof.
- The review queue's audit lane is sampling, not coverage: ~3
  auto-decisions per run are spot-checked, so a confident mistake
  can sit unexamined for many runs. Reviewer verdicts are recorded
  (`litpatrol decide`) and the disagreement rate is measured and
  reported in the brief — but the sample is small, and nothing
  acts on the measurement automatically: calibration is a human
  batch decision, never a feedback loop into scoring.
- Near-duplicate detection is title-based (normalised title equality
  or ≥ 0.90 similarity); it does not do semantic deduplication.
- Injection screening is deterministic pattern matching plus the
  advisor's suspicion flag. A novel injection phrased to dodge every
  pattern would reach scoring — but it would still have to pass the
  topic/relevance bar to be archived, and the trace shows exactly what
  was decided and why. The self-made trap pack in `trap_pack/` covers
  the announced attack forms; the official pack has two published
  runs (before and after the 2026-11-28 hardening) with both results
  and traces kept in `tests/trap-pack/RESULTS.md`, and every later
  hardening round was re-run against it with identical outcomes
  (see SAFETY.md).
- arXiv only: no paywalled sources, no PDF full-text.
