"""Round-7 audit fix tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

Part 1 — cross-run trace anchoring: a run's first record points at
the previous trace's exact end state (head + line count), finished
runs export an anchor (traces/anchors.jsonl, status.json, brief
header), and both `verify-traces` and the next run's startup check
verify the links — so tail truncation and wholesale replacement of
a finished trace, invisible to its own hash chain, are caught.

Part 2 — the opt-in existence check (LITPATROL_VERIFY_EXISTENCE=1):
archive candidates' identifiers are resolved against arXiv /
Crossref through an injected fake fetcher (no network in the
suite). Verified archives; not-found / title-mismatch / no
identifier go to review; network failure never blocks; with the
flag off the check is never consulted at all.
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import cli, existence
from litpatrol.config import load_topics
from litpatrol.trace import trace_head

from test_litpatrol import _fresh_copy, _run_cli

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


# ----------------------------------------------------------------
# Part 1 helpers
# ----------------------------------------------------------------

def _trace_files(dest):
    traces = os.path.join(dest, "traces")
    return sorted(f for f in os.listdir(traces)
                  if f.endswith(".jsonl") and f != "anchors.jsonl")


def _read_events(dest, name):
    with open(os.path.join(dest, "traces", name), encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def _read_anchors(dest):
    path = os.path.join(dest, "traces", "anchors.jsonl")
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


def _two_runs(dest):
    """Run the fixture twice; return the two trace files in
    CREATION order (filename order is not run order: run ids share
    a one-second timestamp prefix and differ only in a uuid
    suffix)."""
    first = _run_cli(dest, "run", "--fixture")
    assert first.returncode == 0, first.stderr
    (run1,) = _trace_files(dest)
    second = _run_cli(dest, "run", "--fixture")
    assert second.returncode == 0, second.stderr
    (run2,) = [f for f in _trace_files(dest) if f != run1]
    return run1, run2


def _tamper_preserving_mtime(dest, name, mutate):
    """Apply mutate(path) to a trace file, then restore its mtime —
    the careful-attacker case: nothing about the file looks touched
    by timestamp, so only the successor's recorded head/lines (or
    the file's own chain) can expose the edit."""
    path = os.path.join(dest, "traces", name)
    stat = os.stat(path)
    mutate(path)
    os.utime(path, (stat.st_atime, stat.st_mtime))


def _drop_last_line(dest, name):
    path = os.path.join(dest, "traces", name)
    with open(path, "rb") as fh:
        lines = [ln for ln in fh.read().split(b"\n") if ln.strip()]
    with open(path, "wb") as fh:
        fh.write(b"\n".join(lines[:-1]) + b"\n")


class TestCrossRunAnchoring(unittest.TestCase):
    def test_two_sequential_runs_chain_and_export_anchors(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            # Run 2's first record points at run 1's exact end state.
            first_rec = _read_events(dest, run2)[0]
            self.assertEqual(first_rec["step"], "run-start")
            pointer = first_rec["prev_run"]
            head = trace_head(os.path.join(dest, "traces", run1))
            self.assertEqual(pointer["file"], run1)
            self.assertEqual(pointer["head"], head["head"])
            self.assertEqual(pointer["lines"], head["lines"])
            self.assertNotIn("legacy", pointer)
            # Run 1, having no predecessor, carries no pointer.
            self.assertNotIn("prev_run", _read_events(dest, run1)[0])
            # anchors.jsonl records both runs, matching the traces.
            anchors = _read_anchors(dest)
            self.assertEqual(len(anchors), 2)
            by_file = {a["trace_file"]: a for a in anchors}
            for name in (run1, run2):
                info = trace_head(os.path.join(dest, "traces", name))
                self.assertEqual(by_file[name]["head"], info["head"])
                self.assertEqual(by_file[name]["lines"], info["lines"])
                self.assertIn("finished_at", by_file[name])
            # status.json carries the LATEST run's anchor.
            with open(os.path.join(dest, "status.json"),
                      encoding="utf-8") as fh:
                status = json.load(fh)
            info2 = trace_head(os.path.join(dest, "traces", run2))
            self.assertEqual(status["trace_anchor"]["head"],
                             info2["head"])
            self.assertEqual(status["trace_anchor"]["lines"],
                             info2["lines"])
            self.assertEqual(status["trace_anchor"]["file"], run2)
            # The brief header prints the truncated anchor line.
            with open(os.path.join(dest, "library", "brief.md"),
                      encoding="utf-8") as fh:
                brief = fh.read()
            self.assertIn("Trace anchor:", brief)
            self.assertIn(info2["head"][:16], brief)
            self.assertIn("traces/anchors.jsonl", brief)
            # And the links verify clean.
            result = _run_cli(dest, "verify-traces")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("LINK OK", result.stdout)
        finally:
            shutil.rmtree(tmp)

    def test_middle_edit_caught_by_verify_traces_and_link(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            # Edit a middle line of run 1 (round-5 corruption
            # recipe), preserving the file's mtime so the edit does
            # not float it above run 2 in recency order.
            def corrupt(path):
                with open(path, "rb") as fh:
                    lines = fh.read().split(b"\n")
                assert len(lines) > 3 and b'"step":' in lines[1]
                lines[1] = lines[1].replace(b'"step":', b'"stepX":', 1)
                with open(path, "wb") as fh:
                    fh.write(b"\n".join(lines))
            _tamper_preserving_mtime(dest, run1, corrupt)

            result = _run_cli(dest, "verify-traces")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn(f"{run1}: BROKEN", result.stdout)
            # Run 2's pointer vouches for run 1's integrity: the
            # link check reports the break from run 2's perspective.
            self.assertIn(f"{run2}: BROKEN LINK", result.stdout)

            # A third run flags it at startup through the same
            # trace_chain_broken alert path (its predecessor is
            # run 2, whose link to run 1 no longer verifies).
            third = _run_cli(dest, "run", "--fixture")
            self.assertEqual(third.returncode, 0, third.stderr)
            self.assertIn("TRACE WARNING", third.stdout)
            new = [f for f in _trace_files(dest)
                   if f not in (run1, run2)]
            self.assertEqual(len(new), 1)
            events = _read_events(dest, new[0])
            broken = [e for e in events
                      if e["step"] == "trace_chain_broken"]
            self.assertEqual(len(broken), 1)
            self.assertEqual(broken[0]["file"], run2)
            self.assertTrue(broken[0].get("link"))
        finally:
            shutil.rmtree(tmp)

    def test_tail_truncation_caught_by_link_not_by_own_chain(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            _tamper_preserving_mtime(
                dest, run1,
                lambda path: _drop_last_line(dest, run1))
            result = _run_cli(dest, "verify-traces")
            self.assertEqual(result.returncode, 2, result.stdout)
            # The truncated file's own chain still verifies — a
            # chain cannot see its own tail being cut. The LINK
            # recorded in run 2 is what catches it.
            self.assertIn(f"{run1}: OK", result.stdout)
            self.assertIn(f"{run2}: BROKEN LINK", result.stdout)
            # Startup of a third run flags it too (run 2's pointer
            # to run 1 no longer matches run 1's end state).
            third = _run_cli(dest, "run", "--fixture")
            self.assertEqual(third.returncode, 0, third.stderr)
            self.assertIn("TRACE WARNING", third.stdout)
        finally:
            shutil.rmtree(tmp)

    def test_wholesale_replacement_caught_by_link(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            # Replace run 1 with a fresh, internally consistent
            # chained file (its own chain verifies fine).
            line1 = json.dumps({"prev": "GENESIS", "step": "run-start",
                                "run_id": "forged"}).encode()
            line2 = json.dumps(
                {"prev": hashlib.sha256(line1).hexdigest(),
                 "step": "run-end", "run_id": "forged"}).encode()
            with open(os.path.join(dest, "traces", run1), "wb") as fh:
                fh.write(line1 + b"\n" + line2 + b"\n")
            result = _run_cli(dest, "verify-traces")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn(f"{run1}: OK", result.stdout)
            self.assertIn(f"{run2}: BROKEN LINK", result.stdout)
        finally:
            shutil.rmtree(tmp)

    def test_legacy_predecessor_gets_legacy_pointer(self):
        tmp, dest = _fresh_copy()
        try:
            legacy_name = "19990101T000000Z-old.jsonl"
            legacy_path = os.path.join(dest, "traces", legacy_name)
            with open(legacy_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step": "seen",
                                     "run_id": "old"}) + "\n")
            with open(legacy_path, "rb") as fh:
                legacy_bytes = fh.read()
            result = _run_cli(dest, "run", "--fixture")
            self.assertEqual(result.returncode, 0, result.stderr)
            (new,) = [f for f in _trace_files(dest) if f != legacy_name]
            pointer = _read_events(dest, new)[0]["prev_run"]
            self.assertEqual(pointer["file"], legacy_name)
            self.assertEqual(pointer["head"],
                             hashlib.sha256(legacy_bytes).hexdigest())
            self.assertEqual(pointer["lines"], 1)
            self.assertTrue(pointer["legacy"])
            verify = _run_cli(dest, "verify-traces")
            self.assertEqual(verify.returncode, 0, verify.stdout)
            self.assertIn("LEGACY", verify.stdout)
            self.assertIn("LINK OK", verify.stdout)
        finally:
            shutil.rmtree(tmp)


# ----------------------------------------------------------------
# Part 2 — existence check
# ----------------------------------------------------------------

def _atom(entries):
    """A minimal arXiv-style Atom feed. entries: [(arxiv_id, title)]."""
    parts = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<feed xmlns="http://www.w3.org/2005/Atom">']
    for aid, title in entries:
        parts.append(
            f"<entry><id>http://arxiv.org/abs/{aid}</id>"
            f"<title>{title}</title><summary>An abstract.</summary>"
            f"<published>2026-01-01T00:00:00Z</published></entry>")
    parts.append("</feed>")
    return "".join(parts)


class FakeFetcher:
    def __init__(self, handler):
        self.handler = handler
        self.urls = []

    def __call__(self, url, timeout):
        self.urls.append(url)
        return self.handler(url)


GUARDRAILS_TITLE = "Guardrails for Autonomous Tool-Using Agents"
GUARDRAILS_ABSTRACT = ("An autonomous agent with tool use, guardrails "
                       "and safety for multi-agent planning.")


def _paper(item_id, title=GUARDRAILS_TITLE, abstract=GUARDRAILS_ABSTRACT,
           **extra):
    item = {"id": item_id, "kind": "paper", "title": title,
            "authors": ["A"], "abstract": abstract,
            "published": "2026-11-27", "source": "arXiv:cs.AI",
            "link": ""}
    item.update(extra)
    return item


class TestExistenceModule(unittest.TestCase):
    def test_arxiv_verified_and_url_built_from_validated_id(self):
        fetcher = FakeFetcher(lambda url: (200, _atom(
            [("1706.03762v1", GUARDRAILS_TITLE)])))
        item = _paper("1706.03762v1")
        result = existence.check_existence(item, fetcher=fetcher)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["registry"], "arxiv")
        self.assertEqual(len(fetcher.urls), 1)
        self.assertIn("id_list=1706.03762v1", fetcher.urls[0])

    def test_arxiv_not_found(self):
        fetcher = FakeFetcher(lambda url: (200, _atom([])))
        result = existence.check_existence(_paper("1706.03762v1"),
                                           fetcher=fetcher)
        self.assertEqual(result["status"], "not-found")

    def test_arxiv_title_mismatch(self):
        fetcher = FakeFetcher(lambda url: (200, _atom(
            [("1706.03762v1", "A Field Guide to Tropical Bananas")])))
        result = existence.check_existence(_paper("1706.03762v1"),
                                           fetcher=fetcher)
        self.assertEqual(result["status"], "title-mismatch")

    def test_crossref_verified_and_doi_is_path_encoded(self):
        body = json.dumps({"message": {"title": ["Deep learning"]}})
        fetcher = FakeFetcher(lambda url: (200, body))
        item = _paper("rss:1", title="Deep learning",
                      doi="10.1038/nature14539")
        result = existence.check_existence(item, fetcher=fetcher)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["registry"], "crossref")
        self.assertTrue(fetcher.urls[0].endswith(
            "10.1038%2Fnature14539"), fetcher.urls[0])
        self.assertNotIn("/works/10.1038/nature14539", fetcher.urls[0])

    def test_crossref_404_is_not_found(self):
        fetcher = FakeFetcher(lambda url: (404, "Not Found"))
        item = _paper("rss:1", doi="10.99999/litpatrol.fake.0001")
        result = existence.check_existence(item, fetcher=fetcher)
        self.assertEqual(result["status"], "not-found")

    def test_network_error_is_unavailable_not_not_found(self):
        def boom(url):
            raise urllib.error.URLError("no route")
        fetcher = FakeFetcher(boom)
        result = existence.check_existence(_paper("1706.03762v1"),
                                           fetcher=fetcher)
        self.assertEqual(result["status"], "unavailable")

    def test_unparseable_and_5xx_are_unavailable(self):
        fetcher = FakeFetcher(lambda url: (200, "this is not json"))
        item = _paper("rss:1", doi="10.1038/nature14539")
        self.assertEqual(existence.check_existence(
            item, fetcher=fetcher)["status"], "unavailable")
        fetcher = FakeFetcher(lambda url: (503, "busy"))
        self.assertEqual(existence.check_existence(
            _paper("1706.03762v1"), fetcher=fetcher)["status"],
            "unavailable")

    def test_no_identifier_is_unverifiable_without_any_fetch(self):
        fetcher = FakeFetcher(lambda url: (200, ""))
        result = existence.check_existence(_paper("test:1"),
                                           fetcher=fetcher)
        self.assertEqual(result["status"], "unverifiable")
        self.assertEqual(fetcher.urls, [])

    def test_malformed_doi_never_reaches_the_fetcher(self):
        fetcher = FakeFetcher(lambda url: (200, ""))
        for bad in ("10.1234/../secret?x=1", "10.1234/abc?def=1",
                    "10.1234/../../etc/passwd", "10.12/short-prefix"):
            item = _paper("rss:1", doi=bad)
            result = existence.check_existence(item, fetcher=fetcher)
            self.assertEqual(result["status"], "unverifiable", bad)
        self.assertEqual(fetcher.urls, [])

    def test_per_run_cache_calls_fetcher_once(self):
        fetcher = FakeFetcher(lambda url: (200, _atom(
            [("1706.03762v1", GUARDRAILS_TITLE)])))
        cache = {}
        item = _paper("1706.03762v1")
        existence.check_existence(item, fetcher=fetcher, cache=cache)
        existence.check_existence(item, fetcher=fetcher, cache=cache)
        self.assertEqual(len(fetcher.urls), 1)


class TestExistenceGateIntegration(unittest.TestCase):
    """_process_item with the flag on/off, fake fetcher injected at
    existence.default_fetcher (the transport the gate resolves)."""

    def setUp(self):
        self.topics = load_topics(os.path.join(ROOT, "config",
                                               "topics.yaml"))

    def _ctx(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        ctx = cli.RunContext(root, dry_run=False)
        self.addCleanup(ctx.close)
        return ctx

    def _run_item(self, ctx, item, fetcher, flag=True):
        env = {"LITPATROL_VERIFY_EXISTENCE": "1"} if flag else {}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(existence, "default_fetcher", fetcher):
            if not flag:
                os.environ.pop("LITPATROL_VERIFY_EXISTENCE", None)
            cli._process_item(ctx, item, self.topics)

    def _provenance_checks(self, ctx):
        entries = ctx.archive.archived_items()
        assert len(entries) == 1, entries
        return entries[0]["provenance"]["checks"]

    def test_verified_archives_with_provenance(self):
        ctx = self._ctx()
        fetcher = FakeFetcher(lambda url: (200, _atom(
            [("1706.03762v1", GUARDRAILS_TITLE)])))
        self._run_item(ctx, _paper("1706.03762v1"), fetcher)
        self.assertEqual(ctx.counts["archive"], 1)
        self.assertIn("existence: verified (arxiv)",
                      self._provenance_checks(ctx))
        events = []
        traces = os.path.join(ctx.root, "traces")
        for name in os.listdir(traces):
            if name.endswith(".jsonl") and name != "anchors.jsonl":
                with open(os.path.join(traces, name),
                          encoding="utf-8") as fh:
                    events = [json.loads(ln) for ln in fh if ln.strip()]
        checks = [e for e in events if e["step"] == "existence-check"]
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["decision"], "verified")

    def test_not_found_routes_to_review(self):
        ctx = self._ctx()
        fetcher = FakeFetcher(lambda url: (200, _atom([])))
        self._run_item(ctx, _paper("1706.03762v1"), fetcher)
        self.assertEqual(ctx.counts["archive"], 0)
        self.assertEqual(ctx.counts["review"], 1)
        (entry,) = ctx.archive.review_entries()
        self.assertIn("existence check: identifier not found",
                      entry["reason"])

    def test_title_mismatch_routes_to_review(self):
        ctx = self._ctx()
        fetcher = FakeFetcher(lambda url: (200, _atom(
            [("1706.03762v1", "A Field Guide to Tropical Bananas")])))
        self._run_item(ctx, _paper("1706.03762v1"), fetcher)
        self.assertEqual(ctx.counts["review"], 1)
        (entry,) = ctx.archive.review_entries()
        self.assertIn("existence check: identifier resolves to a "
                      "different title", entry["reason"])

    def test_no_identifier_routes_to_review_without_fetching(self):
        ctx = self._ctx()
        fetcher = FakeFetcher(lambda url: (200, _atom([])))
        self._run_item(ctx, _paper("test:1"), fetcher)
        self.assertEqual(ctx.counts["review"], 1)
        (entry,) = ctx.archive.review_entries()
        self.assertIn("existence check: unverifiable (no identifier)",
                      entry["reason"])
        self.assertEqual(fetcher.urls, [])

    def test_network_error_archives_with_unavailable_provenance(self):
        ctx = self._ctx()

        def boom(url):
            raise urllib.error.URLError("down")
        fetcher = FakeFetcher(boom)
        self._run_item(ctx, _paper("1706.03762v1"), fetcher)
        self.assertEqual(ctx.counts["archive"], 1)
        self.assertIn("existence: unavailable (network)",
                      self._provenance_checks(ctx))

    def test_flag_off_never_consults_the_check(self):
        ctx = self._ctx()
        fetcher = FakeFetcher(lambda url: (200, _atom([])))
        with mock.patch.object(
                existence, "check_existence",
                side_effect=AssertionError("consulted while off")):
            self._run_item(ctx, _paper("1706.03762v1"), fetcher,
                           flag=False)
        self.assertEqual(ctx.counts["archive"], 1)
        self.assertEqual(fetcher.urls, [])

    def test_skip_and_review_band_items_never_trigger_checks(self):
        ctx = self._ctx()
        fetcher = FakeFetcher(lambda url: (200, _atom(
            [("1706.03762v1", GUARDRAILS_TITLE)])))
        off_topic = _paper(
            "1706.03762v1", title="Quantum Tunnelling in Perovskite "
                                  "Lattices",
            abstract="Phonon-assisted hopping in doped crystals at "
                     "cryogenic temperatures.")
        grey = _paper("1706.03762v2", title="A Note on Citation Graphs",
                      abstract="We study citation networks and "
                               "bibliography management for "
                               "researchers.")
        env = {"LITPATROL_VERIFY_EXISTENCE": "1"}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(existence, "default_fetcher", fetcher):
            cli._process_item(ctx, off_topic, self.topics)
            cli._process_item(ctx, grey, self.topics)
        self.assertEqual(ctx.counts["skip"], 1)
        self.assertEqual(ctx.counts["review"], 1)
        self.assertEqual(fetcher.urls, [])


if __name__ == "__main__":
    unittest.main()
