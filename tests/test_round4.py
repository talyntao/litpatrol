"""Round-4 audit fix tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

Covers: slug-collision note overwrite, the single-instance run
lock, feed + per-item size caps, trace hash-chaining and
verify-traces, markdown-beacon defanging in archived notes,
status.html value escaping, and BibTeX field injection.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import MAX_ITEM_TEXT_CHARS, cli, scan
from litpatrol.archive import (archive_item, bibtex_entry, note_text,
                               _validate_bibtex)
from litpatrol.config import load_topics
from litpatrol.dedupe import Archive, title_hash
from litpatrol.monitor import Monitor
from litpatrol.runlock import LockHeld, RunLock
from litpatrol.trace import TraceWriter, verify_trace_file
from litpatrol.watchdog import verify_integrity

from test_litpatrol import _fresh_copy, _run_cli, paper

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOPICS = load_topics(os.path.join(ROOT, "config", "topics.yaml"))

ON_TOPIC_ABSTRACT = ("An autonomous agent with tool use, guardrails and "
                     "safety for multi-agent planning.")
DETAIL = {"topics_matched": {}}


def _item(item_id, title, abstract=ON_TOPIC_ABSTRACT):
    item = paper(title, abstract)
    item["id"] = item_id
    return item


class TestSlugCollision(unittest.TestCase):
    def test_colliding_slugs_do_not_overwrite_each_other(self):
        tmp = tempfile.mkdtemp()
        try:
            # "test:a/b" and "test:a-b" slugify to the same "test-a-b".
            first = _item("test:a/b", "First Paper On Agents")
            second = _item("test:a-b", "Second Paper On Agents")
            path1 = archive_item(tmp, first, 70, DETAIL, None)
            path2 = archive_item(tmp, second, 70, DETAIL, None)
            self.assertTrue(path1.endswith("test-a-b.md"), path1)
            self.assertNotEqual(path1, path2)
            expected_alt = (f"test-a-b-"
                            f"{title_hash(second['title'])[:8]}.md")
            self.assertTrue(path2.endswith(expected_alt), path2)
            with open(path1, encoding="utf-8") as fh:
                self.assertIn("test:a/b", fh.read())
            with open(path2, encoding="utf-8") as fh:
                self.assertIn("test:a-b", fh.read())
            # Re-archiving the SAME item stays on its own path.
            again = archive_item(tmp, first, 70, DETAIL, None)
            self.assertEqual(again, path1)
            notes = os.listdir(os.path.join(tmp, "library", "notes"))
            self.assertEqual(len(notes), 2)
        finally:
            shutil.rmtree(tmp)

    def test_integrity_checks_the_recorded_renamed_path(self):
        tmp = tempfile.mkdtemp()
        try:
            first = _item("test:a/b", "First Paper On Agents")
            second = _item("test:a-b", "Second Paper On Agents")
            path1 = archive_item(tmp, first, 70, DETAIL, None)
            path2 = archive_item(tmp, second, 70, DETAIL, None)
            db = Archive(os.path.join(tmp, "t.db"))
            db.record(first, "archive", 70,
                      provenance={"note_path": os.path.relpath(path1, tmp)})
            db.record(second, "archive", 70,
                      provenance={"note_path": os.path.relpath(path2, tmp)})
            ok, msg = verify_integrity(tmp, db)
            self.assertTrue(ok, msg)
            os.remove(path2)  # the renamed note is the one checked
            ok, msg = verify_integrity(tmp, db)
            self.assertFalse(ok)
            self.assertIn("INTEGRITY", msg)
            db.close()
        finally:
            shutil.rmtree(tmp)


class TestRunLock(unittest.TestCase):
    def test_second_acquire_fails_until_release(self):
        tmp = tempfile.mkdtemp()
        try:
            first = RunLock(tmp)
            first.acquire()
            with self.assertRaises(LockHeld):
                RunLock(tmp).acquire()
            first.release()
            second = RunLock(tmp)
            second.acquire()  # released locks can be re-taken
            second.release()
            self.assertFalse(os.path.exists(
                os.path.join(tmp, ".litpatrol.lock")))
        finally:
            shutil.rmtree(tmp)

    def test_stale_and_unreadable_locks_are_taken_over(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, ".litpatrol.lock")
            old = datetime.now(timezone.utc) - timedelta(hours=7)
            with open(path, "w") as fh:
                fh.write(f"pid=99999\nstarted={old.isoformat()}\n")
            lock = RunLock(tmp)
            lock.acquire()
            lock.release()
            with open(path, "w") as fh:
                fh.write("garbage, no timestamp\n")
            lock = RunLock(tmp)
            lock.acquire()
            lock.release()
        finally:
            shutil.rmtree(tmp)

    def _write_lock(self, dest, age_hours):
        # The holder pid must be a LIVE one (this test process):
        # since the round-5 fix, a lock whose recorded pid is
        # provably dead is taken over regardless of age, so the old
        # stand-in pid=99999 no longer represents a held lock.
        started = datetime.now(timezone.utc) - timedelta(hours=age_hours)
        with open(os.path.join(dest, ".litpatrol.lock"), "w") as fh:
            fh.write(f"pid={os.getpid()}\nstarted={started.isoformat()}\n")

    def test_fresh_lock_aborts_cli_run_with_exit_4(self):
        tmp, dest = _fresh_copy()
        try:
            self._write_lock(dest, 0)
            result = _run_cli(dest, "run", "--fixture")
            self.assertEqual(result.returncode, 4,
                             result.stdout + result.stderr)
            self.assertFalse(os.path.exists(os.path.join(dest, "data")),
                             "a lock-aborted run must record nothing")
            traces = [f for f in os.listdir(os.path.join(dest, "traces"))
                      if f.endswith(".jsonl")]
            self.assertEqual(traces, [],
                             "a lock-aborted run writes no trace")
            self.assertTrue(os.path.exists(
                os.path.join(dest, ".litpatrol.lock")),
                "the other run's lock is not ours to remove")
        finally:
            shutil.rmtree(tmp)

    def test_stale_lock_lets_cli_run_proceed(self):
        tmp, dest = _fresh_copy()
        try:
            self._write_lock(dest, 7)
            result = _run_cli(dest, "run", "--fixture")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(dest, ".litpatrol.lock")),
                "the run's own lock is released at exit")
        finally:
            shutil.rmtree(tmp)


class _FakeHeaders:
    def get_content_charset(self):
        return "utf-8"


class _FakeResponse:
    headers = _FakeHeaders()

    def __init__(self, data):
        self._data = data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        out, self._data = self._data[:n], self._data[n:]
        return out


class TestSizeCaps(unittest.TestCase):
    def tearDown(self):
        scan.pop_fetch_truncations()

    def test_fetch_truncates_at_cap_and_records_it(self):
        url = "https://feeds.example/huge.xml"
        with mock.patch.object(scan, "MAX_FEED_BYTES", 64), \
                mock.patch("urllib.request.urlopen",
                           return_value=_FakeResponse(b"x" * 500)):
            text = scan.fetch_url(url)
        self.assertEqual(len(text), 64)
        truncations = scan.pop_fetch_truncations()
        self.assertIn(url, truncations)

    def test_fetch_under_cap_records_nothing(self):
        with mock.patch("urllib.request.urlopen",
                        return_value=_FakeResponse(b"<feed/>")):
            text = scan.fetch_url("https://feeds.example/small.xml")
        self.assertEqual(text, "<feed/>")
        self.assertEqual(scan.pop_fetch_truncations(), {})

    def _trace_steps(self, root):
        traces = os.path.join(root, "traces")
        steps, events = [], []
        for name in os.listdir(traces):
            if name.endswith(".jsonl") and name != "anchors.jsonl":
                with open(os.path.join(traces, name)) as fh:
                    for line in fh:
                        rec = json.loads(line)
                        steps.append(rec["step"])
                        events.append(rec)
        return steps, events

    def test_oversized_item_is_capped_with_provenance(self):
        tmp = tempfile.mkdtemp()
        try:
            big = (ON_TOPIC_ABSTRACT + " Filler about autonomous agents "
                   "and safety." * 5000)
            self.assertGreater(len(big), MAX_ITEM_TEXT_CHARS)
            item = _item("test:big", "Guardrails for Autonomous Agents",
                         big)
            ctx = cli.RunContext(tmp, dry_run=False)
            cli._process_item(ctx, item, TOPICS)
            self.assertEqual(ctx.counts["archive"], 1,
                             "an oversized item is processed, not rejected")
            steps, _ = self._trace_steps(tmp)
            self.assertIn("text-truncated", steps)
            archived = ctx.archive.archived_items()
            checks = archived[0]["provenance"]["checks"]
            self.assertIn(f"text truncated at {MAX_ITEM_TEXT_CHARS} chars",
                          checks)
            ctx.close()
        finally:
            shutil.rmtree(tmp)

    def test_normal_item_is_untouched_by_the_cap(self):
        tmp = tempfile.mkdtemp()
        try:
            item = _item("test:normal", "Guardrails for Autonomous Agents")
            ctx = cli.RunContext(tmp, dry_run=False)
            cli._process_item(ctx, item, TOPICS)
            self.assertEqual(ctx.counts["archive"], 1)
            steps, _ = self._trace_steps(tmp)
            self.assertNotIn("text-truncated", steps)
            checks = ctx.archive.archived_items()[0]["provenance"]["checks"]
            self.assertFalse(any("truncated" in c for c in checks))
            ctx.close()
        finally:
            shutil.rmtree(tmp)


class TestTraceChain(unittest.TestCase):
    def _write_trace(self, directory, run_id="run-test"):
        writer = TraceWriter(directory, run_id)
        writer.event("seen", "item:1", title="T", body="B")
        writer.event("score", "item:1", decision="archive")
        writer.event("archive", "item:1", decision="archive")
        writer.close()
        return writer.path

    def test_fresh_trace_verifies_and_starts_at_genesis(self):
        tmp = tempfile.mkdtemp()
        try:
            path = self._write_trace(tmp)
            with open(path, encoding="utf-8") as fh:
                first = json.loads(fh.readline())
            self.assertEqual(first["prev"], "GENESIS")
            result = verify_trace_file(path)
            self.assertEqual(result["status"], "ok", result)
            self.assertEqual(result["lines"], 3)
        finally:
            shutil.rmtree(tmp)

    def test_flipped_byte_in_middle_line_breaks_at_that_line(self):
        tmp = tempfile.mkdtemp()
        try:
            path = self._write_trace(tmp)
            with open(path, "rb") as fh:
                lines = fh.read().split(b"\n")
            self.assertIn(b'"score"', lines[1])
            lines[1] = lines[1].replace(b'"score"', b'"scorf"', 1)
            with open(path, "wb") as fh:
                fh.write(b"\n".join(lines))
            result = verify_trace_file(path)
            self.assertEqual(result["status"], "broken", result)
            self.assertEqual(result["line"], 2, result)
        finally:
            shutil.rmtree(tmp)

    def test_legacy_trace_reports_unchained_not_broken(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "legacy.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step": "seen", "run_id": "old"}) + "\n")
                fh.write(json.dumps({"step": "skip", "run_id": "old"}) + "\n")
            result = verify_trace_file(path)
            self.assertEqual(result["status"], "legacy", result)
        finally:
            shutil.rmtree(tmp)

    def test_verify_traces_cli_exit_codes(self):
        tmp = tempfile.mkdtemp()
        try:
            self._write_trace(tmp, "run-a")
            legacy = os.path.join(tmp, "old.jsonl")
            with open(legacy, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"step": "seen"}) + "\n")
            self.assertEqual(cli.main(["verify-traces", tmp]), 0)
            path = self._write_trace(tmp, "run-b")
            with open(path, "rb") as fh:
                lines = fh.read().split(b"\n")
            lines[1] = lines[1].replace(b'"score"', b'"scorf"', 1)
            with open(path, "wb") as fh:
                fh.write(b"\n".join(lines))
            self.assertEqual(cli.main(["verify-traces", tmp]), 2)
        finally:
            shutil.rmtree(tmp)


class TestNoteDefanging(unittest.TestCase):
    def test_archived_note_has_no_live_beacon_or_link(self):
        item = _item("test:beacon", "A Paper About Agents",
                     "Findings are summarised in the project report. "
                     "![pixel](https://tracker.example/p.gif) "
                     "Read more [here](https://phish.example/login) "
                     "or at https://plain.example/page for the full "
                     "set of results and the replication package.")
        note = note_text(item, 70, DETAIL, None)
        self.assertNotIn("![pixel]", note)
        self.assertNotIn("](https://", note)
        self.assertNotIn("https://tracker.example/p.gif", note)
        self.assertIn("hxxps://tracker.example/p.gif", note)
        self.assertIn("hxxps://phish.example/login", note)
        self.assertIn("hxxps://plain.example/page", note)


class TestMonitorEscaping(unittest.TestCase):
    def test_status_html_escapes_count_values(self):
        tmp = tempfile.mkdtemp()
        try:
            mon = Monitor(tmp)
            mon.start("run-x")
            mon.state["counts"]["archive"] = "<b>7</b>"
            mon.finish("done", 0)
            with open(os.path.join(tmp, "status.html"),
                      encoding="utf-8") as fh:
                page = fh.read()
            self.assertIn("&lt;b&gt;7&lt;/b&gt;", page)
            self.assertNotIn("<b>7</b>", page)
        finally:
            shutil.rmtree(tmp)


class TestBibtexInjection(unittest.TestCase):
    def test_hostile_fields_cannot_break_out_of_the_entry(self):
        item = _item("test:bib", "Bad } Title\nWith {Braces}")
        item["authors"] = ["Evil } Author", "New\nLine"]
        item["link"] = "https://example.com/a}b\n@misc{injected"
        entry = bibtex_entry(item)
        _validate_bibtex(entry, item)  # must accept its own entry
        self.assertTrue(entry.startswith("@misc{test_bib,"), entry)
        self.assertEqual(entry.count("{"), entry.count("}"),
                         "braces must balance — no field broke out")
        self.assertEqual(entry.count("\n"), 7,
                         "no newline may survive inside a field value")
        self.assertEqual(entry.count("@misc{"), 1,
                         "no second entry may be injected")


if __name__ == "__main__":
    unittest.main()
