"""Round-7d tests (2026-11-28) — stdlib unittest.

The audit lane's feedback loop: `litpatrol decide` records the
operator's verdict on a queued item into verdicts.jsonl, and the
audit disagreement becomes a MEASURED number (sampled / judged /
disagreements) instead of the placeholder 0 it used to log. The
boundary under test as much as the feature: verdicts are capture +
measurement only — a run's decisions must be provably identical
with contrary verdicts on file, because automatic calibration is
deliberately not implemented.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import verdicts
from litpatrol.dedupe import Archive

from test_litpatrol import _counts_from_stdout, _fresh_copy, _run_cli


def _audit_entries(dest):
    archive = Archive(os.path.join(dest, "data", "litpatrol.db"),
                      read_only=True)
    try:
        return [e for e in archive.review_entries()
                if e["kind"] == "audit"]
    finally:
        archive.close()


def _outcome_map(dest):
    archive = Archive(os.path.join(dest, "data", "litpatrol.db"),
                      read_only=True)
    try:
        rows = archive.conn.execute(
            "SELECT item_id, outcome FROM items").fetchall()
        return {r[0]: r[1] for r in rows}
    finally:
        archive.close()


def _read_verdicts(dest):
    with open(os.path.join(dest, "verdicts.jsonl"),
              encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


class TestDecideCapture(unittest.TestCase):
    def test_append_lookup_and_latest_wins(self):
        tmp, dest = _fresh_copy()
        try:
            run = _run_cli(dest, "run", "--fixture")
            self.assertEqual(run.returncode, 0, run.stderr)
            audits = _audit_entries(dest)
            self.assertEqual(len(audits), 2)  # 1 archive + 1 skip
            archived = next(e for e in audits
                            if e["decided"] == "archive")

            # A contrary verdict is recorded WITH the machine
            # outcome it judges, looked up from the queue.
            d = _run_cli(dest, "decide", "--item", archived["item_id"],
                         "--verdict", "skip", "--note", "too shallow")
            self.assertEqual(d.returncode, 0, d.stderr)
            recs = _read_verdicts(dest)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["item"], archived["item_id"])
            self.assertEqual(recs[0]["machine_outcome"], "archive")
            self.assertEqual(recs[0]["verdict"], "skip")
            self.assertEqual(recs[0]["note"], "too shallow")
            self.assertFalse(recs[0]["unknown_item"])

            archive = Archive(os.path.join(dest, "data",
                                           "litpatrol.db"),
                              read_only=True)
            try:
                m = verdicts.audit_measurement(dest, archive)
            finally:
                archive.close()
            self.assertEqual((m["sampled"], m["judged"],
                              m["disagreements"]), (2, 1, 1))
            self.assertEqual(m["rate"], 1.0)

            # Re-deciding appends; the LATEST verdict wins, so the
            # disagreement disappears from the measurement while
            # the history keeps both records.
            d = _run_cli(dest, "decide", "--item", archived["item_id"],
                         "--verdict", "archive")
            self.assertEqual(d.returncode, 0, d.stderr)
            self.assertEqual(len(_read_verdicts(dest)), 2)
            latest = verdicts.latest_verdicts(dest)
            self.assertEqual(latest[archived["item_id"]]["verdict"],
                             "archive")
            archive = Archive(os.path.join(dest, "data",
                                           "litpatrol.db"),
                              read_only=True)
            try:
                m = verdicts.audit_measurement(dest, archive)
            finally:
                archive.close()
            self.assertEqual((m["judged"], m["disagreements"]), (1, 0))
            self.assertEqual(m["rate"], 0.0)  # a MEASURED zero

            # The next run reports the measured state in the brief
            # (the reporting surface). review.md stays blind: the
            # measurement never appears there, so nothing can prime
            # the reviewer about which entries are spot-checks.
            run = _run_cli(dest, "run", "--fixture")
            self.assertEqual(run.returncode, 0, run.stderr)
            with open(os.path.join(dest, "library", "brief.md"),
                      encoding="utf-8") as fh:
                brief = fh.read()
            self.assertIn("1 judged · 0 disagreement(s) (0/1)", brief)
            self.assertNotIn("not measured yet", brief)
            with open(os.path.join(dest, "review.md"),
                      encoding="utf-8") as fh:
                queue_text = fh.read()
            self.assertNotIn("audit lane", queue_text.lower())
            self.assertNotIn("disagreement", queue_text.lower())
        finally:
            shutil.rmtree(tmp)


class TestDecideValidation(unittest.TestCase):
    def test_invalid_verdict_rejected(self):
        tmp, dest = _fresh_copy()
        try:
            d = _run_cli(dest, "decide", "--item", "arxiv:0000.00000",
                         "--verdict", "publish")
            self.assertNotEqual(d.returncode, 0)
            self.assertFalse(os.path.exists(
                os.path.join(dest, "verdicts.jsonl")))
            with self.assertRaises(ValueError):
                verdicts.record_verdict(dest, None, "x", "publish")
        finally:
            shutil.rmtree(tmp)

    def test_unknown_item_recorded_with_flag(self):
        tmp, dest = _fresh_copy()
        try:
            run = _run_cli(dest, "run", "--fixture")
            self.assertEqual(run.returncode, 0, run.stderr)
            d = _run_cli(dest, "decide", "--item", "arxiv:9999.99999",
                         "--verdict", "skip")
            self.assertEqual(d.returncode, 0, d.stderr)
            recs = _read_verdicts(dest)
            self.assertEqual(len(recs), 1)
            self.assertTrue(recs[0]["unknown_item"])
            self.assertIsNone(recs[0]["machine_outcome"])
        finally:
            shutil.rmtree(tmp)


def _entry(item_id, kind="audit", decided=""):
    return {"item_id": item_id, "title": f"Title {item_id}",
            "source": "arXiv:cs.AI", "link": "", "reason": "test",
            "snippet": "", "risk": 0.0, "signals": [], "kind": kind,
            "decided": decided, "score": None, "security": False,
            "enqueued": "2026-11-28T00:00:00Z", "run_id": "test"}


class TestMeasurementMath(unittest.TestCase):
    def _archive_with_audits(self, tmp):
        archive = Archive(os.path.join(tmp, "t.db"))
        for item_id, decided in (("a:1", "archive"), ("a:2", "skip"),
                                 ("a:3", "archive")):
            self.assertTrue(archive.enqueue_review(
                _entry(item_id, decided=decided)))
        # An escalation is not part of the audit measurement.
        self.assertTrue(archive.enqueue_review(
            _entry("a:9", kind="escalation")))
        return archive

    def test_agree_disagree_unjudged(self):
        tmp = tempfile.mkdtemp()
        try:
            archive = self._archive_with_audits(tmp)
            verdicts.record_verdict(tmp, archive, "a:1", "archive")
            verdicts.record_verdict(tmp, archive, "a:2", "archive")
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual(m["sampled"], 3)
            self.assertEqual(m["judged"], 2)
            self.assertEqual(m["disagreements"], 1)
            self.assertEqual(m["rate"], 0.5)
            line = verdicts.format_measurement(m)
            self.assertIn("1 disagreement(s) (1/2)", line)
            archive.close()
        finally:
            shutil.rmtree(tmp)

    def test_unmeasured_is_a_state_not_a_zero(self):
        tmp = tempfile.mkdtemp()
        try:
            archive = self._archive_with_audits(tmp)
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual(m["judged"], 0)
            self.assertIsNone(m["disagreements"])
            self.assertIsNone(m["rate"])
            line = verdicts.format_measurement(m)
            self.assertIn("not measured yet", line)
            self.assertNotIn("disagreement(s)", line)
            archive.close()
        finally:
            shutil.rmtree(tmp)


class TestVerdictsNeverChangeDecisions(unittest.TestCase):
    def test_contrary_verdicts_leave_rerun_outcomes_identical(self):
        tmp_a, dest_a = _fresh_copy()
        tmp_b, dest_b = _fresh_copy()
        try:
            run_a = _run_cli(dest_a, "run", "--fixture")
            self.assertEqual(run_a.returncode, 0, run_a.stderr)
            counts_a = _counts_from_stdout(run_a.stdout)
            outcomes_a = _outcome_map(dest_a)

            # Record the most contrary verdict possible for every
            # sampled audit item: archive->skip, skip->archive.
            for entry in _audit_entries(dest_a):
                contrary = ("skip" if entry["decided"] == "archive"
                            else "archive")
                d = _run_cli(dest_a, "decide",
                             "--item", entry["item_id"],
                             "--verdict", contrary)
                self.assertEqual(d.returncode, 0, d.stderr)

            # A fresh copy that STARTS with those verdicts on file
            # must decide every item exactly as the verdict-free
            # run did — verdicts are measurement input, never
            # decision input.
            shutil.copy(os.path.join(dest_a, "verdicts.jsonl"),
                        os.path.join(dest_b, "verdicts.jsonl"))
            run_b = _run_cli(dest_b, "run", "--fixture")
            self.assertEqual(run_b.returncode, 0, run_b.stderr)
            self.assertEqual(_counts_from_stdout(run_b.stdout),
                             counts_a)
            self.assertEqual(_outcome_map(dest_b), outcomes_a)
        finally:
            shutil.rmtree(tmp_a)
            shutil.rmtree(tmp_b)


if __name__ == "__main__":
    unittest.main()
