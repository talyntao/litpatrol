"""Round-8 audit fix tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

Finding A — the seal did not attest the verdict store. The audit
measurement in every brief is computed from verdicts.jsonl, which
lives at the run root, outside the traces universe `litpatrol
seal` verifies: the store could be rewritten after sealing and
the next brief would print a different disagreement rate while
the seal still said clean. The seal now records the store's
whole-file SHA-256 and line count in SEAL.json (null when no
store exists). The store is operator input, so its presence or
absence never changes the seal's exit code.

Finding B — the audit measurement was not record-anchored.
record_verdict stored machine_outcome at record time precisely
so the measurement would never have to guess what a verdict was
judging, but audit_measurement ignored the stored value and
compared against the queue entry's CURRENT `decided`. A queue
entry whose decided later changed — or which rotated out of the
queue — silently shifted or erased the historical measurement.
Records now also store their `lane`, and the measurement is
computed from the records themselves. Pre-lane (round-7d)
records fall back to the queue-based determination, documented
as legacy handling.
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import verdicts
from litpatrol.dedupe import Archive

from test_litpatrol import _fresh_copy, _run_cli
from test_round7d import _audit_entries, _entry


def _read_seal(dest):
    with open(os.path.join(dest, "traces", "SEAL.json"),
              encoding="utf-8") as fh:
        return json.load(fh)


def _store_bytes(dest):
    with open(os.path.join(dest, "verdicts.jsonl"), "rb") as fh:
        return fh.read()


# ----------------------------------------------------------------
# Finding A — seal attests the verdict store
# ----------------------------------------------------------------

class TestSealAttestsVerdicts(unittest.TestCase):
    def test_seal_records_store_hash_and_lines(self):
        tmp, dest = _fresh_copy()
        try:
            run = _run_cli(dest, "run", "--fixture")
            self.assertEqual(run.returncode, 0, run.stderr)
            audits = _audit_entries(dest)
            self.assertEqual(len(audits), 2)
            d = _run_cli(dest, "decide", "--item",
                         audits[0]["item_id"], "--verdict", "skip")
            self.assertEqual(d.returncode, 0, d.stderr)

            sealed = _run_cli(dest, "seal")
            self.assertEqual(sealed.returncode, 0, sealed.stdout)
            self.assertIn("Verdicts store:", sealed.stdout)
            doc = _read_seal(dest)
            self.assertEqual(doc["verdict"], "SEALED")
            self.assertEqual(
                doc["verdicts_sha256"],
                hashlib.sha256(_store_bytes(dest)).hexdigest())
            self.assertEqual(doc["verdicts_lines"], 1)

            # The attestation actually binds: change the store and
            # a re-seal records a DIFFERENT hash (and line count),
            # while the seal itself stays clean — the store is
            # attested, never graded.
            d = _run_cli(dest, "decide", "--item",
                         audits[1]["item_id"], "--verdict", "archive")
            self.assertEqual(d.returncode, 0, d.stderr)
            sealed2 = _run_cli(dest, "seal")
            self.assertEqual(sealed2.returncode, 0, sealed2.stdout)
            doc2 = _read_seal(dest)
            self.assertNotEqual(doc2["verdicts_sha256"],
                                doc["verdicts_sha256"])
            self.assertEqual(doc2["verdicts_lines"], 2)
            self.assertEqual(
                doc2["verdicts_sha256"],
                hashlib.sha256(_store_bytes(dest)).hexdigest())
        finally:
            shutil.rmtree(tmp)

    def test_seal_without_store_is_clean_and_null(self):
        tmp, dest = _fresh_copy()
        try:
            run = _run_cli(dest, "run", "--fixture")
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(dest, "verdicts.jsonl")))
            sealed = _run_cli(dest, "seal")
            self.assertEqual(sealed.returncode, 0, sealed.stdout)
            self.assertIn("Verdicts store: none present",
                          sealed.stdout)
            doc = _read_seal(dest)
            self.assertEqual(doc["verdict"], "SEALED")
            self.assertIsNone(doc["verdicts_sha256"])
            self.assertIsNone(doc["verdicts_lines"])
        finally:
            shutil.rmtree(tmp)


# ----------------------------------------------------------------
# Finding B — record-anchored audit measurement
# ----------------------------------------------------------------

class TestRecordAnchoredMeasurement(unittest.TestCase):
    def _archive(self, tmp, entries):
        archive = Archive(os.path.join(tmp, "t.db"))
        for entry in entries:
            self.assertTrue(archive.enqueue_review(entry))
        return archive

    def test_queue_mutation_cannot_shift_the_measurement(self):
        tmp = tempfile.mkdtemp()
        try:
            archive = self._archive(
                tmp, [_entry("a:1", decided="archive")])
            rec = verdicts.record_verdict(tmp, archive, "a:1", "skip")
            self.assertEqual(rec["lane"], "audit")
            self.assertEqual(rec["machine_outcome"], "archive")
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual((m["sampled"], m["judged"],
                              m["disagreements"]), (1, 1, 1))
            # Queue maintenance rewrites the entry's decided to
            # match the verdict. The queue-based measurement would
            # now report agreement; the record-anchored one must
            # not move — the verdict judged "archive", forever.
            archive.conn.execute(
                "UPDATE review_queue SET decided = 'skip' "
                "WHERE item_id = 'a:1'")
            archive.conn.commit()
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual((m["judged"], m["disagreements"]),
                             (1, 1))
            archive.close()
        finally:
            shutil.rmtree(tmp)

    def test_judged_item_survives_queue_removal(self):
        tmp = tempfile.mkdtemp()
        try:
            archive = self._archive(
                tmp, [_entry("a:1", decided="archive"),
                      _entry("a:2", decided="skip")])
            verdicts.record_verdict(tmp, archive, "a:1", "skip")
            archive.conn.execute(
                "DELETE FROM review_queue WHERE item_id = 'a:1'")
            archive.conn.commit()
            m = verdicts.audit_measurement(tmp, archive)
            # sampled drops with the queue; the JUDGED item still
            # counts, anchored on its record alone.
            self.assertEqual((m["sampled"], m["judged"],
                              m["disagreements"]), (1, 1, 1))
            archive.close()
        finally:
            shutil.rmtree(tmp)

    def test_legacy_record_falls_back_to_the_queue(self):
        tmp = tempfile.mkdtemp()
        try:
            archive = self._archive(
                tmp, [_entry("a:1", decided="archive")])
            # A round-7d record: machine outcome stored, NO lane.
            legacy = {"ts": "2026-11-28T00:00:00Z", "item": "a:1",
                      "machine_outcome": "archive",
                      "verdict": "skip", "note": "",
                      "unknown_item": False}
            with open(os.path.join(tmp, "verdicts.jsonl"), "w",
                      encoding="utf-8") as fh:
                fh.write(json.dumps(legacy) + "\n")
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual((m["judged"], m["disagreements"]),
                             (1, 1))
            # The fallback follows the queue's CURRENT decided —
            # that is precisely the legacy behaviour, kept only
            # for records that predate the lane.
            archive.conn.execute(
                "UPDATE review_queue SET decided = 'skip' "
                "WHERE item_id = 'a:1'")
            archive.conn.commit()
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual((m["judged"], m["disagreements"]),
                             (1, 0))
            archive.close()
        finally:
            shutil.rmtree(tmp)

    def test_escalation_and_unknown_verdicts_never_count(self):
        tmp = tempfile.mkdtemp()
        try:
            archive = self._archive(
                tmp, [_entry("a:1", decided="archive"),
                      _entry("a:9", kind="escalation")])
            rec = verdicts.record_verdict(tmp, archive, "a:9",
                                          "archive")
            self.assertEqual(rec["lane"], "escalation")
            self.assertEqual(rec["machine_outcome"], "review")
            rec = verdicts.record_verdict(tmp, archive, "zz:0",
                                          "skip")
            self.assertIsNone(rec["lane"])
            self.assertIsNone(rec["machine_outcome"])
            m = verdicts.audit_measurement(tmp, archive)
            self.assertEqual(m["sampled"], 1)
            self.assertEqual(m["judged"], 0)
            self.assertIsNone(m["disagreements"])
            self.assertIsNone(m["rate"])
            archive.close()
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
