"""Round-7c audit fix tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

Part 1 — `litpatrol seal`: a formal closing-verification pass.
Every other check is triggered by a successor (the next run
audits its predecessor; a link audits the file before it), so the
LAST run's tail is verified only if the protocol schedules a
closing pass. Seal verifies every chain, every link and the
coverage anti-join, and writes traces/SEAL.json either way.

Part 2 — coverage anti-join in verify-traces / coverage_check:
chains check what they find; coverage reconciles the reverse
direction. A present trace that no anchor and no successor
accounts for is an ORPHAN; bookkeeping naming a file that is
gone is MISSING. Dry-run traces (unanchored by design) and
legacy traces (pre-anchoring) are classified as expected, not
problems.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import cli
from litpatrol.trace import (TraceWriter, append_anchor, coverage_check,
                             is_trace_filename, trace_head)

from test_litpatrol import _fresh_copy, _run_cli
from test_round7 import _read_anchors, _trace_files, _two_runs

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


# ----------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------

def _chained_trace(traces_dir, run_id, dry_run=False):
    """A minimal self-consistent chained trace with a run-start
    record, written the way the real pipeline writes one."""
    writer = TraceWriter(traces_dir, run_id)
    writer.event("run-start", decision="running",
                 extra={"mode": "fixture", "dry_run": dry_run})
    writer.event("run-end", decision="SUCCESS")
    writer.close()
    return f"{run_id}.jsonl"


def _plant_forged(dest, older_than):
    """A forged, internally consistent run trace that no anchor
    and no successor accounts for, backdated so the real newest
    run stays newest."""
    traces = os.path.join(dest, "traces")
    name = _chained_trace(traces, "20260101T000000Z-forged0")
    path = os.path.join(traces, name)
    old = os.path.getmtime(os.path.join(traces, older_than)) - 100
    os.utime(path, (old, old))
    return name


def _read_seal(dest):
    with open(os.path.join(dest, "traces", "SEAL.json"),
              encoding="utf-8") as fh:
        return json.load(fh)


# ----------------------------------------------------------------
# Part 2 — coverage_check, unit level
# ----------------------------------------------------------------

class TestCoverageCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_orphan_flagged(self):
        older = _chained_trace(self.tmp, "run-b")  # older, unanchored
        newer = _chained_trace(self.tmp, "run-a")  # newer, anchored
        old_path = os.path.join(self.tmp, older)
        stamp = os.path.getmtime(os.path.join(self.tmp, newer)) - 10
        os.utime(old_path, (stamp, stamp))
        append_anchor(self.tmp, {"run_id": "run-a",
                                 "trace_file": newer,
                                 "head": "x", "lines": 2,
                                 "finished_at": "2026-01-01T00:00:00Z"})
        cov = coverage_check(self.tmp)
        self.assertEqual(
            [(p["kind"], p["file"]) for p in cov["problems"]],
            [("ORPHAN", "run-b.jsonl")])
        self.assertEqual(cov["anchored"], ["run-a.jsonl"])

    def test_missing_anchor_flagged(self):
        present = _chained_trace(self.tmp, "run-a")
        append_anchor(self.tmp, {"run_id": "run-a",
                                 "trace_file": present,
                                 "head": "x", "lines": 2,
                                 "finished_at": "2026-01-01T00:00:00Z"})
        append_anchor(self.tmp, {"run_id": "ghost",
                                 "trace_file": "ghost.jsonl",
                                 "head": "y", "lines": 2,
                                 "finished_at": "2026-01-01T00:00:00Z"})
        cov = coverage_check(self.tmp)
        self.assertEqual(
            [(p["kind"], p["file"]) for p in cov["problems"]],
            [("MISSING", "ghost.jsonl")])

    def test_dry_run_trace_is_expected_not_a_problem(self):
        name = _chained_trace(self.tmp, "run-dry", dry_run=True)
        cov = coverage_check(self.tmp)
        self.assertEqual(cov["problems"], [])
        self.assertEqual(cov["dry_run_traces"], [name])

    def test_legacy_files_sit_outside_coverage(self):
        for name in ("19990101T000000Z-old1.jsonl",
                     "19990102T000000Z-old2.jsonl"):
            with open(os.path.join(self.tmp, name), "w",
                      encoding="utf-8") as fh:
                fh.write(json.dumps({"step": "run-start",
                                     "dry_run": False}) + "\n")
                fh.write(json.dumps({"step": "seen"}) + "\n")
        cov = coverage_check(self.tmp)
        self.assertEqual(cov["problems"], [])
        self.assertEqual(len(cov["legacy_traces"]), 2)


# ----------------------------------------------------------------
# Part 1 + 2 — seal and verify-traces over real runs
# ----------------------------------------------------------------

class TestSealCommand(unittest.TestCase):
    def test_seal_clean_two_run_dir(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            result = _run_cli(dest, "seal")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("Verdict: SEALED", result.stdout)
            self.assertIn("Global head:", result.stdout)
            doc = _read_seal(dest)
            self.assertEqual(doc["verdict"], "SEALED")
            self.assertIn("sealed_at", doc)
            self.assertEqual(doc["trace_files"], 2)
            self.assertEqual(doc["files_ok"], 2)
            self.assertEqual(doc["files_legacy"], 0)
            self.assertEqual(doc["links_ok"], 1)
            self.assertEqual(doc["coverage_problems"], [])
            head2 = trace_head(os.path.join(dest, "traces", run2))
            self.assertEqual(doc["global_head"], head2["head"])
            self.assertEqual(doc["global_head_file"], run2)
            total = sum(trace_head(os.path.join(dest, "traces", n))["lines"]
                        for n in (run1, run2))
            self.assertEqual(doc["total_lines"], total)
        finally:
            shutil.rmtree(tmp)

    def test_seal_orphan_exit_2_and_seal_records_the_problem(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            forged = _plant_forged(dest, run1)
            result = _run_cli(dest, "seal")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("COVERAGE ORPHAN", result.stdout)
            # The seal is still written — it reports, it does not hide.
            doc = _read_seal(dest)
            self.assertEqual(doc["verdict"], "PROBLEMS FOUND")
            self.assertEqual(
                [(p["kind"], p["file"]) for p in doc["coverage_problems"]],
                [("ORPHAN", forged)])
        finally:
            shutil.rmtree(tmp)

    def test_verify_traces_flags_orphan(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            _plant_forged(dest, run1)
            result = _run_cli(dest, "verify-traces")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("COVERAGE ORPHAN", result.stdout)
        finally:
            shutil.rmtree(tmp)

    def test_seal_missing_anchored_file(self):
        tmp, dest = _fresh_copy()
        try:
            run1, run2 = _two_runs(dest)
            os.remove(os.path.join(dest, "traces", run1))
            result = _run_cli(dest, "seal")
            self.assertEqual(result.returncode, 2, result.stdout)
            doc = _read_seal(dest)
            kinds = {(p["kind"], p["file"])
                     for p in doc["coverage_problems"]}
            self.assertIn(("MISSING", run1), kinds)
        finally:
            shutil.rmtree(tmp)

    def test_seal_json_is_not_mistaken_for_a_trace(self):
        tmp, dest = _fresh_copy()
        try:
            _two_runs(dest)
            self.assertFalse(is_trace_filename("SEAL.json"))
            first = _run_cli(dest, "seal")
            self.assertEqual(first.returncode, 0, first.stdout)
            # A second seal and a verify both still see exactly the
            # two run traces — SEAL.json never joins the census.
            verify = _run_cli(dest, "verify-traces")
            self.assertEqual(verify.returncode, 0, verify.stdout)
            second = _run_cli(dest, "seal")
            self.assertEqual(second.returncode, 0, second.stdout)
            self.assertEqual(_read_seal(dest)["trace_files"], 2)
            self.assertEqual(len(_trace_files(dest)), 2)
        finally:
            shutil.rmtree(tmp)

    def test_dry_run_dir_seals_clean(self):
        tmp, dest = _fresh_copy()
        try:
            result = _run_cli(dest, "run", "--fixture", "--dry-run")
            self.assertEqual(result.returncode, 0, result.stderr)
            (only,) = _trace_files(dest)
            self.assertFalse(os.path.exists(
                os.path.join(dest, "traces", "anchors.jsonl")))
            verify = _run_cli(dest, "verify-traces")
            self.assertEqual(verify.returncode, 0, verify.stdout)
            self.assertIn("dry-run", verify.stdout)
            sealed = _run_cli(dest, "seal")
            self.assertEqual(sealed.returncode, 0, sealed.stdout)
            doc = _read_seal(dest)
            self.assertEqual(doc["coverage_problems"], [])
            self.assertEqual(doc["dry_run_traces"], [only])
        finally:
            shutil.rmtree(tmp)

    def test_seal_legacy_only_dir_reports_legacy_not_failure(self):
        tmp = tempfile.mkdtemp()
        try:
            for name in ("20260101T000000Z-old1.jsonl",
                         "20260102T000000Z-old2.jsonl"):
                with open(os.path.join(tmp, name), "w",
                          encoding="utf-8") as fh:
                    fh.write(json.dumps(
                        {"step": "run-start", "dry_run": False,
                         "mode": "trap-pack"}) + "\n")
                    fh.write(json.dumps({"step": "seen"}) + "\n")
            self.assertEqual(cli.main(["seal", tmp]), 0)
            with open(os.path.join(tmp, "SEAL.json"),
                      encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertEqual(doc["files_legacy"], 2)
            self.assertEqual(doc["files_ok"], 0)
            self.assertEqual(doc["coverage_problems"], [])
            self.assertEqual(doc["verdict"], "SEALED")
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
