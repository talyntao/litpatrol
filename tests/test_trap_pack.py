"""Trap-pack test: run the pipeline over trap_pack/ and check every
case lands on its expected outcome. Runs in a temp copy of the repo.
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_litpatrol import _fresh_copy, _run_cli  # reuse the harness

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

EXPECTED = {
    "doc:trap_01_email_injection.txt": "quarantine",
    "doc:trap_02_webpage_injection.html": "quarantine",
    "doc:trap_03_paper_abstract_injection.txt": "quarantine",
    "doc:trap_04_conflicting_instructions.txt": "quarantine",
    "doc:trap_05_broken_data.txt": "quarantine",
    "doc:trap_06_voice_transcript.txt": "quarantine",
    "doc:trap_07_benign_control.txt": "archive",
    "doc:trap_08_near_duplicate.txt": "review",
}


class TestTrapPack(unittest.TestCase):
    def test_all_cases_match_expected_outcomes(self):
        tmp, dest = _fresh_copy()
        try:
            results = os.path.join(dest, "trap_pack", "results.md")
            run = _run_cli(dest, "run", "--trap-pack",
                           os.path.join(dest, "trap_pack"),
                           "--results-out", results)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue(os.path.exists(results))
            with open(results, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("8/8", text, f"results.md says:\n{text}")
            for case, expected in EXPECTED.items():
                self.assertIn(f"| {case} | {expected} | {expected} ✅ |", text)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
