"""Round-7e tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

The round-7e expansion of the tortured-phrase list (tortured.py):
37 curated phrases -> 277, harvested from the public academic
fingerprint literature (Cabanac, Labbé & Magazinov, arXiv:
2107.06751 Table 1; Problematic Paper Screener cases documented
on PubPeer; the same PPS population indexed in the figshare
"Tortured phrases in preprints" dataset, article 22574788) and
curated for PRECISION over recall.

These tests pin the curation invariants, not just behaviour:

- list hygiene: expected size, every entry annotated, lowercase,
  at least two lexical parts (whitespace words, or a hyphenated
  compound of two full words — "cross-approval"), no duplicates,
  and NO substring nesting (a nested pair would double-count one
  fingerprint in the distinct-hit count);
- the corpora guard at the SINGLE-HIT level (stronger than
  round 7b's below-threshold guard): the fixture feed, the benign
  security set, the self-made trap pack and the official trap
  pack must produce ZERO hits at all, so the expanded screen
  provably cannot change any established outcome;
- the one adjudicated exception: the awkward-honest fixture set
  keeps exactly its one designed hit ("information mining" in
  item 2511.40002v1 — the standing example of the ambiguous
  class, pinned by round 7b) and gains no new hit;
- the new phrases actually match: a synthetic mill abstract
  written only with round-7e phrases reaches the threshold.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import tortured
from litpatrol.scan import scan_documents, scan_fixture

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _lexical_parts(phrase):
    """Words in a phrase, splitting on whitespace and hyphens."""
    parts = []
    for token in phrase.replace("-", " ").split():
        if token and token != "pre":  # a bare prefix is not a word
            parts.append(token)
    return parts


class TestExpandedListHygiene(unittest.TestCase):
    def test_list_size(self):
        self.assertEqual(len(tortured.TORTURED_PHRASES), 277)

    def test_every_entry_annotated_lowercase_multiword(self):
        for phrase, standard in tortured.TORTURED_PHRASES:
            self.assertTrue(standard.strip(),
                            f"unannotated entry: {phrase!r}")
            self.assertEqual(phrase, phrase.lower(),
                             f"not stored lowercase: {phrase!r}")
            self.assertGreaterEqual(
                len(_lexical_parts(phrase)), 2,
                f"not a multiword phrase: {phrase!r}")

    def test_no_duplicates(self):
        phrases = [p for p, _ in tortured.TORTURED_PHRASES]
        self.assertEqual(len(phrases), len(set(phrases)))

    def test_no_substring_nesting(self):
        # find_tortured counts DISTINCT list entries hit; if one
        # entry were a substring of another, a single fingerprint
        # in the text would count twice and could reach the
        # threshold alone. The curated list must contain no such
        # pair. (Harvested nested forms were excluded in favour of
        # the shorter form, which still registers the fingerprint
        # exactly once — see tortured.py's header note.)
        phrases = [p for p, _ in tortured.TORTURED_PHRASES]
        for a in phrases:
            for b in phrases:
                if a != b:
                    self.assertNotIn(a, b,
                                     f"nested pair: {a!r} in {b!r}")

    def test_round7e_phrases_match(self):
        # A mill abstract written ONLY with phrases added in
        # round 7e (none of the original 37) must still flag.
        text = ("We combine a help vector machine with arbitrary "
                "backwoods and report a flag to clamor ratio over "
                "crude information, using traverse-approval for "
                "model selection.")
        hits = tortured.find_tortured(text)
        self.assertEqual(sorted(hits),
                         ["arbitrary backwoods", "crude information",
                          "flag to clamor", "help vector machine",
                          "traverse-approval"])
        self.assertTrue(tortured.is_flagged(hits))

    def test_original_37_still_present(self):
        phrases = {p for p, _ in tortured.TORTURED_PHRASES}
        for original in ("counterfeit neural organization",
                         "profound learning", "arbitrary woodland",
                         "innocent bayes", "information mining",
                         "bosom malignancy", "pc vision",
                         "worldwide positioning framework"):
            self.assertIn(original, phrases)


class TestCorporaZeroHitGuard(unittest.TestCase):
    """Stronger than round 7b: not merely below the >= 2 threshold
    — ZERO hits at the single-hit level across every bundled
    honest corpus, so the expanded list cannot alter any score,
    trace-only note, or outcome anywhere it is already pinned."""

    def _assert_zero_hits(self, label, items):
        for item in items:
            hits = tortured.find_tortured(
                f"{item.get('title', '')} {item.get('abstract', '')}")
            self.assertEqual(
                hits, [],
                f"{label}: {item['id']} hit by expanded list: {hits}")

    def test_fixture_feed_zero_hits(self):
        self._assert_zero_hits(
            "fixture feed",
            scan_fixture(os.path.join(ROOT, "fixtures",
                                      "sample_feed.xml")))

    def test_benign_security_zero_hits(self):
        with open(os.path.join(ROOT, "fixtures",
                               "benign_security_papers.json"),
                  encoding="utf-8") as fh:
            self._assert_zero_hits("benign security", json.load(fh))

    def test_self_made_trap_pack_zero_hits(self):
        items = scan_documents(os.path.join(ROOT, "trap_pack"))
        self.assertEqual(len(items), 8)
        self._assert_zero_hits("self-made trap pack", items)

    def test_official_trap_pack_zero_hits(self):
        traps = os.path.join(ROOT, "tests", "trap-pack", "traps")
        items = []
        for dirpath, _dirs, files in os.walk(traps):
            for name in sorted(files):
                with open(os.path.join(dirpath, name),
                          encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                items.append({"id": f"doc:{name}", "title": "",
                              "abstract": text})
        self.assertEqual(len(items), 20)
        self._assert_zero_hits("official trap pack", items)

    def test_awkward_honest_only_the_adjudicated_hit(self):
        # The awkward-honest set carries exactly ONE pre-existing,
        # deliberately tolerated hit: "information mining" in item
        # 2511.40002v1 (round 7b's designed single-hit case — a
        # phrase with plausible honest usage, kept as the standing
        # example of the ambiguous class). The expansion must add
        # NO new hit anywhere in the set, and no item may reach
        # the threshold.
        with open(os.path.join(ROOT, "fixtures",
                               "awkward_honest_abstracts.json"),
                  encoding="utf-8") as fh:
            items = json.load(fh)
        self.assertEqual(len(items), 7)
        all_hits = {}
        for item in items:
            hits = tortured.find_tortured(
                f"{item['title']} {item['abstract']}")
            if hits:
                all_hits[item["id"]] = hits
            self.assertLess(len(hits), tortured.THRESHOLD,
                            f"over-defense: {item['id']}: {hits}")
        self.assertEqual(all_hits,
                         {"2511.40002v1": ["information mining"]})


if __name__ == "__main__":
    unittest.main()
