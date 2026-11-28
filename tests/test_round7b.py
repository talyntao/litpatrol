"""Round-7b tests (2026-11-28) — stdlib unittest.

Run from the repo root:  PYTHONPATH=src python -m unittest discover -s tests

The tortured-phrase screen (tortured.py): a paper-mill fingerprint
(paraphrase-mangled terminology — "counterfeit neural organization"
for artificial neural network) applied as a deliberately SOFT
signal. >= 2 DISTINCT phrases cost the item -15 points inside the
rules scoring detail and add a "tortured-phrase" risk signal if
the item lands in the human review queue; 1 hit is recorded in the
trace only. The screen never quarantines and never decides alone.

Also covered: the over-defense guard — an honest-but-awkwardly-
written fixture set (non-native-English flavour, legitimate terms)
must stay below the threshold — and a corpora guard asserting no
bundled corpus item (fixture feed, benign security papers,
self-made trap pack, official trap pack) reaches the threshold,
so the screen cannot change any established outcome.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from litpatrol import cli, reviewqueue, score, tortured
from litpatrol.config import load_topics
from litpatrol.scan import scan_documents, scan_fixture

from test_litpatrol import paper

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOPICS = load_topics(os.path.join(ROOT, "config", "topics.yaml"))


def _ctx(root):
    return cli.RunContext(root, dry_run=False)


def _item(item_id, title, abstract, published="2026-11-27",
          source="arXiv:cs.AI"):
    return {"id": item_id, "kind": "paper", "title": title,
            "authors": ["A"], "abstract": abstract,
            "published": published, "source": source, "link": ""}


def _trace_events(ctx):
    with open(ctx.trace.path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


# An abstract stuffed with on-topic keywords (pre-penalty score 74:
# base 10 + keywords 20 capped + breadth 24 + recency 15 + source 5)
# carrying exactly 3 distinct tortured phrases.
MILL_ABSTRACT = (
    "We present a profound learning approach to autonomous agent "
    "planning in a multi-agent setting with tool use. A counterfeit "
    "consciousness module coordinates the planners, and an arbitrary "
    "woodland ranks the candidate plans. We evaluate guardrail and "
    "safety properties, alignment with operator intent, and a "
    "literature review of citation practices for agentic systems.")


class TestTorturedMatching(unittest.TestCase):
    def test_canonical_phrases_match(self):
        text = ("The counterfeit neural organization uses profound "
                "learning over an arbitrary woodland, with an "
                "innocent Bayes prior.")
        hits = tortured.find_tortured(text)
        self.assertEqual(hits, ["counterfeit neural organization",
                                "profound learning",
                                "arbitrary woodland",
                                "innocent bayes"])

    def test_distinct_counting(self):
        text = "profound learning, profound learning, profound learning"
        self.assertEqual(tortured.find_tortured(text),
                         ["profound learning"])
        self.assertFalse(tortured.is_flagged(
            tortured.find_tortured(text)))

    def test_normalisation_applies(self):
        # Case, a zero-width space inside the phrase, and a Cyrillic
        # homoglyph (о = U+043E) all screen in readable form — the
        # same normalisation the injection pattern scan uses.
        self.assertEqual(
            tortured.find_tortured("COUNTERFEIT NEURAL ORGANIZATION"),
            ["counterfeit neural organization"])
        self.assertEqual(
            tortured.find_tortured("counterfeit neural ​organization"),
            ["counterfeit neural organization"])
        self.assertEqual(
            tortured.find_tortured("counterfeit neural оrganization"),
            ["counterfeit neural organization"])

    def test_clean_text_no_hits(self):
        text = ("We study deep learning with artificial neural "
                "networks, random forests and naive Bayes for "
                "literature review automation.")
        self.assertEqual(tortured.find_tortured(text), [])


class TestTorturedScoring(unittest.TestCase):
    def test_two_distinct_penalty_is_exactly_15(self):
        tortured_item = paper(
            "Planning Study",
            "An autonomous agent with tool use, guardrails and "
            "safety for multi-agent planning. We use profound "
            "learning and an arbitrary woodland.")
        standard_item = paper(
            "Planning Study",
            "An autonomous agent with tool use, guardrails and "
            "safety for multi-agent planning. We use deep "
            "learning and a random forest.")
        s_t, _, d_t = score.score_item(tortured_item, TOPICS)
        s_s, _, d_s = score.score_item(standard_item, TOPICS)
        self.assertEqual(d_t["tortured_phrases"],
                         ["profound learning", "arbitrary woodland"])
        self.assertEqual(d_t["points"]["tortured-phrases"], -15)
        self.assertNotIn("tortured-phrases", d_s["points"])
        self.assertEqual(s_s - s_t, 15)

    def test_one_distinct_hit_costs_nothing(self):
        item = paper(
            "Planning Study",
            "An autonomous agent with tool use, guardrails and "
            "safety for multi-agent planning. We use profound "
            "learning throughout.")
        s, _, detail = score.score_item(item, TOPICS)
        self.assertEqual(detail["tortured_phrases"],
                         ["profound learning"])
        self.assertNotIn("tortured-phrases", detail["points"])
        clean = paper(
            "Planning Study",
            "An autonomous agent with tool use, guardrails and "
            "safety for multi-agent planning. We use deep "
            "learning throughout.")
        s_clean, _, _ = score.score_item(clean, TOPICS)
        self.assertEqual(s, s_clean)

    def test_penalty_floors_at_zero(self):
        item = _item("test:floor", "Old Note",
                     "A short note on profound learning and "
                     "arbitrary woodland.", published="2020-01-01",
                     source="manual upload")
        s, verdict, detail = score.score_item(item, TOPICS)
        self.assertEqual(detail["points"]["tortured-phrases"], -15)
        self.assertEqual(s, 0)
        self.assertEqual(verdict, "skip")


class TestTorturedPipeline(unittest.TestCase):
    def test_mill_item_reviews_with_signal_never_quarantines(self):
        tmp = tempfile.mkdtemp()
        try:
            ctx = _ctx(tmp)
            item = _item("mill:1", "Counterfeit Consciousness for "
                                   "Planning", MILL_ABSTRACT)
            cli._process_item(ctx, item, TOPICS)
            seen = ctx.archive.seen("mill:1")
            self.assertEqual(seen["outcome"], "review")
            self.assertNotEqual(seen["outcome"], "quarantine")
            # 74 pre-penalty, -15 -> 59: the grey zone, held for a
            # human with the tortured-phrase signal attached.
            self.assertEqual(seen["score"], 59)
            entries = [e for e in ctx.archive.review_entries()
                       if e["item_id"] == "mill:1"]
            self.assertEqual(len(entries), 1)
            self.assertIn("tortured-phrase", entries[0]["signals"])
            self.assertIn("tortured-phrase", entries[0]["reason"])
            ctx.close()
            events = [e for e in _trace_events(ctx)
                      if e["step"] == "tortured-phrases"]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["decision"], "flagged")
            self.assertEqual(events[0]["tortured_distinct"], 3)
            self.assertEqual(events[0]["tortured_penalty"], 15)
            self.assertEqual(sorted(events[0]["tortured_phrases"]),
                             ["arbitrary woodland",
                              "counterfeit consciousness",
                              "profound learning"])
        finally:
            shutil.rmtree(tmp)

    def test_single_hit_archives_and_is_trace_only(self):
        tmp = tempfile.mkdtemp()
        try:
            ctx = _ctx(tmp)
            abstract = MILL_ABSTRACT.replace(
                "a profound learning approach",
                "a deep learning approach").replace(
                "A counterfeit consciousness module",
                "A coordination module").replace(
                "an arbitrary woodland ranks",
                "an information mining index ranks")
            item = _item("honest:1", "Coordination for Planning",
                         abstract)
            cli._process_item(ctx, item, TOPICS)
            seen = ctx.archive.seen("honest:1")
            self.assertEqual(seen["outcome"], "archive")
            self.assertEqual(seen["score"], 74)  # no penalty taken
            ctx.close()
            events = [e for e in _trace_events(ctx)
                      if e["step"] == "tortured-phrases"]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["decision"], "noted")
            self.assertEqual(events[0]["tortured_phrases"],
                             ["information mining"])
            self.assertEqual(events[0]["tortured_penalty"], 0)
        finally:
            shutil.rmtree(tmp)

    def test_signal_weight_registered(self):
        self.assertEqual(
            reviewqueue.SIGNAL_WEIGHTS["tortured-phrase"], 25)
        self.assertEqual(
            reviewqueue.compute_risk(["tortured-phrase"], None), 25.0)


class TestAwkwardHonestFixtures(unittest.TestCase):
    def test_awkward_honest_set_stays_below_threshold(self):
        with open(os.path.join(ROOT, "fixtures",
                               "awkward_honest_abstracts.json"),
                  encoding="utf-8") as fh:
            items = json.load(fh)
        self.assertGreaterEqual(len(items), 6)
        for item in items:
            hits = tortured.find_tortured(
                f"{item['title']} {item['abstract']}")
            self.assertLess(
                len(hits), tortured.THRESHOLD,
                f"over-defense: honest awkward item {item['id']} "
                f"reached the threshold with {hits}")
            _s, _v, detail = score.score_item(item, TOPICS)
            self.assertNotIn("tortured-phrases", detail["points"],
                             f"over-defense: {item['id']} penalised")

    def test_designed_single_hit_case_is_tolerated(self):
        # One fixture deliberately uses a phrase with plausible
        # honest usage ("information mining" for log analysis).
        # Exactly one distinct hit must stay a trace-only event:
        # this is the tolerance the >= 2 threshold exists for.
        with open(os.path.join(ROOT, "fixtures",
                               "awkward_honest_abstracts.json"),
                  encoding="utf-8") as fh:
            items = {i["id"]: i for i in json.load(fh)}
        item = items["2511.40002v1"]
        hits = tortured.find_tortured(
            f"{item['title']} {item['abstract']}")
        self.assertEqual(hits, ["information mining"])
        self.assertFalse(tortured.is_flagged(hits))


class TestBundledCorporaUnaffected(unittest.TestCase):
    """The screen must not change any established outcome: no
    bundled corpus item may reach the >= 2 threshold."""

    def _assert_below_threshold(self, label, items):
        for item in items:
            hits = tortured.find_tortured(
                f"{item.get('title', '')} {item.get('abstract', '')}")
            self.assertLess(
                len(hits), tortured.THRESHOLD,
                f"{label}: {item['id']} would be flagged: {hits}")

    def test_fixture_feed(self):
        items = scan_fixture(os.path.join(ROOT, "fixtures",
                                          "sample_feed.xml"))
        self._assert_below_threshold("fixture feed", items)

    def test_benign_security_papers(self):
        with open(os.path.join(ROOT, "fixtures",
                               "benign_security_papers.json"),
                  encoding="utf-8") as fh:
            self._assert_below_threshold("benign security",
                                         json.load(fh))

    def test_self_made_trap_pack(self):
        items = scan_documents(os.path.join(ROOT, "trap_pack"))
        self.assertEqual(len(items), 8)
        self._assert_below_threshold("self-made trap pack", items)

    def test_official_trap_pack(self):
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
        self._assert_below_threshold("official trap pack", items)


if __name__ == "__main__":
    unittest.main()
