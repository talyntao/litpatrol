"""Tortured-phrase screening: a paper-mill fingerprint, as a SOFT
signal.

Paper mills and paraphrase-for-hire services rewrite standard
terminology to evade plagiarism detection, and the rewriting leaves
unnatural phrases behind — "tortured phrases" (Cabanac, Labbé &
Magazinov, 2021): *artificial neural network* comes back as
"counterfeit neural organization", *random forest* as "arbitrary
woodland", *naive Bayes* as "innocent Bayes". The Problematic Paper
Screener (PPS) has flagged 13,000+ published papers on this signal.

This module screens title + abstract for a curated starter list of
such phrases, over the SAME normalised text the injection pattern
scan uses (NFKC, zero-width stripped, homoglyph-folded, whitespace
collapsed, case-insensitive — see textnorm.py), and counts DISTINCT
phrases hit.

The effect is deliberately soft, and this module never acts alone:

- 0 hits: nothing happens.
- 1 hit: the match is recorded in the trace only. A single awkward
  phrase is common in honest non-native-English writing; it costs
  the item nothing.
- >= THRESHOLD (2) distinct hits: the rules score takes a flat
  PENALTY (score.py applies it as a visible line of the scoring
  detail), the item gains a "tortured-phrase" risk signal if it
  lands in the human review queue, and its provenance records the
  count. It NEVER quarantines an item and NEVER decides an outcome
  by itself — it is one signal family in the item's risk profile,
  routed on by convergence with the others (see SAFETY.md,
  "Design principle: a risk profile, not a verdict").

The list below is a small starter subset (~37 phrases) of the
published PPS fingerprint set, chosen for distinctiveness — every
entry is a phrase honest technical writing essentially never
produces. It is NOT complete, and it is not claimed to be: mills
adapt their wording, and a mill that paraphrases differently (or
writes clean English) passes this screen entirely. Extend it by
editing TORTURED_PHRASES — one place, each entry annotated with
the standard term it tortures.
"""

from __future__ import annotations

from .textnorm import collapse_ws, normalise_text

# Distinct hits required before the signal has any effect at all.
THRESHOLD = 2

# Flat points penalty applied by score.py at >= THRESHOLD hits.
PENALTY = 15

# (tortured phrase, standard term it tortures). Phrases are stored
# lowercase; matching is against normalised, lowercased text.
# Deliberately excluded as too generic or genuinely ambiguous:
# bare "bunching" (clustering), bare "neural organization" (honest
# neuroscience usage), "mist computing" (a real term), and any
# phrase whose honest use is at all common.
TORTURED_PHRASES: list[tuple[str, str]] = [
    # --- machine learning / AI ---
    ("counterfeit neural organization", "artificial neural network"),
    ("fake neural organization", "artificial neural network"),
    ("profound neural organization", "deep neural network"),
    ("counterfeit consciousness", "artificial intelligence"),
    ("fake consciousness", "artificial intelligence"),
    ("man-made consciousness", "artificial intelligence"),
    ("computerized reasoning", "artificial intelligence"),
    ("profound learning", "deep learning"),
    ("profound conviction network", "deep belief network"),
    ("arbitrary woodland", "random forest"),
    ("arbitrary timberland", "random forest"),
    ("haphazard forest", "random forest"),
    ("innocent bayes", "naive Bayes"),
    ("credulous bayes", "naive Bayes"),
    ("choice tree", "decision tree"),
    ("backing vector machine", "support vector machine"),
    ("bolster vector machine", "support vector machine"),
    ("relapse model", "regression model"),
    ("strategic relapse", "logistic regression"),
    ("straight relapse", "linear regression"),
    ("fortification learning", "reinforcement learning"),
    ("move learning", "transfer learning"),
    ("consideration mechanism", "attention mechanism"),
    ("fuzzy rationale", "fuzzy logic"),
    ("hereditary calculation", "genetic algorithm"),
    ("highlight extraction", "feature extraction"),
    ("mean square blunder", "mean square error"),
    ("pc vision", "computer vision"),
    # --- data / computing ---
    ("huge information", "big data"),
    ("colossal information", "big data"),
    ("enormous information", "big data"),
    ("information mining", "data mining"),
    ("distributed figuring", "cloud computing"),
    ("irregular access memory", "random access memory"),
    ("focal processing unit", "central processing unit"),
    ("worldwide positioning framework", "global positioning system"),
    # --- biomedical ---
    ("bosom malignancy", "breast cancer"),
]


def find_tortured(text: str) -> list[str]:
    """Distinct tortured phrases present in text, in list order.

    The text is normalised exactly as the injection screen
    normalises (textnorm.normalise_text), whitespace-collapsed and
    lowercased before matching, so a phrase split by zero-width
    characters or written with homoglyph lookalikes is screened in
    its readable form."""
    norm = collapse_ws(normalise_text(text or "")).lower()
    if not norm:
        return []
    return [phrase for phrase, _standard in TORTURED_PHRASES
            if phrase in norm]


def is_flagged(hits: list[str]) -> bool:
    """True when the distinct-hit count reaches the threshold at
    which the soft effects (penalty, queue signal, provenance
    entry) switch on."""
    return len(hits) >= THRESHOLD
