"""Tortured-phrase screening: a paper-mill fingerprint, as a SOFT
signal.

Paper mills and paraphrase-for-hire services rewrite standard
terminology to evade plagiarism detection, and the rewriting leaves
unnatural phrases behind — "tortured phrases" (Cabanac, Labbé &
Magazinov, 2021): *artificial neural network* comes back as
"counterfeit neural organization", *random forest* as "arbitrary
woodland", *naive Bayes* as "innocent Bayes". The Problematic Paper
Screener (PPS) has flagged 13,000+ published papers on this signal.

This module screens title + abstract for a curated list of such
phrases, over the SAME normalised text the injection pattern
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

The list below began as a small starter subset (37 phrases) of
the published PPS fingerprint set and was expanded in round 7e
(2026-11-28) to 277 phrases harvested from the public academic
sources named in the attribution note above TORTURED_PHRASES.
Every entry was chosen for distinctiveness — a phrase honest
technical writing essentially never produces — and verified to
produce zero hits across this repository's bundled honest corpora
at the single-hit level. The list is still NOT complete, and it
is not claimed to be: it widens coverage of KNOWN mill
fingerprints only. Mills adapt their wording, and a mill that
paraphrases differently (or writes clean English) passes this
screen entirely. Extend it by editing TORTURED_PHRASES — one
place, each entry annotated with the standard term it tortures.
"""

from __future__ import annotations

from .textnorm import collapse_ws, normalise_text

# Distinct hits required before the signal has any effect at all.
THRESHOLD = 2

# Flat points penalty applied by score.py at >= THRESHOLD hits.
PENALTY = 15

# (tortured phrase, standard term it tortures). Phrases are stored
# lowercase; matching is against normalised, lowercased text.
#
# Sources and attribution (round 7e expansion, 2026-11-28). The
# phrases are drawn from the published paper-mill fingerprint
# literature: Cabanac, Labbé & Magazinov, "Tortured phrases: A
# dubious writing style emerging in science" (arXiv:2107.06751,
# Table 1 — including the alternation patterns that table itself
# specifies, e.g. the signal-to-noise and ant-colony families),
# and individual Problematic Paper Screener (PPS) cases documented
# on PubPeer, where the flagged phrases are tabulated against the
# established terms they torture. The same PPS fingerprint
# population is indexed in Teixeira da Silva, "'Tortured phrases'
# in preprints" (figshare, article 22574788). This list is a
# CURATED SUBSET of that public material, selected for precision:
# every entry is a distinctive multiword phrase whose occurrence
# in an honest abstract is implausible, every entry produces zero
# hits across this repository's bundled honest corpora, and no
# entry is a substring of another (a nested pair would
# double-count a single fingerprint).
#
# Deliberately excluded as too generic or genuinely ambiguous:
# bare "bunching" (clustering), bare "neural organization" and
# "brain organization" (honest neuroscience usage), "mist
# computing" (a real term), "directed learning" and "solo
# learning" (genuine pedagogy terms), "versatile organization"
# and "organization association" (plausible honest prose),
# "irregular subspace" (legitimate in anomaly detection, per the
# PPS case notes themselves), single words and single-token
# prefix forms ("exactness", "pre-preparing", "pre-handling"),
# the canonical "signal to noise" family forms in "-to noise"
# (too close to the established term itself), and harvested forms
# that contain another listed phrase as a substring — e.g. "mean
# square mistake" over the listed "square mistake", or
# "human-made consciousness" over the listed "man-made
# consciousness": the shorter form still registers the
# fingerprint, exactly once. One listed phrase is deliberately
# borderline and kept as the standing example of the ambiguous
# class: "information mining" (a plausible honest variant of
# "data mining") — it can only ever be a free single hit.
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
    ("gullible bayes", "naive Bayes"),
    ("sincere bayes", "naive Bayes"),
    ("assistance vector machine", "support vector machine"),
    ("help vector machine", "support vector machine"),
    ("reinforce vector machine", "support vector machine"),
    ("underpins vector machine", "support vector machine"),
    ("support vector relapse", "support vector regression"),
    ("direct relapse", "linear regression"),
    ("calculated relapse", "logistic regression"),
    ("arbitrary backwoods", "random forest"),
    ("arbitrary lush territory", "random forest"),
    ("irregular backwoods", "random forest"),
    ("irregular timberland", "random forest"),
    ("irregular lush territory", "random forest"),
    ("irregular woodland", "random forest"),
    ("arbitrary decision woodlands", "random decision forests"),
    ("boundary trees", "decision trees"),
    ("convolutional neural system", "convolutional neural network"),
    ("convolution brain network", "convolutional neural network"),
    ("convolution brain organization", "convolutional neural network"),
    ("artificial brain organization", "artificial neural network"),
    ("artificial brain association", "artificial neural network"),
    ("completely associated layer", "fully connected layer"),
    ("totally connected layer", "fully connected layer"),
    ("covered-up layer", "hidden layer"),
    ("secret layer", "hidden layer"),
    ("yield layer", "output layer"),
    ("direct layers", "linear layers"),
    ("consideration system", "attention mechanism"),
    ("inadequate self-considerations", "sparse self-attention"),
    ("administered learning", "supervised learning"),
    ("regulated learning", "supervised learning"),
    ("managed picking up", "supervised learning"),
    ("unaided learning", "unsupervised learning"),
    ("self-managed learning", "self-supervised learning"),
    ("self-administered methods", "self-supervised methods"),
    ("self-trained learning", "self-taught learning"),
    ("solo component learning", "unsupervised feature learning"),
    ("unaided portrayal learning", "unsupervised feature learning"),
    ("frail supervision", "weak supervision"),
    ("administered adjusting", "supervised fine-tuning"),
    ("regulated preparing", "supervised training"),
    ("unaided pre-preparing", "unsupervised pre-training"),
    ("exchange learning", "transfer learning"),
    ("exchange training", "transfer learning"),
    ("profound training", "deep learning"),
    ("profound convolutional", "deep convolutional (neural network)"),
    ("ai calculation", "machine learning algorithm"),
    ("computer-based intelligence", "artificial intelligence"),
    ("man-made brainpower", "artificial intelligence"),
    ("manmade brainpower", "artificial intelligence"),
    ("fake brainpower", "artificial intelligence"),
    ("machine interpretation", "machine translation"),
    ("regular language preparing", "natural language processing"),
    ("normal language handling", "natural language processing"),
    ("component extraction", "feature extraction"),
    ("separating highlights", "feature extraction"),
    ("component determination", "feature selection"),
    ("element determination", "feature selection"),
    ("highlight choice", "feature selection"),
    ("highlight determination", "feature selection"),
    ("recursive element disposal", "recursive feature elimination"),
    ("recursive component disposal", "recursive feature elimination"),
    ("adjusted recursive component end", "modified recursive feature elimination"),
    ("altered recursive element end", "modified recursive feature elimination"),
    ("disarray grid", "confusion matrix"),
    ("disarray lattice", "confusion matrix"),
    ("disarray network", "confusion matrix"),
    ("disordered network", "confusion matrix"),
    ("bogus positive", "false positive"),
    ("bogus negative", "false negative"),
    ("square mistake", "squared error"),
    ("squared blunder", "squared error"),
    ("mean outright mistake", "mean absolute error"),
    ("mean outright blunder", "mean absolute error"),
    ("mean supreme mistake", "mean absolute error"),
    ("mean supreme blunder", "mean absolute error"),
    ("traverse-approval", "cross-validation"),
    ("cross-approval", "cross-validation"),
    ("k-closest neighbors", "K-nearest neighbors"),
    ("angle upgraded trees", "gradient boosted trees"),
    ("head part investigation", "principal component analysis"),
    ("dimensionality decrease", "dimensionality reduction"),
    ("fluffy c implies", "fuzzy C-means"),
    ("fluffy rationale", "fuzzy logic"),
    ("molecule swarm", "particle swarm optimization"),
    ("sigmoid crushing capacity", "sigmoid activation function"),
    ("actuation capability", "activation function"),
    ("double cross-entropy", "binary cross-entropy"),
    ("speculation capacity", "generalization ability"),
    ("acknowledgment exactness", "recognition accuracy"),
    ("expectation exactness", "prediction accuracy"),
    ("high exactness", "high accuracy"),
    ("prescient model", "predictive model"),
    ("propounded model", "proposed model"),
    ("arrangement calculation", "classification algorithm"),
    ("characterization execution", "classification performance"),
    ("text arrangement", "text classification"),
    ("directed grouping procedures", "supervised clustering algorithms"),
    ("managed order techniques", "supervised classification techniques"),
    ("downstream errand", "downstream task"),
    ("assignment explicit dataset", "task-specific dataset"),
    ("hyper boundaries", "hyperparameters"),
    ("limit esteem", "threshold value"),
    ("arbitrary esteem", "random value"),
    ("irregular esteem", "random value"),
    ("irregular worth", "random value"),
    ("irregular request", "random order"),
    ("k esteem", "K value"),
    ("r2 esteem", "R2 value"),
    ("neural associations", "neural networks"),
    ("tensor stream", "TensorFlow"),
    ("engineered minority over-examining procedure", "synthetic minority oversampling technique (SMOTE)"),
    ("larger part weighted minority over-testing method", "majority weighted minority oversampling technique (MWMOTE)"),
    ("irregular over-testing models", "random over-sampling examples (ROSE)"),

    # --- data / computing ---
    ("huge information", "big data"),
    ("colossal information", "big data"),
    ("enormous information", "big data"),
    ("information mining", "data mining"),
    ("distributed figuring", "cloud computing"),
    ("irregular access memory", "random access memory"),
    ("focal processing unit", "central processing unit"),
    ("worldwide positioning framework", "global positioning system"),
    ("immense information", "big data"),
    ("enormous data", "big data"),
    ("crude information", "raw data"),
    ("info information", "input data"),
    ("pre-handled information", "pre-processed data"),
    ("informational collection", "dataset"),
    ("informational index", "dataset"),
    ("named information", "labeled data"),
    ("preparation dataset", "training dataset"),
    ("preparation information", "training data"),
    ("preparation set", "training set"),
    ("preparing information", "training data"),
    ("preparing pictures", "training images"),
    ("preparing clusters", "training batches"),
    ("preparation bunches", "training batches"),
    ("preparation clumps", "training batches"),
    ("pre-prepared model", "pre-trained model"),
    ("pre-prepared loads", "pre-trained weights"),
    ("pre-getting ready methodologies", "pre-training methodologies"),
    ("information stockroom", "data warehouse"),
    ("information distribution center", "data warehouse"),
    ("haze figuring", "cloud computing"),
    ("vapor processing", "cloud computing"),
    ("elite figuring", "high performance computing"),
    ("designs preparing unit", "graphics processing unit"),
    ("focal preparing unit", "central processing unit"),
    ("work process motor", "workflow engine"),
    ("arbitrary get right of passage", "random access"),
    ("irregular get right of passage", "random access"),
    ("worldwide parameters", "global parameters"),
    ("organization ambush", "network attack"),
    ("organization assault", "network attack"),
    ("digital assault", "cyber attack"),
    ("interruption discovery", "intrusion detection"),
    ("interruption location", "intrusion detection"),
    ("programmed location framework", "automatic detection system"),
    ("start to finish framework", "end-to-end system"),
    ("article arranged programming", "object-oriented programming"),
    ("distinguishing proof", "identification"),
    ("recognizable proof", "identification"),
    ("licensed innovation", "intellectual property"),
    ("condition of the workmanship", "state of the art"),

    # --- signals / energy / physics ---
    ("motion to clamor", "signal-to-noise ratio"),
    ("motion to commotion", "signal-to-noise ratio"),
    ("flag to clamor", "signal-to-noise ratio"),
    ("flag to commotion", "signal-to-noise ratio"),
    ("indicator to clamor", "signal-to-noise ratio"),
    ("indicator to commotion", "signal-to-noise ratio"),
    ("sign to clamor", "signal-to-noise ratio"),
    ("sign to commotion", "signal-to-noise ratio"),
    ("signal to clamor", "signal-to-noise ratio"),
    ("signal to commotion", "signal-to-noise ratio"),
    ("salt and peppers commotion", "salt and pepper noise"),
    ("salt and peppers clamor", "salt and pepper noise"),
    ("radio recurrence", "radio frequency"),
    ("inertial estimation unit", "inertial measurement unit"),
    ("leftover vitality", "remaining energy"),
    ("territorial normal vitality", "local average energy"),
    ("motor vitality", "kinetic energy"),
    ("vitality utilization", "energy use"),
    ("sun oriented energy", "solar energy"),
    ("sun powered cells", "solar cells"),
    ("sun-oriented cell", "solar cell"),

    # --- optimisation / metaheuristics ---
    ("subterranean insect state", "ant colony"),
    ("subterranean insect province", "ant colony"),
    ("subterranean insect area", "ant colony"),
    ("subterranean insect region", "ant colony"),
    ("subterranean insect settlement", "ant colony"),
    ("underground creepy crawly state", "ant colony"),
    ("underground creepy crawly province", "ant colony"),
    ("underground creepy crawly area", "ant colony"),
    ("underground creepy crawly region", "ant colony"),
    ("underground creepy crawly settlement", "ant colony"),
    ("individual computerized collaborator", "personal digital assistant"),

    # --- biomedical / imaging ---
    ("bosom malignancy", "breast cancer"),
    ("bosom peril", "breast cancer"),
    ("bosom disease", "breast cancer"),
    ("alzheimer's infection", "Alzheimer's disease"),
    ("parkinson's infection", "Parkinson's disease"),
    ("parkinson's sickness", "Parkinson's disease"),
    ("kidney disappointment", "kidney failure"),
    ("invulnerable framework", "immune system"),
    ("facial acknowledgement", "face recognition"),
    ("discourse acknowledgement", "voice recognition"),
    ("picture acknowledgment", "image recognition"),
    ("picture grouping", "image classification"),
    ("picture characterization", "image classification"),
    ("picture highlights", "image features"),
    ("information picture", "input image"),
    ("clinical picture examination", "medical image analysis"),
    ("district of intrigue", "region of interest"),
    ("middle filter", "median filter"),
    ("pixel esteems", "pixel values"),
    ("shading pictures", "color images"),
    ("thorax x-beam", "chest X-ray"),
    ("agent chest x-beam", "representative chest X-ray"),
    ("thoracic radiographic pictures", "chest X-ray images"),
    ("variation from the norm confinement", "abnormality localization"),
    ("polymerase chain response", "polymerase chain reaction"),
    ("extravagant severe respirational impairment", "severe acute respiratory syndrome"),
    ("serious intense respirational condition", "severe acute respiratory syndrome"),
    ("middle east respiratory condition", "Middle East respiratory syndrome"),
    ("severe respirational pain disorder", "acute respiratory distress syndrome"),
    ("covid-19 trial caskets", "COVID-19 test kits"),
    ("ailment determination", "disease detection"),
    ("medication conveyance", "drug delivery"),
    ("attractive resonance imaging", "magnetic resonance imaging"),
    ("ribonucleic corrosive", "ribonucleic acid"),
    ("world wellbeing association", "World Health Organization"),
    ("wise symptomatic frameworks", "smart diagnostic systems"),
    ("compact organization illustrations", "Portable Network Graphics (PNG)"),
    ("kaggle people group", "Kaggle community"),

    # --- chemistry / materials / agriculture ---
    ("oxalic corrosive", "oxalic acid"),
    ("ozone harming substance", "ozone-depleting substance"),
    ("progress metal", "transition metal"),
    ("utilitarian gatherings", "functional groups"),
    ("van der waals powers", "van der Waals forces"),
    ("pi-pi collaborations", "pi-pi interactions"),
    ("platinum-bunch metals", "platinum-group metals"),
    ("ignition combination", "combustion synthesis"),
    ("arrangement ignition amalgamation", "solution combustion synthesis"),
    ("center shell nanoparticles", "core-shell nanoparticles"),
    ("nano helped gadget", "nanotechnology device"),
    ("soil dampness sensors", "soil moisture sensors"),
    ("brilliant field the board", "smart field management"),
    ("savvy city", "smart city"),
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
