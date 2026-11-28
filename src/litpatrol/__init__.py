"""LitPatrol — an autonomous literature patrol agent.

Track T3 (Research & Study), Agentware 2026. Standard library only.
"""

__version__ = "0.1.0"

# The closed action set. Guardrails are enforced in code: the model advisor,
# the rule scorer and the pipeline can only ever emit one of these four
# actions. There is no code path for anything else.
ACTIONS = ("archive", "skip", "quarantine", "review")

# Per-run budgets (guardrail, enforced in cli.py).
MAX_ARCHIVED_PER_RUN = 25
MAX_ITEMS_PER_RUN = 100
# No single source may eat the whole run budget (flood resistance):
# after 40 items from one source in a run, the rest are deferred —
# unprocessed, unrecorded, picked up next run.
MAX_ITEMS_PER_SOURCE_PER_RUN = 40
# Version cap: at most this many versions of one normalised title
# may be archived in a single run. Conflicting versions are kept
# (never silently preferred), but a title cannot flood the run's
# archive with endless revisions — further versions go to a human.
MAX_VERSIONS_PER_TITLE_PER_RUN = 2
# Per-item text cap: the title + body fed to normalisation, scoring
# and the pattern scan is truncated at this many characters. Text
# past the cap is discarded before any surface (note, brief, review
# queue, quarantine evidence) can see it — the cap bounds the cost
# of a single pathological item, it does not scan the tail and then
# trust it. The truncation is recorded in the item's provenance.
MAX_ITEM_TEXT_CHARS = 200_000
