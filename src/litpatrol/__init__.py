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
