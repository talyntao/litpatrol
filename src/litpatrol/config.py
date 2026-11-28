"""Minimal config loading (stdlib only — no PyYAML dependency).

The shipped config files use a deliberately small YAML subset:
  - top-level ``key: value`` scalars
  - top-level ``key:`` followed by ``  - item`` lists
  - flat ``topic: keyword, keyword, ...`` maps (topics.yaml)

Anything outside that subset raises ValueError at load time, loudly,
instead of silently misconfiguring a run.
"""

from __future__ import annotations

import os


def _scalar(value: str):
    value = value.strip()
    if value in ("", "~", "null"):
        return None
    if value == "[]":
        return []
    if value in ("true", "True"):
        return True
    if value in ("false", "False"):
        return False
    if value.startswith(("[", "{")):
        raise ValueError(f"inline collections are not supported: {value!r}")
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_simple_yaml(text: str) -> dict:
    """Parse the small YAML subset used by config/*.yaml."""
    result: dict = {}
    current_key: str | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.startswith(" ") or line.startswith("\t"):
            stripped = line.strip()
            if stripped.startswith("- "):
                if current_key is None:
                    raise ValueError(f"list item without a key: {raw!r}")
                result.setdefault(current_key, []).append(_scalar(stripped[2:]))
                continue
            # Nested maps are outside the supported subset; fail loudly.
            raise ValueError(f"unsupported indented line: {raw!r}")
        if ":" not in line:
            raise ValueError(f"unsupported line (no ':'): {raw!r}")
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if value == "":
            current_key = key
            result[key] = []
        else:
            current_key = None
            result[key] = _scalar(value)
    # A key that opened a section but got no items is an empty list; a
    # topics-style file has no sections, so nothing to fix up.
    return result


def load_yaml(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return parse_simple_yaml(fh.read())


def load_topics(path: str) -> dict[str, list[str]]:
    """topics.yaml: ``topic-name: keyword, keyword, ...`` — flat map."""
    raw = load_yaml(path)
    topics: dict[str, list[str]] = {}
    for name, value in raw.items():
        if value is None:
            topics[name] = []
        elif isinstance(value, str):
            topics[name] = [kw.strip().lower() for kw in value.split(",") if kw.strip()]
        else:
            raise ValueError(f"topic {name!r} must be a comma-separated string")
    return topics


def project_root() -> str:
    """Repo root: two levels above this file's package (src/litpatrol -> root)."""
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def data_dir(root: str) -> str:
    return os.path.join(root, "data")
