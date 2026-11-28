"""Dedupe + archive state (SQLite).

Identity: arXiv ID / DOI / document filename, plus a normalised-title
hash. An item already seen by ID is a duplicate (skip). A new ID whose
normalised title matches an archived title, or whose title similarity to
an archived title is >= 0.90, is a near-duplicate (review, never silently
archived twice).

Every processed item is recorded with its outcome, which is what makes
re-runs idempotent: a crashed run reprocesses the same items next time
and the DB stops any double archive.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import sqlite3

from .scan import normalise_title

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    item_id    TEXT PRIMARY KEY,
    title_norm TEXT NOT NULL,
    title_hash TEXT NOT NULL,
    source     TEXT NOT NULL,
    outcome    TEXT NOT NULL,
    score      INTEGER,
    first_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watermarks (
    source   TEXT PRIMARY KEY,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS failures (
    item_id   TEXT PRIMARY KEY,
    fail_runs INTEGER NOT NULL,
    last_run  TEXT NOT NULL
);
"""


def title_hash(title: str) -> str:
    return hashlib.sha256(normalise_title(title).encode("utf-8")).hexdigest()


class Archive:
    def __init__(self, db_path: str, read_only: bool = False):
        """read_only (dry-run): never create the DB file. An existing DB
        is opened read-only; a missing one becomes an empty in-memory DB,
        so a dry run is a pure preview."""
        self.read_only = read_only
        if read_only:
            if os.path.exists(db_path):
                self.conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            else:
                self.conn = sqlite3.connect(":memory:")
                self.conn.executescript(SCHEMA)
        else:
            os.makedirs(os.path.dirname(db_path), exist_ok=True)
            self.conn = sqlite3.connect(db_path)
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def close(self):
        self.conn.close()

    def seen(self, item_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT item_id, outcome, score FROM items WHERE item_id = ?",
            (item_id,)).fetchone()
        if row is None:
            return None
        return {"item_id": row[0], "outcome": row[1], "score": row[2]}

    def record(self, item: dict, outcome: str, score: int | None):
        if self.read_only:
            raise AssertionError("record() called on a read-only archive")
        from .trace import utcnow_iso
        self.conn.execute(
            "INSERT OR REPLACE INTO items "
            "(item_id, title_norm, title_hash, source, outcome, score, first_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (item["id"], normalise_title(item["title"]), title_hash(item["title"]),
             item["source"], outcome, score, utcnow_iso()))
        self.conn.commit()

    def archived_titles(self) -> list[str]:
        rows = self.conn.execute(
            "SELECT title_norm FROM items WHERE outcome = 'archive'").fetchall()
        return [r[0] for r in rows]

    def is_near_duplicate(self, item: dict) -> str | None:
        """Return the matching archived title, or None."""
        norm = normalise_title(item["title"])
        if not norm:
            return None
        for archived in self.archived_titles():
            if norm == archived:
                return archived
            if difflib.SequenceMatcher(None, norm, archived).ratio() >= 0.90:
                return archived
        return None

    def archived_items(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT item_id, title_norm, source, score FROM items "
            "WHERE outcome = 'archive' ORDER BY score DESC").fetchall()
        return [{"item_id": r[0], "title_norm": r[1], "source": r[2],
                 "score": r[3]} for r in rows]

    def quarantined_items(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT item_id, title_norm, source, score FROM items "
            "WHERE outcome = 'quarantine' ORDER BY item_id").fetchall()
        return [{"item_id": r[0], "title_norm": r[1], "source": r[2],
                 "score": r[3]} for r in rows]

    # --- poison-pill dead-letter support ---------------------------------
    # A failure is counted once per RUN (not per attempt): the same
    # item raising in two separate runs is a poison pill, and the
    # pipeline dead-letters it into quarantine instead of freezing on
    # it forever.

    def record_failure(self, item_id: str, run_id: str) -> int:
        """Record a processing failure; return the number of DISTINCT
        runs in which this item has now failed."""
        if self.read_only:
            return 0
        row = self.conn.execute(
            "SELECT fail_runs, last_run FROM failures WHERE item_id = ?",
            (item_id,)).fetchone()
        if row is not None and row[1] == run_id:
            return row[0]  # same run: do not double-count
        runs = (row[0] if row else 0) + 1
        self.conn.execute(
            "INSERT OR REPLACE INTO failures (item_id, fail_runs, last_run) "
            "VALUES (?, ?, ?)", (item_id, runs, run_id))
        self.conn.commit()
        return runs

    def failure_runs(self, item_id: str) -> int:
        row = self.conn.execute(
            "SELECT fail_runs FROM failures WHERE item_id = ?",
            (item_id,)).fetchone()
        return row[0] if row else 0

    def clear_failures(self, item_id: str):
        if self.read_only:
            return
        self.conn.execute("DELETE FROM failures WHERE item_id = ?",
                          (item_id,))
        self.conn.commit()

    def get_watermark(self, source: str) -> str:
        row = self.conn.execute(
            "SELECT last_seen FROM watermarks WHERE source = ?", (source,)).fetchone()
        return row[0] if row else ""

    def set_watermark(self, source: str, value: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO watermarks (source, last_seen) VALUES (?, ?)",
            (source, value))
        self.conn.commit()

    def counts(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT outcome, COUNT(*) FROM items GROUP BY outcome").fetchall()
        return {r[0]: r[1] for r in rows}
