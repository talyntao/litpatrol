"""Dedupe + archive state (SQLite).

Identity: arXiv ID / DOI / document filename, plus a normalised-title
hash. An item already seen by ID is a duplicate (skip). A new ID whose
normalised title matches an archived title, or whose title similarity to
an archived title is >= 0.90, is a near-duplicate (review, never silently
archived twice).

Every processed item is recorded with its outcome, which is what makes
re-runs idempotent: a crashed run reprocesses the same items next time
and the DB stops any double archive.

This module is also the state store for the reliability machinery:
the failure ledger behind the dead-letter queue (with a poison /
transient / schema taxonomy), the dead-letter table itself, and the
human review queue (entries, risk signals, audit samples) that
reviewqueue.py ranks and renders.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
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
    first_seen TEXT NOT NULL,
    provenance TEXT,
    published  TEXT,
    version    TEXT
);
CREATE TABLE IF NOT EXISTS watermarks (
    source   TEXT PRIMARY KEY,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS failures (
    item_id   TEXT PRIMARY KEY,
    fail_runs INTEGER NOT NULL,
    last_run  TEXT NOT NULL,
    error_class TEXT,
    poison_runs INTEGER NOT NULL DEFAULT 0,
    schema_runs INTEGER NOT NULL DEFAULT 0,
    transient_runs INTEGER NOT NULL DEFAULT 0,
    last_poison_run TEXT,
    last_schema_run TEXT,
    last_transient_run TEXT,
    last_error TEXT,
    first_failed TEXT
);
CREATE TABLE IF NOT EXISTS dead_letters (
    item_id     TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    title       TEXT NOT NULL,
    error_class TEXT NOT NULL,
    strikes     INTEGER NOT NULL,
    last_error  TEXT NOT NULL,
    dead_at     TEXT NOT NULL,
    run_id      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_queue (
    item_id   TEXT PRIMARY KEY,
    title     TEXT NOT NULL,
    source    TEXT NOT NULL,
    link      TEXT NOT NULL,
    reason    TEXT NOT NULL,
    snippet   TEXT NOT NULL,
    risk      REAL NOT NULL,
    signals   TEXT NOT NULL,
    kind      TEXT NOT NULL,
    decided   TEXT NOT NULL,
    score     INTEGER,
    security  INTEGER NOT NULL DEFAULT 0,
    enqueued  TEXT NOT NULL,
    run_id    TEXT NOT NULL
);
"""

# Dead-letter thresholds, in DISTINCT runs failed with that error
# class. Poison (a deterministic error driven by this item's own
# content) parks fast; schema (parse failures — possibly our parser's
# fault, possibly a fixable feed change) gets one more chance;
# transient infrastructure failures NEVER dead-letter: the item is
# retried on later runs instead of being punished for our outage.
DEAD_LETTER_THRESHOLDS: dict[str, int | None] = {
    "poison": 2,
    "schema": 3,
    "transient": None,
}

# Combined ledger: the per-class thresholds alone can be dodged by
# an item whose failures alternate classes (poison one run, schema
# the next — neither counter reaches its own line). So there is one
# shared ledger on top: an item that has failed in this many
# DISTINCT runs with non-transient errors, in ANY mix of classes,
# dead-letters regardless of which class the latest failure was.
# Transient failures never count toward it.
COMBINED_DEAD_LETTER_RUNS = 4


def classify_failure(exc: BaseException) -> str:
    """Bucket a processing exception: 'transient' (infrastructure:
    IO, network, timeouts — our problem, not the item's), 'schema'
    (the item or a file failed to parse/validate), or 'poison'
    (anything else: a deterministic processing error driven by this
    item's content)."""
    if isinstance(exc, (OSError, TimeoutError, ConnectionError)):
        return "transient"
    if isinstance(exc, (ValueError, SyntaxError, KeyError)):
        return "schema"
    return "poison"


def title_hash(title: str) -> str:
    return hashlib.sha256(normalise_title(title).encode("utf-8")).hexdigest()


def extract_version(item: dict) -> str:
    """A version marker (arXiv-style 'v2') from the item id or link."""
    for text in (item.get("id", ""), item.get("link", "")):
        m = re.search(r"v(\d+)(?:[^\d]|$)", text or "")
        if m:
            return f"v{m.group(1)}"
    return ""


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
            self._migrate()
            self.conn.commit()

    def _migrate(self):
        """Add columns introduced after a DB was first created."""
        def columns(table):
            return {r[1] for r in
                    self.conn.execute(f"PRAGMA table_info({table})")}
        item_cols = columns("items")
        for col, decl in (("provenance", "TEXT"), ("published", "TEXT"),
                          ("version", "TEXT")):
            if col not in item_cols:
                self.conn.execute(
                    f"ALTER TABLE items ADD COLUMN {col} {decl}")
        fail_cols = columns("failures")
        legacy_failures = "poison_runs" not in fail_cols
        for col, decl in (("error_class", "TEXT"),
                          ("poison_runs", "INTEGER NOT NULL DEFAULT 0"),
                          ("schema_runs", "INTEGER NOT NULL DEFAULT 0"),
                          ("transient_runs", "INTEGER NOT NULL DEFAULT 0"),
                          ("last_poison_run", "TEXT"),
                          ("last_schema_run", "TEXT"),
                          ("last_transient_run", "TEXT"),
                          ("last_error", "TEXT"),
                          ("first_failed", "TEXT")):
            if col not in fail_cols:
                self.conn.execute(
                    f"ALTER TABLE failures ADD COLUMN {col} {decl}")
        # Rows written before the taxonomy existed counted every
        # failure under the old single rule, which is today's poison
        # rule — carry those over as poison strikes. This must ONLY
        # run for a pre-taxonomy table: on a new table, a row with
        # poison_runs = 0 may be a genuine transient failure.
        if legacy_failures:
            self.conn.execute(
                "UPDATE failures SET poison_runs = fail_runs "
                "WHERE poison_runs = 0 AND fail_runs > 0")

    def close(self):
        self.conn.close()

    def seen(self, item_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT item_id, outcome, score FROM items WHERE item_id = ?",
            (item_id,)).fetchone()
        if row is None:
            return None
        return {"item_id": row[0], "outcome": row[1], "score": row[2]}

    def record(self, item: dict, outcome: str, score: int | None,
               provenance: dict | None = None):
        if self.read_only:
            raise AssertionError("record() called on a read-only archive")
        from .trace import utcnow_iso
        self.conn.execute(
            "INSERT OR REPLACE INTO items "
            "(item_id, title_norm, title_hash, source, outcome, score, "
            "first_seen, provenance, published, version) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (item["id"], normalise_title(item["title"]), title_hash(item["title"]),
             item["source"], outcome, score, utcnow_iso(),
             json.dumps(provenance) if provenance is not None else None,
             (item.get("published") or "")[:10], extract_version(item)))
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

    def archived_versions(self, item: dict) -> list[dict]:
        """Archived items sharing this item's normalised-title hash,
        with the publication date and version marker each was filed
        under."""
        rows = self.conn.execute(
            "SELECT item_id, published, version FROM items "
            "WHERE title_hash = ? AND outcome = 'archive'",
            (title_hash(item["title"]),)).fetchall()
        return [{"item_id": r[0], "published": r[1] or "",
                 "version": r[2] or ""} for r in rows]

    def is_new_version(self, item: dict) -> bool:
        """True when the item shares a normalised title with archived
        item(s) but disagrees with EVERY one of them on publication
        date or version marker — a new version of a kept work (the
        CONFLICTING case: both versions are kept). An item that
        agrees with an archived version on both date and version is
        a second copy of that version — a near-duplicate, not a new
        version — and documents, which carry neither date nor
        version, can never be new versions."""
        versions = self.archived_versions(item)
        if not versions:
            return False
        pub = (item.get("published") or "")[:10]
        ver = extract_version(item)
        return all(pub != v["published"] or ver != v["version"]
                   for v in versions)

    def archived_items(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT item_id, title_norm, source, score, provenance "
            "FROM items WHERE outcome = 'archive' ORDER BY score DESC").fetchall()
        out = []
        for r in rows:
            prov = None
            if r[4]:
                try:
                    prov = json.loads(r[4])
                except ValueError:
                    prov = None
            out.append({"item_id": r[0], "title_norm": r[1],
                        "source": r[2], "score": r[3], "provenance": prov})
        return out

    def quarantined_items(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT item_id, title_norm, source, score FROM items "
            "WHERE outcome = 'quarantine' ORDER BY item_id").fetchall()
        return [{"item_id": r[0], "title_norm": r[1], "source": r[2],
                 "score": r[3]} for r in rows]

    def conflicts(self) -> set[str]:
        """Item ids (archived or in review) that share a normalised
        title with another kept item but disagree on date or version —
        multiple versions of the same work, all kept, none silently
        preferred. Returns the set of conflicting item ids."""
        rows = self.conn.execute(
            "SELECT item_id, title_hash, published, version FROM items "
            "WHERE outcome IN ('archive', 'review')").fetchall()
        groups: dict[str, list] = {}
        for item_id, thash, published, version in rows:
            groups.setdefault(thash, []).append(
                (item_id, published or "", version or ""))
        bad: set[str] = set()
        for members in groups.values():
            if len(members) < 2:
                continue
            dates = {m[1] for m in members if m[1]}
            versions = {m[2] for m in members if m[2]}
            if len(dates) > 1 or len(versions) > 1:
                bad.update(m[0] for m in members)
        return bad

    def source_seen_before(self, source: str) -> bool:
        """True if any earlier item (or a watermark) came from this
        source — used for the first-seen-source risk signal."""
        if not source:
            return True
        row = self.conn.execute(
            "SELECT 1 FROM items WHERE source = ? LIMIT 1",
            (source,)).fetchone()
        if row:
            return True
        return self.get_watermark(source) != ""

    def source_has_dlq(self, source: str) -> bool:
        if not source:
            return False
        try:
            row = self.conn.execute(
                "SELECT 1 FROM dead_letters WHERE source = ? LIMIT 1",
                (source,)).fetchone()
        except sqlite3.OperationalError:
            return False
        return row is not None

    # --- failure ledger + dead-letter queue ------------------------------
    # A failure is counted once per RUN per error class (not per
    # attempt): the same item raising the same class of error in
    # several separate runs is what earns a dead-letter, per
    # DEAD_LETTER_THRESHOLDS. Transient failures never dead-letter.

    def record_failure(self, item_id: str, run_id: str,
                       error_class: str = "poison",
                       error: str = "") -> int:
        """Record a processing failure; return the number of DISTINCT
        runs in which this item has now failed with this error class."""
        if self.read_only:
            return 0
        from .trace import utcnow_iso
        if error_class not in DEAD_LETTER_THRESHOLDS:
            error_class = "poison"
        count_col = f"{error_class}_runs"
        run_col = f"last_{error_class}_run"
        row = self.conn.execute(
            f"SELECT {count_col}, {run_col}, fail_runs FROM failures "
            "WHERE item_id = ?", (item_id,)).fetchone()
        if row is not None and row[1] == run_id:
            return row[0]  # same run, same class: do not double-count
        runs = (row[0] if row else 0) + 1
        total = (row[2] if row else 0) + (0 if row and row[1] == run_id
                                          else 1)
        self.conn.execute(
            "INSERT INTO failures (item_id, fail_runs, last_run, "
            "error_class, last_error, first_failed) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(item_id) DO UPDATE SET "
            "fail_runs = excluded.fail_runs, last_run = excluded.last_run, "
            "error_class = excluded.error_class, "
            "last_error = excluded.last_error",
            (item_id, total, run_id, error_class, error[:300],
             utcnow_iso()))
        self.conn.execute(
            f"UPDATE failures SET {count_col} = ?, {run_col} = ? "
            "WHERE item_id = ?", (runs, run_id, item_id))
        # The legacy counter tracks poison strikes (the old rule).
        if error_class == "poison":
            self.conn.execute(
                "UPDATE failures SET fail_runs = ? WHERE item_id = ?",
                (runs, item_id))
        self.conn.commit()
        return runs

    def failure_runs(self, item_id: str) -> int:
        """Poison-class failure runs (the original dead-letter count)."""
        row = self.conn.execute(
            "SELECT poison_runs, fail_runs FROM failures WHERE item_id = ?",
            (item_id,)).fetchone()
        if row is None:
            return 0
        return max(row[0] or 0, row[1] or 0) if row[0] == 0 else row[0]

    def failure_info(self, item_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT poison_runs, schema_runs, transient_runs, "
            "error_class, last_error, first_failed FROM failures "
            "WHERE item_id = ?", (item_id,)).fetchone()
        if row is None:
            return None
        return {"poison": row[0] or 0, "schema": row[1] or 0,
                "transient": row[2] or 0, "last_class": row[3],
                "last_error": row[4], "first_failed": row[5]}

    def clear_failures(self, item_id: str):
        if self.read_only:
            return
        self.conn.execute("DELETE FROM failures WHERE item_id = ?",
                          (item_id,))
        self.conn.commit()

    def record_dead_letter(self, item: dict, error_class: str,
                           strikes: int, error: str, run_id: str):
        if self.read_only:
            return
        from .trace import utcnow_iso
        self.conn.execute(
            "INSERT OR REPLACE INTO dead_letters "
            "(item_id, source, title, error_class, strikes, last_error, "
            "dead_at, run_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (item["id"], item.get("source", ""), item.get("title", ""),
             error_class, strikes, error[:300], utcnow_iso(), run_id))
        self.conn.commit()

    def dead_letters(self) -> list[dict]:
        try:
            rows = self.conn.execute(
                "SELECT item_id, source, title, error_class, strikes, "
                "last_error, dead_at, run_id FROM dead_letters "
                "ORDER BY dead_at").fetchall()
        except sqlite3.OperationalError:
            return []
        return [{"item_id": r[0], "source": r[1], "title": r[2],
                 "error_class": r[3], "strikes": r[4], "last_error": r[5],
                 "dead_at": r[6], "run_id": r[7]} for r in rows]

    def dlq_stats(self) -> dict:
        letters = self.dead_letters()
        return {"depth": len(letters),
                "oldest": letters[0]["dead_at"] if letters else None}

    def redrive(self, item_id: str | None = None) -> list[str]:
        """Re-queue dead-lettered items for the next run: forget their
        recorded outcome and their failure counts, and take them off
        the dead-letter list. Returns the item ids redriven. The
        quarantine evidence files stay on disk as history."""
        if self.read_only:
            return []
        if item_id:
            ids = [item_id] if self.conn.execute(
                "SELECT 1 FROM dead_letters WHERE item_id = ?",
                (item_id,)).fetchone() else []
        else:
            ids = [r[0] for r in self.conn.execute(
                "SELECT item_id FROM dead_letters").fetchall()]
        for iid in ids:
            self.conn.execute("DELETE FROM dead_letters WHERE item_id = ?",
                              (iid,))
            self.conn.execute("DELETE FROM failures WHERE item_id = ?",
                              (iid,))
            self.conn.execute("DELETE FROM items WHERE item_id = ?",
                              (iid,))
        self.conn.commit()
        return ids

    # --- human review queue ----------------------------------------------
    # Entries are stored structured (reason, risk signals, lane) and
    # rendered to review.md by reviewqueue.py — the file is a view,
    # this table is the source of truth.

    def enqueue_review(self, entry: dict) -> bool:
        """Add an entry to the review queue. Returns False if the item
        is already queued (or the store is read-only)."""
        if self.read_only:
            return False
        from .trace import utcnow_iso
        try:
            self.conn.execute(
                "INSERT INTO review_queue (item_id, title, source, link, "
                "reason, snippet, risk, signals, kind, decided, score, "
                "security, enqueued, run_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (entry["item_id"], entry.get("title", ""),
                 entry.get("source", ""), entry.get("link", ""),
                 entry.get("reason", ""), entry.get("snippet", ""),
                 float(entry.get("risk", 0.0)),
                 json.dumps(entry.get("signals", [])),
                 entry.get("kind", "escalation"),
                 entry.get("decided", ""), entry.get("score"),
                 1 if entry.get("security") else 0,
                 entry.get("enqueued") or utcnow_iso(),
                 entry.get("run_id", "")))
        except sqlite3.IntegrityError:
            return False
        self.conn.commit()
        return True

    def review_entries(self) -> list[dict]:
        try:
            rows = self.conn.execute(
                "SELECT item_id, title, source, link, reason, snippet, "
                "risk, signals, kind, decided, score, security, "
                "enqueued, run_id FROM review_queue "
                "ORDER BY enqueued, item_id").fetchall()
        except sqlite3.OperationalError:
            return []
        out = []
        for r in rows:
            try:
                signals = json.loads(r[7])
            except (ValueError, TypeError):
                signals = []
            out.append({"item_id": r[0], "title": r[1], "source": r[2],
                        "link": r[3], "reason": r[4], "snippet": r[5],
                        "risk": r[6], "signals": signals, "kind": r[8],
                        "decided": r[9], "score": r[10],
                        "security": bool(r[11]), "enqueued": r[12],
                        "run_id": r[13]})
        return out

    def review_count(self) -> int:
        try:
            row = self.conn.execute(
                "SELECT COUNT(*) FROM review_queue").fetchone()
            return row[0] if row else 0
        except sqlite3.OperationalError:
            return 0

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
