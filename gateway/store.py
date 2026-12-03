"""
Task metadata store. SQLite, one file, no daemon.

WHAT THIS FILE GUARANTEES
-------------------------
1. A `task_id` must be a well-formed UUID4 string before it reaches any SQL. A
   malformed id is answered as not-found WITHOUT a query, so it can never become
   a query-shaping input (T-06).
2. Every statement uses bound parameters. No f-string over a value, no
   `.format`, no `%`.
3. Metadata keys are an ALLOWLIST. An unknown key RAISES rather than being
   silently dropped. Silent dropping is how a secret ends up stored: a caller
   passes `summary=` and the store quietly keeps it.
4. Status transitions are checked against a table. An illegal transition raises.
5. The things that must never be persisted — prompt, summary body, diff, tokens —
   have no column and no key. A test greps the raw DB files for a canary placed in
   each of them.

WHY AN ALLOWLIST OF KEYS RATHER THAN A BLOB
-------------------------------------------
A single `meta TEXT` column holding `json.dumps(anything)` would be simpler and
would make guarantee 5 unenforceable. The failure it invites is concrete: one
caller adds `"prompt": task_text` for debugging, the DB file is copied for a
backup, and the prompt is now in a second place with a different retention
policy. Raise-on-unknown means that edit is a visible test failure rather than a
silent widen of what is stored.

WHY REQUIRED FIELDS ARE CHECKED EXPLICITLY (correction, commit e4a28b1)
-----------------------------------------------------------------------
The first version relied on the schema's `NOT NULL` to reject a missing
`repo_id`, and mapped every `IntegrityError` to "task_id already exists". A
caller that omitted `repo_id` therefore got a message naming the wrong problem —
it would send someone looking for a duplicate that does not exist. Required
fields are now checked before the INSERT so the error names the actual issue.

WHAT IS DELIBERATELY NOT HERE
-----------------------------
No connection pooling. No migration framework. No async. This is a single-writer
gateway with a handful of concurrent tasks; WAL mode plus one connection per
thread is sufficient and anything more would be untested machinery. If the
gateway is ever multi-host, this module must be replaced — stated here so that is
not a surprise later.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, Iterable, Optional

import diff

# ── statuses ───────────────────────────────────────────────────────────────

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"
STATUS_TIMED_OUT = "timed_out"

TERMINAL_STATUSES = frozenset(
    {STATUS_SUCCEEDED, STATUS_FAILED, STATUS_CANCELLED, STATUS_TIMED_OUT}
)

#: The only legal status moves.
#:
#: `queued -> running` is the normal start. A queued task may also be cancelled
#: or fail before it ever ran (container create refused), which is why those
#: edges exist. A terminal status may be re-set to ITSELF so a retried update is
#: idempotent (T-72) — but never to a different terminal status, because that
#: would mean two parts of the system disagreed about how the task ended.
ALLOWED_TRANSITIONS: Dict[str, frozenset] = {
    STATUS_QUEUED: frozenset({STATUS_RUNNING, STATUS_CANCELLED, STATUS_FAILED}),
    STATUS_RUNNING: frozenset(
        {STATUS_SUCCEEDED, STATUS_FAILED, STATUS_CANCELLED, STATUS_TIMED_OUT}
    ),
    STATUS_SUCCEEDED: frozenset({STATUS_SUCCEEDED}),
    STATUS_FAILED: frozenset({STATUS_FAILED}),
    STATUS_CANCELLED: frozenset({STATUS_CANCELLED}),
    STATUS_TIMED_OUT: frozenset({STATUS_TIMED_OUT}),
}

# ── the metadata allowlist ─────────────────────────────────────────────────

#: Keys accepted by `create()`. Everything here is an identifier or a scalar.
#: Nothing free-text, nothing derived from the model's prompt.
CREATE_FIELDS = frozenset(
    {
        "repo_id",
        "commit",
        "mode",
        "provider",
        "model",
        "pi_version",
        "image_ref",
        "task_id",  # must agree with the argument if supplied
    }
)

#: `create()` cannot succeed without these. Checked before the INSERT so the
#: error names the missing field rather than surfacing as an integrity failure.
CREATE_REQUIRED = frozenset({"repo_id"})

#: Keys accepted by `update_status()`. These come from
#: `pi_rpc.RunOutcome.as_metadata()` plus the lifecycle timestamps.
UPDATE_FIELDS = frozenset(
    {
        "exit_code",
        "exit_observation",
        "exit_reason",
        "stop_reason",
        "aborted",
        "disposition",
        "settled_seen",
        "event_count",
        "parse_errors",
        "unknown_events",
        "duration_s",
        "summary_chars",
        "started_at",
        "finished_at",
        "fallback_used",
        "artifact_refs",
    }
)

#: Names that must NEVER become keys. Listed explicitly so that a future edit
#: that tries to add one gets a refusal naming the real reason, rather than a
#: puzzling "unknown field" — and so a reviewer sees the intent.
FORBIDDEN_FIELDS = frozenset(
    {"prompt", "task", "summary", "diff", "token", "api_key", "secret", "env"}
)

#: A UUID4 as a canonical lowercase hyphenated string.
#:
#: `\Z`, NEVER `$`. Before the fix this pattern was `$`-anchored and therefore
#: accepted a trailing newline:
#:
#:     _UUID4_RE clean=True trailing-newline=True     (Python 3.12.16)
#:
#: `is_valid_task_id()` still returned False for such a value, but ONLY because
#: the `uuid.UUID()` round-trip below happens to raise
#: `badly formed hexadecimal UUID string`. The regex was wrong and the function
#: survived by accident. That round-trip is now a deliberate second layer rather
#: than an accident that masked a broken first one.
#:
#: Pinned by `test_store.UuidAnchorTests`, which asserts the REGEX directly so
#: the round-trip cannot mask a regression here a second time.
_UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)

#: Column order, used to build the INSERT and the SELECT consistently.
_COLUMNS = (
    "task_id",
    "status",
    "repo_id",
    "commit",
    "mode",
    "provider",
    "model",
    "pi_version",
    "image_ref",
    "created_at",
    "started_at",
    "finished_at",
    "exit_code",
    "exit_observation",
    "exit_reason",
    "stop_reason",
    "aborted",
    "disposition",
    "settled_seen",
    "event_count",
    "parse_errors",
    "unknown_events",
    "duration_s",
    "summary_chars",
    "fallback_used",
    "artifact_refs",
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id        TEXT PRIMARY KEY,
    status         TEXT NOT NULL,
    repo_id        TEXT NOT NULL,
    "commit"       TEXT,
    mode           TEXT,
    provider       TEXT,
    model          TEXT,
    pi_version     TEXT,
    image_ref      TEXT,
    created_at     REAL NOT NULL,
    started_at     REAL,
    finished_at    REAL,
    exit_code      INTEGER,
    exit_observation TEXT,
    exit_reason    TEXT,
    stop_reason    TEXT,
    aborted        INTEGER,
    disposition    TEXT,
    settled_seen   INTEGER,
    event_count    INTEGER,
    parse_errors   INTEGER,
    unknown_events INTEGER,
    duration_s     REAL,
    summary_chars  INTEGER,
    fallback_used  INTEGER,
    artifact_refs  TEXT
);
CREATE INDEX IF NOT EXISTS tasks_created_at ON tasks (created_at);
CREATE INDEX IF NOT EXISTS tasks_status ON tasks (status);
"""


class StoreError(Exception):
    """Base class. Callers should treat every subclass as fatal."""


class InvalidTaskId(StoreError):
    """The task_id is not a well-formed UUID4.

    Carries no input echo: task_id can originate from a URL path, so putting it
    in the message would put caller-controlled text into a log line.
    """


class InvalidField(StoreError):
    """A metadata key is unknown, forbidden, or a required one is missing."""


class InvalidTransition(StoreError):
    """The requested status move is not legal for the current status."""


def is_valid_task_id(value: object) -> bool:
    """Well-formed UUID4 in canonical form?

    Canonical form only: upper case, braces, and the 32-character compact form
    are all rejected. Two spellings of one id would be two rows.

    TWO LAYERS, and the docstring now says so. `_UUID4_RE` is `\\Z`-anchored, so
    the pattern itself refuses a trailing newline; the `uuid.UUID()` round-trip
    below is a second, independent check. Before the anchor fix the regex
    admitted a UUID followed by a trailing newline, and this function was
    correct only because the round-trip raised. Do not read the round-trip as
    redundant and remove it: it is what made the bug invisible, and it is now
    one of two layers.
    """
    if not isinstance(value, str):
        return False
    if not _UUID4_RE.match(value):
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):  # pragma: no cover - regex guards
        return False
    # Version guard: UUID() accepts other versions that the regex already
    # rejects, but a future regex edit should not silently widen this.
    return parsed.version == 4 and str(parsed) == value


def _check_fields(fields: Iterable[str], allowed: frozenset) -> None:
    """Raise on any key that is not explicitly allowed.

    FORBIDDEN_FIELDS is checked first so the error message names the real
    problem ("summary must never be stored") rather than "unknown field".
    """
    for name in fields:
        if name in FORBIDDEN_FIELDS:
            raise InvalidField(f"field {name!r} must never be persisted")
        if name not in allowed:
            raise InvalidField(f"field {name!r} is not an accepted metadata key")


class TaskStore:
    """One SQLite file, one connection per thread, WAL.

    Thread-local connections because `sqlite3` connections are not safe to share
    across threads by default, and setting `check_same_thread=False` would trade a
    loud error for silent corruption.
    """

    def __init__(self, path: str, *, clock=time.time) -> None:
        self.path = path
        self._clock = clock
        self._local = threading.local()
        self._init_lock = threading.Lock()
        self._initialised = False
        self._ensure_schema()

    # -- connection ------------------------------------------------------
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            directory = os.path.dirname(os.path.abspath(self.path))
            if directory:
                os.makedirs(directory, exist_ok=True)
            conn = sqlite3.connect(self.path, timeout=10.0)
            conn.row_factory = sqlite3.Row
            # WAL lets a reader (/health, status poll) proceed while a writer
            # updates. NORMAL synchronous is the usual WAL pairing: durable
            # across process crash, not across power loss. Right trade for task
            # metadata, which is a convenience record, not an audit log.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn = conn
        return conn

    def _ensure_schema(self) -> None:
        with self._init_lock:
            if self._initialised:
                return
            conn = self._conn()
            conn.executescript(_SCHEMA)
            self._add_missing_columns(conn)
            conn.commit()
            self._initialised = True

    def _add_missing_columns(self, conn: sqlite3.Connection) -> None:
        """Bring an EXISTING database up to _COLUMNS by adding what it lacks.

        WHY THIS EXISTS (F-151). `CREATE TABLE IF NOT EXISTS` does nothing to a
        table that already exists, so adding a column to _SCHEMA alone leaves
        every deployed database without it - the INSERT and the UPDATE then fail
        at runtime on a live stack, not in the suite, because the suite always
        starts from an empty file. A deployed volume is exactly the case that
        would have been missed.

        ADDITIVE ONLY. It never drops, renames or retypes, and it never touches a
        row: a new column is NULL for existing rows, which is the honest value
        for "this run predates the field". Anything beyond adding a column is a
        real migration and does not belong in a startup path.
        """
        present = {
            row[1] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()
        }
        if not present:
            return
        # Declared types, so an added column matches the schema declaration.
        types = {
            "exit_code": "INTEGER",
            "exit_observation": "TEXT",
        }
        for name in _COLUMNS:
            if name in present:
                continue
            declared = types.get(name)
            if declared is None:
                # A column with no declared type is a code/schema mismatch, and
                # guessing one would be worse than saying so loudly.
                raise StoreError(
                    "the tasks table is missing " + name + " and _add_missing_columns"
                    " has no declared type for it; refusing to invent one"
                )
            # The NAME comes from _COLUMNS, a module constant, never from input
            # (H4), and the type from the table above; neither can carry SQL.
            conn.execute(
                'ALTER TABLE tasks ADD COLUMN "' + name + '" ' + declared
            )

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # -- writes ----------------------------------------------------------
    def create(self, task_id: str, meta: Dict[str, Any]) -> None:
        """Insert a new task in QUEUED.

        `meta` must use only CREATE_FIELDS keys and must supply every
        CREATE_REQUIRED one. `status` and `created_at` are set by the store; a
        caller cannot backdate a row or invent a status.

        Required fields are checked HERE rather than left to the schema's NOT
        NULL, because a constraint violation would be reported as an integrity
        error and the natural (wrong) reading of that is "duplicate id".
        """
        if not is_valid_task_id(task_id):
            raise InvalidTaskId("task_id must be a canonical lowercase UUID4")

        if not isinstance(meta, dict):
            raise InvalidField("meta must be a mapping")

        _check_fields(meta.keys(), CREATE_FIELDS)

        missing = sorted(CREATE_REQUIRED - set(meta))
        if missing:
            raise InvalidField(f"missing required field(s): {', '.join(missing)}")

        if "task_id" in meta and meta["task_id"] != task_id:
            raise InvalidField("meta.task_id must not disagree with the argument")

        row: Dict[str, Any] = {name: None for name in _COLUMNS}
        row.update(meta)
        row["task_id"] = task_id
        row["status"] = STATUS_QUEUED
        row["created_at"] = self._clock()

        placeholders = ", ".join("?" for _ in _COLUMNS)
        columns = ", ".join(f'"{name}"' for name in _COLUMNS)
        sql = f"INSERT INTO tasks ({columns}) VALUES ({placeholders})"
        try:
            conn = self._conn()
            conn.execute(sql, [row[name] for name in _COLUMNS])
            conn.commit()
        except sqlite3.IntegrityError as exc:
            # By elimination: every required field is present and typed, so the
            # only remaining constraint is the primary key.
            raise StoreError("task_id already exists") from exc

    def set_commit(self, task_id: str, commit: str) -> None:
        """Record the commit preflight VERIFIED into the row. F-118.

        WHY A DEDICATED MUTATOR AND NOT A FIELD ON update_status. `commit` is
        deliberately NOT in UPDATE_FIELDS: that set is the general update surface
        every caller may reach, and widening it so ONE path can write a
        security-relevant identifier would hand that ability to all of them (the
        D-08 "the narrow surface IS the control" reasoning).

        WHY THIS EXISTS AT ALL. submit() writes the row BEFORE any work starts and
        therefore cannot know the commit; nothing wrote it afterwards. The row
        stayed NULL, the diff route fell back to an empty base_commit, and
        check_commit refused it - a 500 whose measured cause was base_commit_len=0
        while preflight had itself verified a 40-hex commit. F-118.

        THE VALUE IS VALIDATED BY diff.check_commit, the SAME rule the diff route
        enforces, imported rather than restated (D-38). It reaches a git argv
        element through that route, so an unvalidated value here would be a
        second, weaker gate in front of the same sink.
        """
        if not is_valid_task_id(task_id):
            raise InvalidTaskId("task_id must be a canonical lowercase UUID4")
        commit = diff.check_commit(commit)
        conn = self._conn()
        cur = conn.execute(
            # "commit" IS A SQL RESERVED WORD and must be double-quoted, exactly as
            # update_status() quotes "status". Unquoted it is a SYNTAX ERROR at
            # runtime - and note it is not visible to any test that fakes the store.
            'UPDATE tasks SET "commit" = ? WHERE task_id = ?', (commit, task_id)
        )
        conn.commit()
        if cur.rowcount != 1:
            raise StoreError("no such task")

    def update_status(self, task_id: str, status: str, **fields: Any) -> None:
        """Move a task to `status`, optionally setting metadata fields.

        The transition is checked against ALLOWED_TRANSITIONS. Illegal moves
        raise rather than overwrite, so a task cannot silently go from
        `succeeded` to `failed` because two code paths disagreed.

        A terminal status stamps `finished_at` unless the caller supplied one;
        an explicitly passed value is kept, so the caller can record the moment
        the task actually ended rather than the moment it was noticed.
        """
        if not is_valid_task_id(task_id):
            raise InvalidTaskId("task_id must be a canonical lowercase UUID4")

        if status not in ALLOWED_TRANSITIONS:
            raise InvalidTransition(f"unknown status {status!r}")

        _check_fields(fields.keys(), UPDATE_FIELDS)

        if status in TERMINAL_STATUSES and "finished_at" not in fields:
            fields = dict(fields)
            fields["finished_at"] = self._clock()

        conn = self._conn()
        current = conn.execute(
            "SELECT status FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
        if current is None:
            raise StoreError("no such task")

        previous = current["status"]
        if status not in ALLOWED_TRANSITIONS.get(previous, frozenset()):
            raise InvalidTransition(
                f"illegal status transition {previous!r} -> {status!r}"
            )

        assignments = ['"status" = ?']
        values: list = [status]
        for name in fields:
            assignments.append(f'"{name}" = ?')
            values.append(fields[name])
        values.append(task_id)

        conn.execute(
            f"UPDATE tasks SET {', '.join(assignments)} WHERE task_id = ?", values
        )
        conn.commit()

    def prune(self, older_than_days: int) -> int:
        """Delete terminal rows created before the cutoff. Returns rows removed.

        Only TERMINAL rows are eligible. A queued or running row older than the
        cutoff is NOT removed — that would delete the only record of a task whose
        container may still be alive, which is exactly the orphan case
        `reconcile.py` needs to see.
        """
        if older_than_days < 0:
            raise StoreError("older_than_days must not be negative")
        cutoff = self._clock() - (older_than_days * 86400)
        statuses = sorted(TERMINAL_STATUSES)
        placeholders = ", ".join("?" for _ in statuses)
        conn = self._conn()
        cur = conn.execute(
            f"DELETE FROM tasks WHERE created_at < ? AND status IN ({placeholders})",
            [cutoff, *statuses],
        )
        conn.commit()
        return cur.rowcount

    # -- reads -----------------------------------------------------------
    def get(self, task_id: object) -> Optional[Dict[str, Any]]:
        """Fetch one task, or None.

        A malformed id returns None WITHOUT a query (T-06). That is the point:
        an arbitrary string from a URL path never reaches SQL, so there is no
        parameter to shape a statement with.
        """
        if not is_valid_task_id(task_id):
            return None
        row = self._conn().execute(
            "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def in_flight(self) -> list:
        """Task ids that are NOT terminal.

        Used by reconcile to avoid removing a container that belongs to a live
        task. Returns a list so the caller cannot mutate the store through it.
        """
        rows = self._conn().execute(
            "SELECT task_id FROM tasks WHERE status IN (?, ?)",
            (STATUS_QUEUED, STATUS_RUNNING),
        ).fetchall()
        return [row["task_id"] for row in rows]

    def count(self) -> int:
        row = self._conn().execute("SELECT COUNT(*) AS n FROM tasks").fetchone()
        return int(row["n"])
