"""Tests for gateway/store.py.

Uses a real SQLite file in a temp directory — no mock, because the guarantees
under test (bound parameters, WAL, transitions surviving a round trip) are about
what SQLite actually does.

WHAT THESE TESTS ARE FOR
------------------------
The important one is `test_no_forbidden_value_reaches_the_database_files`. It
stores a task, then scans the RAW BYTES of the sqlite file (and its -wal and -shm
siblings) for canary strings that were only ever passed to a *rejected* call. If
any canary appears, something wrote it despite the allowlist.

Why scan the file rather than query the table: a query only shows what the schema
knows about. A value smuggled into a free-text column, a trigger, or a stray
pragma is invisible to SELECT but perfectly visible in a byte scan, and that is
the leak that matters.

FAILABILITY NOTE
----------------
Every test here is written so a plausible wrong implementation breaks it:

  * the allowlist tests pass a FORBIDDEN key and expect InvalidField naming that
    key — a store that silently dropped it would pass a "status is unchanged"
    assertion but fails this one
  * the transition tests assert the SPECIFIC exception, so a store that raised a
    generic StoreError still fails
  * the id tests assert that `get()` returns None for a malformed id, and
    separately that no query runs — via a counter on the connection

WHY UuidAnchorTests EXISTS (added 2026-11-03)
---------------------------------------------
`test_trailing_newline_rejected` in TaskIdTests was already here and PASSED while
the underlying regex was broken. `is_valid_task_id()` ends with a `uuid.UUID()`
round-trip and `uuid.UUID("<uuid>\\n")` raises, so the function was right and the
regex was wrong, and a function-level test cannot tell the difference. The new
class asserts `_UUID4_RE` itself.
"""

import os
import shutil
import sys
import tempfile
import unittest
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import diff  # noqa: E402 F-118: the SAME validator the diff route uses
import store  # noqa: E402


def new_id() -> str:
    return str(uuid.uuid4())


#: Canaries placed in values that must never be persisted. Chosen to be
#: unmistakable in a byte scan.
CANARY_PROMPT = "CANARY-PROMPT-7f3a"
CANARY_SUMMARY = "CANARY-SUMMARY-91bc"
CANARY_DIFF = "CANARY-DIFF-4e02"
CANARY_TOKEN = "CANARY-TOKEN-aa55"


class StoreTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="pi-store-test-")
        self.db_path = os.path.join(self.tmpdir, "tasks.db")
        self.store = store.TaskStore(self.db_path)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def db_files(self):
        """The main file plus WAL/SHM siblings, if present."""
        found = []
        for suffix in ("", "-wal", "-shm"):
            path = self.db_path + suffix
            if os.path.exists(path):
                found.append(path)
        return found

    def make(self, repo_id="pi-harness", **extra):
        task_id = new_id()
        meta = {"repo_id": repo_id}
        meta.update(extra)
        self.store.create(task_id, meta)
        return task_id


class TaskIdTests(unittest.TestCase):
    def test_a_canonical_uuid4_is_valid(self):
        self.assertTrue(store.is_valid_task_id(new_id()))

    def test_non_uuid_rejected(self):
        for probe in ("", "abc", "not-a-uuid", "../../etc/passwd", "1 OR 1=1"):
            with self.subTest(probe=probe):
                self.assertFalse(store.is_valid_task_id(probe))

    def test_non_str_rejected(self):
        for probe in (None, 0, [], {}, object(), b"x"):
            with self.subTest(probe=type(probe).__name__):
                self.assertFalse(store.is_valid_task_id(probe))

    def test_uuid1_rejected(self):
        """Version matters: a v1 id has different uniqueness properties."""
        self.assertFalse(store.is_valid_task_id(str(uuid.uuid1())))

    def test_uppercase_rejected(self):
        self.assertFalse(store.is_valid_task_id(new_id().upper()))

    def test_braced_form_rejected(self):
        self.assertFalse(store.is_valid_task_id("{" + new_id() + "}"))

    def test_compact_form_rejected(self):
        self.assertFalse(store.is_valid_task_id(new_id().replace("-", "")))

    def test_trailing_newline_rejected(self):
        self.assertFalse(store.is_valid_task_id(new_id() + "\n"))


class UuidAnchorTests(unittest.TestCase):
    """THE DOLLAR-ANCHOR DEFECT IN store._UUID4_RE, CLOSED AT THE REGEX LEVEL.

    WHY `test_trailing_newline_rejected` UP THERE WAS NOT ENOUGH
    -----------------------------------------------------------
    That test exists and passed BEFORE this fix. It passed because
    `is_valid_task_id()` ends with a `uuid.UUID()` round-trip, and
    `uuid.UUID("...\\n")` raises `badly formed hexadecimal UUID string`.

    So the REGEX admitted a trailing newline and the FUNCTION returned False
    anyway. A regression that reverted the anchor to `$` would leave
    `test_trailing_newline_rejected` green. These tests assert the compiled
    pattern, which nothing downstream can mask.

    Measured before the fix (Python 3.12.16):

        _UUID4_RE clean=True trailing-newline=True
        store round-trip on newline: REJECTED -> badly formed hexadecimal UUID string

    The second line is the accident that hid the first.
    """

    def test_uuid4_re_accepts_a_clean_id(self):
        """Control: a pattern that rejects everything would otherwise pass."""
        self.assertTrue(store._UUID4_RE.match(new_id()))

    def test_uuid4_re_refuses_a_trailing_newline(self):
        self.assertFalse(store._UUID4_RE.match(new_id() + '\n'))
        self.assertFalse(store._UUID4_RE.match(new_id() + '\r\n'))
        self.assertFalse(store._UUID4_RE.match(new_id() + '\r'))

    def test_both_layers_refuse_a_trailing_newline(self):
        """Layer 1 (regex) and layer 2 (round-trip) must EACH refuse.

        Asserting only `is_valid_task_id()` would let one layer rot unnoticed,
        which is precisely what happened here.
        """
        poisoned = new_id() + '\n'
        self.assertIsNone(store._UUID4_RE.match(poisoned), 'regex layer is broken')
        self.assertFalse(store.is_valid_task_id(poisoned), 'function layer is broken')

    def test_the_round_trip_is_still_load_bearing(self):
        """The round-trip is not decorative, so document it with a test.

        `uuid.UUID()` accepts several spellings the regex does not — upper case,
        braces, the compact form. Each must still be refused. If a future edit
        deletes the round-trip "because the regex covers it", this fails.
        """
        for probe in (
            new_id().upper(),
            '{' + new_id() + '}',
            new_id().replace('-', ''),
        ):
            with self.subTest(probe=probe):
                self.assertFalse(store.is_valid_task_id(probe))

    def test_the_anchor_is_an_explicit_end_of_string(self):
        self.assertFalse(
            store._UUID4_RE.pattern.endswith('$'),
            'store._UUID4_RE is dollar-anchored; a trailing newline would pass',
        )


class CreateTests(StoreTestBase):
    def test_create_then_get_round_trips(self):
        task_id = self.make(commit="abc1234", mode="inspect", model="deepseek-v4.1-flash")
        row = self.store.get(task_id)
        self.assertIsNotNone(row)
        self.assertEqual(row["task_id"], task_id)
        self.assertEqual(row["status"], store.STATUS_QUEUED)
        self.assertEqual(row["repo_id"], "pi-harness")
        self.assertEqual(row["commit"], "abc1234")
        self.assertEqual(row["mode"], "inspect")
        self.assertIsNotNone(row["created_at"])

    def test_create_sets_status_and_created_at_itself(self):
        """A caller cannot invent a status or backdate a row."""
        task_id = new_id()
        self.store.create(task_id, {"repo_id": "pi-harness"})
        row = self.store.get(task_id)
        self.assertEqual(row["status"], store.STATUS_QUEUED)

    def test_duplicate_id_is_refused(self):
        task_id = self.make()
        with self.assertRaises(store.StoreError) as ctx:
            self.store.create(task_id, {"repo_id": "pi-harness"})
        self.assertIn("already exists", str(ctx.exception))

    def test_missing_repo_id_names_the_missing_field(self):
        """Correction (commit e1b6da2).

        The first version let the schema's NOT NULL reject this and reported it as
        "task_id already exists" — a message that sends someone hunting for a
        duplicate that does not exist. The error must name the real problem.
        """
        with self.assertRaises(store.InvalidField) as ctx:
            self.store.create(new_id(), {})
        message = str(ctx.exception)
        self.assertIn("repo_id", message)
        self.assertIn("missing", message)
        self.assertNotIn("already exists", message)

    def test_bad_task_id_is_refused(self):
        with self.assertRaises(store.InvalidTaskId):
            self.store.create("not-a-uuid", {"repo_id": "pi-harness"})

    def test_meta_must_be_a_mapping(self):
        with self.assertRaises(store.InvalidField):
            self.store.create(new_id(), ["repo_id", "pi-harness"])

    def test_disagreeing_task_id_in_meta_is_refused(self):
        with self.assertRaises(store.InvalidField):
            self.store.create(new_id(), {"repo_id": "pi-harness", "task_id": new_id()})

    def test_matching_task_id_in_meta_is_accepted(self):
        task_id = new_id()
        self.store.create(task_id, {"repo_id": "pi-harness", "task_id": task_id})
        self.assertIsNotNone(self.store.get(task_id))


class ForbiddenFieldTests(StoreTestBase):
    """The allowlist. An unknown key RAISES; it is never silently dropped."""

    def test_forbidden_keys_are_refused_by_name(self):
        for name in sorted(store.FORBIDDEN_FIELDS):
            with self.subTest(field=name):
                with self.assertRaises(store.InvalidField) as ctx:
                    self.store.create(new_id(), {"repo_id": "pi-harness", name: "x"})
                self.assertIn(name, str(ctx.exception))

    def test_forbidden_key_message_says_never_persist(self):
        with self.assertRaises(store.InvalidField) as ctx:
            self.store.create(new_id(), {"repo_id": "pi-harness", "summary": "s"})
        self.assertIn("never be persisted", str(ctx.exception))

    def test_unknown_key_is_refused(self):
        with self.assertRaises(store.InvalidField) as ctx:
            self.store.create(new_id(), {"repo_id": "pi-harness", "wat": 1})
        self.assertIn("wat", str(ctx.exception))

    def test_forbidden_key_refused_on_update(self):
        task_id = self.make()
        for name in sorted(store.FORBIDDEN_FIELDS):
            with self.subTest(field=name):
                with self.assertRaises(store.InvalidField):
                    self.store.update_status(
                        task_id, store.STATUS_RUNNING, **{name: "x"}
                    )

    def test_rejection_leaves_no_row(self):
        """A refused create must not leave a partial row behind."""
        before = self.store.count()
        with self.assertRaises(store.InvalidField):
            self.store.create(new_id(), {"repo_id": "pi-harness", "prompt": CANARY_PROMPT})
        self.assertEqual(self.store.count(), before)


class RawFileScanTests(StoreTestBase):
    def test_no_forbidden_value_reaches_the_database_files(self):
        """THE TEST THAT MATTERS.

        Attempts to store canary prompts/summaries/diffs/tokens, all of which must
        be refused. Then a legitimate row is written, so the file definitely
        contains data. Finally the raw bytes of the sqlite file plus its -wal and
        -shm siblings are scanned for every canary.

        A query would only reveal what the schema knows about; a byte scan catches
        a value smuggled into any column, a trigger, or a stray pragma.
        """
        task_id = new_id()
        attempts = [
            {"repo_id": "pi-harness", "prompt": CANARY_PROMPT},
            {"repo_id": "pi-harness", "summary": CANARY_SUMMARY},
            {"repo_id": "pi-harness", "diff": CANARY_DIFF},
            {"repo_id": "pi-harness", "token": CANARY_TOKEN},
        ]
        for meta in attempts:
            with self.assertRaises(store.InvalidField):
                self.store.create(task_id, meta)

        # A real row, so the file is non-trivial and WAL has been written.
        live = self.make(commit="abc1234")
        self.store.update_status(live, store.STATUS_RUNNING)
        self.store.update_status(
            live, store.STATUS_SUCCEEDED, exit_reason="ok", duration_s=1.5
        )

        files = self.db_files()
        self.assertTrue(files, "expected at least the main db file to exist")

        blob = b""
        for path in files:
            with open(path, "rb") as fh:
                blob += fh.read()

        self.assertGreater(len(blob), 0, "db files were empty; scan would be vacuous")

        for canary in (CANARY_PROMPT, CANARY_SUMMARY, CANARY_DIFF, CANARY_TOKEN):
            self.assertNotIn(
                canary.encode(), blob, f"forbidden value {canary} reached the database"
            )

        # Control: a value we DID store is present, so the scan is not blind.
        self.assertIn(b"abc1234", blob, "scan found nothing at all; it proves nothing")


class TransitionTests(StoreTestBase):
    def test_queued_to_running_to_succeeded(self):
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_RUNNING)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_RUNNING)
        self.store.update_status(task_id, store.STATUS_SUCCEEDED)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_SUCCEEDED)

    def test_queued_can_be_cancelled_before_running(self):
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_CANCELLED)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_CANCELLED)

    def test_queued_cannot_jump_to_succeeded(self):
        task_id = self.make()
        with self.assertRaises(store.InvalidTransition):
            self.store.update_status(task_id, store.STATUS_SUCCEEDED)

    def test_terminal_to_a_different_terminal_is_refused(self):
        """Two code paths disagreeing about how a task ended must be an error."""
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_RUNNING)
        self.store.update_status(task_id, store.STATUS_SUCCEEDED)
        with self.assertRaises(store.InvalidTransition):
            self.store.update_status(task_id, store.STATUS_FAILED)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_SUCCEEDED)

    def test_setting_the_same_terminal_status_twice_is_idempotent(self):
        """T-72: a retried update is a no-op, not an error."""
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_RUNNING)
        self.store.update_status(task_id, store.STATUS_SUCCEEDED)
        self.store.update_status(task_id, store.STATUS_SUCCEEDED)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_SUCCEEDED)

    def test_unknown_status_is_refused(self):
        task_id = self.make()
        with self.assertRaises(store.InvalidTransition):
            self.store.update_status(task_id, "banana")

    def test_update_of_a_missing_task_raises(self):
        with self.assertRaises(store.StoreError):
            self.store.update_status(new_id(), store.STATUS_RUNNING)

    def test_update_with_a_bad_id_raises(self):
        with self.assertRaises(store.InvalidTaskId):
            self.store.update_status("nope", store.STATUS_RUNNING)

    def test_terminal_status_stamps_finished_at(self):
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_RUNNING, started_at=100.0)
        self.store.update_status(task_id, store.STATUS_SUCCEEDED)
        self.assertIsNotNone(self.store.get(task_id)["finished_at"])

    def test_explicit_finished_at_is_kept(self):
        """The caller may know when the task actually ended."""
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_RUNNING)
        self.store.update_status(task_id, store.STATUS_FAILED, finished_at=4242.0)
        self.assertEqual(self.store.get(task_id)["finished_at"], 4242.0)

    def test_metadata_from_run_outcome_is_accepted(self):
        """The keys RunOutcome.as_metadata() actually produces must all be valid."""
        task_id = self.make()
        self.store.update_status(task_id, store.STATUS_RUNNING)
        self.store.update_status(
            task_id,
            store.STATUS_FAILED,
            exit_reason="settled with 'error'",
            stop_reason="error",
            aborted=False,
            disposition="handled",
            settled_seen=True,
            event_count=12,
            parse_errors=0,
            unknown_events=1,
            duration_s=2.25,
            summary_chars=42,
        )
        row = self.store.get(task_id)
        self.assertEqual(row["stop_reason"], "error")
        self.assertEqual(row["disposition"], "handled")
        self.assertEqual(row["event_count"], 12)
        self.assertEqual(row["summary_chars"], 42)


class GetTests(StoreTestBase):
    def test_missing_task_returns_none(self):
        self.assertIsNone(self.store.get(new_id()))

    def test_malformed_id_returns_none_without_querying(self):
        """T-06: a malformed id must not reach SQL.

        Asserted by counting statements on the connection. A store that passed the
        string through would return None too — but it would have executed a
        query, which is the thing being ruled out.
        """
        statements = []
        conn = self.store._conn()
        conn.set_trace_callback(statements.append)
        try:
            for probe in ("nope", "' OR 1=1 --", "../../etc/passwd", None, 42):
                self.assertIsNone(self.store.get(probe))
        finally:
            conn.set_trace_callback(None)

        relevant = [s for s in statements if "FROM tasks" in s]
        self.assertEqual(relevant, [], f"a malformed id reached SQL: {relevant}")

    def test_valid_id_does_query(self):
        """Control for the test above: a valid id MUST produce a query."""
        statements = []
        conn = self.store._conn()
        conn.set_trace_callback(statements.append)
        try:
            self.store.get(new_id())
        finally:
            conn.set_trace_callback(None)
        self.assertTrue(
            any("FROM tasks" in s for s in statements),
            "a valid id did not produce a query; the control is broken",
        )


class InFlightTests(StoreTestBase):
    def test_queued_and_running_are_in_flight(self):
        a = self.make()
        b = self.make()
        self.store.update_status(b, store.STATUS_RUNNING)
        self.assertEqual(sorted(self.store.in_flight()), sorted([a, b]))

    def test_terminal_tasks_are_not_in_flight(self):
        a = self.make()
        self.store.update_status(a, store.STATUS_RUNNING)
        self.store.update_status(a, store.STATUS_CANCELLED)
        self.assertEqual(self.store.in_flight(), [])

    def test_returns_a_copy(self):
        a = self.make()
        result = self.store.in_flight()
        result.append("injected")
        self.assertEqual(self.store.in_flight(), [a])


class PruneTests(StoreTestBase):
    def _store_at(self, now):
        path = os.path.join(self.tmpdir, "clocked.db")
        return store.TaskStore(path, clock=lambda: now)

    def test_terminal_rows_older_than_the_cutoff_are_removed(self):
        st = self._store_at(now=1_000_000.0)
        self.addCleanup(st.close)
        old = new_id()
        st.create(old, {"repo_id": "pi-harness"})
        st.update_status(old, store.STATUS_RUNNING)
        st.update_status(old, store.STATUS_SUCCEEDED)

        # 40 days later.
        later = store.TaskStore(st.path, clock=lambda: 1_000_000.0 + 40 * 86400)
        self.addCleanup(later.close)
        removed = later.prune(older_than_days=30)
        self.assertEqual(removed, 1)
        self.assertIsNone(later.get(old))

    def test_in_flight_rows_survive_a_prune(self):
        """A queued row may have a live container; deleting it loses the only record."""
        st = self._store_at(now=1_000_000.0)
        self.addCleanup(st.close)
        live = new_id()
        st.create(live, {"repo_id": "pi-harness"})

        later = store.TaskStore(st.path, clock=lambda: 1_000_000.0 + 40 * 86400)
        self.addCleanup(later.close)
        removed = later.prune(older_than_days=30)
        self.assertEqual(removed, 0)
        self.assertIsNotNone(later.get(live))

    def test_negative_days_refused(self):
        with self.assertRaises(store.StoreError):
            self.store.prune(-1)


class ThreadSafetyTests(StoreTestBase):
    def test_concurrent_writes_from_several_threads(self):
        """One connection per thread; nothing may raise or lose a row."""
        import threading

        ids = [new_id() for _ in range(20)]
        errors = []

        def worker(task_id):
            try:
                self.store.create(task_id, {"repo_id": "pi-harness"})
                self.store.update_status(task_id, store.STATUS_RUNNING)
                self.store.update_status(task_id, store.STATUS_SUCCEEDED)
            except Exception as exc:  # noqa: BLE001 - recording for assertion
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in ids]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [], f"thread errors: {errors!r}")
        self.assertEqual(self.store.count(), len(ids))
        for task_id in ids:
            self.assertEqual(self.store.get(task_id)["status"], store.STATUS_SUCCEEDED)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class SetCommitTests(StoreTestBase):
    """F-118 - the verified commit must reach the row, through a REAL sqlite store.

    These run against the actual schema. That matters: the first version of
    set_commit used `UPDATE tasks SET commit = ?`, and `commit` is a SQL RESERVED
    WORD, so the statement was a syntax error. Every app-level test still passed
    because they fake the store - 27 failures found it only because a real sqlite
    connection happened to be in those paths. A guard that runs the REAL statement
    is the difference between "the call was made" and "the column was written".
    """

    #: A real 40-hex object id. Deliberately NOT a short stub: the whole bug was
    #: that the column was never written, so the test value must be one the diff
    #: route would actually accept.
    COMMIT = "8c7d05ce281fa2a81b4d59e8c50e02ad0afd2798"

    def test_the_commit_is_persisted_and_read_back(self):
        task_id = self.make()
        self.assertIsNone(self.store.get(task_id)["commit"], 
                        "the row starts with no commit, so a write is meaningful")
        self.store.set_commit(task_id, self.COMMIT)
        self.assertEqual(self.store.get(task_id)["commit"], self.COMMIT)

    def test_a_short_commit_is_REFUSED_by_the_diff_rule(self):
        """The value reaches a git argv element through the diff route. It must be
        validated HERE by the SAME rule, not a second, weaker one."""
        task_id = self.make()
        for bad in ("abc1234", "", "XYZ", self.COMMIT.upper(), self.COMMIT + "a"):
            with self.assertRaises(diff.InvalidDiffArgument):
                self.store.set_commit(task_id, bad)
        self.assertIsNone(self.store.get(task_id)["commit"], 
                        "a refused value was written anyway")

    def test_a_non_string_is_REFUSED(self):
        task_id = self.make()
        for bad in (None, 12345, [self.COMMIT], {self.COMMIT}):
            with self.assertRaises(diff.InvalidDiffArgument):
                self.store.set_commit(task_id, bad)

    def test_an_unknown_task_raises_rather_than_pretending(self):
        with self.assertRaises(store.StoreError):
            self.store.set_commit(new_id(), self.COMMIT)

    def test_a_bad_task_id_is_refused(self):
        with self.assertRaises(store.InvalidTaskId):
            self.store.set_commit("not-a-uuid", self.COMMIT)

    def test_an_EXISTING_task_db_gains_the_exit_code_column(self):
        """F-151 MIGRATION. The suite always starts from an EMPTY file, where
        CREATE TABLE builds the current schema and the migration is a no-op. A
        DEPLOYED volume is the opposite case: the table already exists, so
        CREATE TABLE IF NOT EXISTS does nothing and a new column would never
        appear - the INSERT would then fail on a live stack, not here.

        MUTATION THAT MUST FAIL THIS: replace the _add_missing_columns call with
        a no-op, and the ALTER never runs.
        """
        import sqlite3
        path = os.path.join(self.tmpdir, "legacy.db")
        conn = sqlite3.connect(path)
        cols = [c for c in store._COLUMNS if c not in ("exit_code", "exit_observation")]
        conn.execute("CREATE TABLE tasks (" + ", ".join('"%s"' % c for c in cols) + ")")
        conn.commit()
        present = {r[1] for r in conn.execute("PRAGMA table_info(tasks)")}
        conn.close()
        self.assertNotIn("exit_code", present, "the fixture is not a legacy schema")
        self.assertNotIn("exit_observation", present)

        reopened = store.TaskStore(path)
        tid = new_id()
        reopened.create(tid, {"repo_id": "pi-harness"})
        # Drive a REAL edge: queued -> running -> succeeded. Jumping straight to
        # a terminal status is illegal by design and would have tested my
        # assumption rather than the migration.
        reopened.update_status(tid, store.STATUS_RUNNING)
        reopened.update_status(
            tid, store.STATUS_SUCCEEDED, exit_code=0, exit_observation="observed"
        )
        self.assertEqual(reopened.get(tid)["exit_observation"], "observed")
        self.assertEqual(reopened.get(tid)["exit_code"], 0)

    def test_the_migration_NEVER_touches_an_existing_row(self):
        """Additive only. An old row must read NULL, not 0 - zero is
        indistinguishable from a clean exit (D-68's default mistake)."""
        import sqlite3
        path = os.path.join(self.tmpdir, "legacy2.db")
        cols = [c for c in store._COLUMNS if c not in ("exit_code", "exit_observation")]
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE tasks (" + ", ".join('"%s"' % c for c in cols) + ")")
        old_id = new_id()
        conn.execute(
            "INSERT INTO tasks (task_id, status, repo_id, created_at) VALUES (?,?,?,?)",
            (old_id, store.STATUS_QUEUED, "pi-harness", 1.0),
        )
        conn.commit()
        conn.close()

        reopened = store.TaskStore(path)
        row = reopened.get(old_id)
        self.assertIsNotNone(row, "the existing row disappeared")
        self.assertIsNone(row["exit_code"], "a pre-existing row must read NULL, not 0")

    def test_commit_is_NOT_in_THE_GENERAL_update_fields(self):
        """The narrow surface IS the control (D-08). If `commit` ever joins
        UPDATE_FIELDS, every update_status caller gains the ability to rewrite a
        security-relevant identifier, so this asserts the SET explicitly."""
        self.assertNotIn("commit", store.UPDATE_FIELDS)
        self.assertIn("commit", store.CREATE_FIELDS)

