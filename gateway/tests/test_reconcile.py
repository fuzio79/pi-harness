"""Tests for gateway/reconcile.py.

NO DOCKER, NO REAL WORKSPACE. The store is a real TaskStore in a temp dir, so a
status transition is genuinely recorded. The Docker client and the workspace
manager are fakes.

WHAT IS PROVEN HERE: which containers and directories a sweep touches, and that
it NEVER touches a task the store still considers live. What is NOT proven: that
a real daemon answers `list_tasks()` / `remove()` as documented. That remains
unmeasured, exactly as STATUS.md says for the whole Docker surface.

WHY A BACKSTOP NEEDS TESTS: `app.TaskService._run` already removes its container
in a `finally`, so this module only runs when that failed. A backstop that
deletes the wrong thing is worse than no backstop: the primary path hides its
bugs until a crash, and then the backstop is the only thing that runs.

RECORDED ERRORS IN MY OWN SCAFFOLDING - four, all in `a_task`, all caught by CI
------------------------------------------------------------------------------
1. `a_task(STATUS_SUCCEEDED)` wrote `queued -> succeeded` directly.
   `store.ALLOWED_TRANSITIONS` forbids it; `succeeded`/`timed_out` need
   `running` first. 4 tests failed. The module was not at fault.

2. The first fix routed EVERY status through `running`, so
   `a_task(STATUS_RUNNING)` became `running -> running`, which is also illegal.
   1 test failed (run 92).

3. The second fix added an explicit `_DIRECTLY_REACHABLE` set, but `queued` was
   NOT in it - so `a_task(STATUS_QUEUED)` went `queued -> running -> queued`,
   and stepping back down is illegal. 1 subtest failed (run 96).

4. The third fix left `queued` in the set but still CALLED update_status for it,
   producing `queued -> queued`. `STATUS_QUEUED`'s allowed successors are only
   {running, cancelled, failed} - a status is not its own successor. 3 tests
   failed (run 95).

THE RULE, and it is now the whole rule rather than a patch to the last failure:
`create()` already writes `queued`. Therefore `STATUS_QUEUED` requires NO update
at all. `succeeded`/`timed_out` require exactly one hop through `running`.
Everything else is one direct update. `TransitionHelperTests` pins all four.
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

import docker_client  # noqa: E402
import reconcile
import runtime  # noqa: E402
import store  # noqa: E402
import template  # noqa: E402

#: Statuses that `create()` leaves directly reachable from the row it writes -
#: which is already `queued`. So these need at most ONE update, and none at all
#: for `queued` itself. Store allows queued -> {running, cancelled, failed}.
_NO_HOP_NEEDED = frozenset(
    {
        store.STATUS_QUEUED,
        store.STATUS_RUNNING,
        store.STATUS_CANCELLED,
        store.STATUS_FAILED,
    }
)


def make_ref(task_id, container_id):
    """A ContainerRef as list_tasks() would build one."""
    return docker_client.ContainerRef(
        container_id=container_id,
        task_id=task_id,
        image="img",
        name="pi-harness-task",
        status="exited",
        labels={},
    )


class FakeDocker:
    """Records what was removed; can be told to fail for specific ids."""

    def __init__(self, refs=(), fail=()):
        self.refs = list(refs)
        self.fail = set(fail)
        self.removed = []
        self.list_calls = 0

    def list_tasks(self):
        self.list_calls += 1
        return list(self.refs)

    def remove(self, container_id):
        if container_id in self.fail:
            raise RuntimeError("daemon said no")
        self.removed.append(container_id)


class FakeWorkspaces:
    """Records cleanups; can be told to fail for specific task ids."""

    def __init__(self, fail=()):
        self.fail = set(fail)
        self.cleaned = []

    def cleanup(self, *, workspace_root, task_id):
        if task_id in self.fail:
            raise OSError("cannot remove")
        self.cleaned.append(task_id)
        return True


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-reconcile-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "ws")
        os.makedirs(self.root)

        self.store = store.TaskStore(os.path.join(self.tmp, "t.db"))
        self.addCleanup(self.store.close)

        self.docker = FakeDocker()
        self.workspaces = FakeWorkspaces()

    def reconciler(self, docker=None, workspaces=None, root=None):
        return reconcile.Reconciler(
            store_=self.store,
            docker=docker if docker is not None else self.docker,
            workspaces=workspaces if workspaces is not None else self.workspaces,
            workspace_root=root if root is not None else self.root,
        )

    def a_task(self, status=None):
        """Create a row, optionally driven to `status` via LEGAL transitions.

        `create()` writes the row as `queued`, and store does not list `queued`
        among its own allowed successors, so STATUS_QUEUED means NO update.
        `succeeded`/`timed_out` need one hop through `running`. Everything else
        is a single direct update. See the module docstring for the three
        earlier, wrong versions of this method.
        """
        task_id = str(uuid.uuid4())
        self.store.create(
            task_id,
            {
                "repo_id": "pi-harness",
                "mode": "inspect",
                "provider": "pi-proxy",
                "model": "m",
                "image_ref": "img",
            },
        )
        if status is not None and status != store.STATUS_QUEUED:
            if status not in _NO_HOP_NEEDED:
                # e.g. succeeded / timed_out: reachable only from `running`.
                self.store.update_status(task_id, store.STATUS_RUNNING)
            self.store.update_status(task_id, status)
        return task_id

    def a_workspace(self, task_id):
        path = os.path.join(self.root, task_id, "src")
        os.makedirs(path)
        return path


class TransitionHelperTests(Base):
    """The helper itself, so its next bug is caught by a test and not by CI."""

    def test_every_status_the_sweep_cares_about_is_reachable(self):
        for status in (
            store.STATUS_QUEUED,
            store.STATUS_RUNNING,
            store.STATUS_SUCCEEDED,
            store.STATUS_FAILED,
            store.STATUS_CANCELLED,
            store.STATUS_TIMED_OUT,
        ):
            with self.subTest(status=status):
                task_id = self.a_task(status)
                self.assertEqual(self.store.get(task_id)["status"], status)

    def test_running_is_not_routed_through_itself(self):
        """REGRESSION for run 92: `running -> running` is illegal."""
        task_id = self.a_task(store.STATUS_RUNNING)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_RUNNING)

    def test_queued_is_not_routed_through_running(self):
        """REGRESSION for run 96: `running -> queued` is illegal."""
        task_id = self.a_task(store.STATUS_QUEUED)
        self.assertEqual(self.store.get(task_id)["status"], store.STATUS_QUEUED)

    def test_queued_is_not_its_own_successor(self):
        """REGRESSION for run 95: `queued -> queued` is illegal.

        Asserted at the store level rather than through the helper, so this
        pins the FACT the helper depends on. If store ever allowed a status to
        be its own successor, this test fails and the helper's rule can be
        revisited deliberately instead of silently becoming wrong.
        """
        task_id = str(uuid.uuid4())
        self.store.create(
            task_id,
            {
                "repo_id": "pi-harness",
                "mode": "inspect",
                "provider": "pi-proxy",
                "model": "m",
                "image_ref": "img",
            },
        )
        with self.assertRaises(store.InvalidTransition):
            self.store.update_status(task_id, store.STATUS_QUEUED)

    def test_no_status_is_driven_by_an_illegal_transition(self):
        """The helper must never raise InvalidTransition for any status."""
        for status in (
            store.STATUS_QUEUED,
            store.STATUS_RUNNING,
            store.STATUS_SUCCEEDED,
            store.STATUS_FAILED,
            store.STATUS_CANCELLED,
            store.STATUS_TIMED_OUT,
        ):
            with self.subTest(status=status):
                try:
                    self.a_task(status)
                except store.InvalidTransition as exc:  # pragma: no cover
                    self.fail(f"helper drove an illegal transition for {status}: {exc}")


class ContainerSweepTests(Base):
    def test_a_container_for_a_live_task_is_kept(self):
        """THE GUARD THAT MATTERS. Killing a running task turns it into a failure."""
        live = self.a_task()
        self.docker.refs = [make_ref(live, "a" * 64)]

        report = self.reconciler().sweep()

        self.assertEqual(self.docker.removed, [])
        self.assertEqual(report.kept_in_flight, [live])
        self.assertEqual(report.removed_containers, [])

    def test_a_container_for_a_finished_task_is_removed(self):
        dead = self.a_task(store.STATUS_SUCCEEDED)
        cid = "b" * 64
        self.docker.refs = [make_ref(dead, cid)]

        report = self.reconciler().sweep()

        self.assertEqual(self.docker.removed, [cid])
        self.assertEqual(report.removed_containers, [cid])

    def test_a_container_for_an_unknown_task_is_removed(self):
        """No row at all is still not 'in flight'."""
        orphan = str(uuid.uuid4())
        cid = "c" * 64
        self.docker.refs = [make_ref(orphan, cid)]

        self.reconciler().sweep()

        self.assertEqual(self.docker.removed, [cid])

    def test_queued_and_running_are_both_kept(self):
        queued = self.a_task()
        running = self.a_task(store.STATUS_RUNNING)
        self.docker.refs = [
            make_ref(queued, "d" * 64),
            make_ref(running, "e" * 64),
        ]

        report = self.reconciler().sweep()

        self.assertEqual(self.docker.removed, [])
        self.assertEqual(sorted(report.kept_in_flight), sorted([queued, running]))

    def test_a_failed_removal_is_recorded_by_type_not_message(self):
        """A Docker error body can carry a host path, so only the TYPE is kept."""
        dead = self.a_task(store.STATUS_FAILED)
        cid = "f" * 64
        self.docker = FakeDocker([make_ref(dead, cid)], fail=[cid])

        report = self.reconciler().sweep()

        self.assertEqual(len(report.container_failures), 1)
        recorded_id, recorded_err = report.container_failures[0]
        self.assertEqual(recorded_id, cid)
        self.assertEqual(recorded_err, "RuntimeError")
        self.assertFalse(report.ok)

    def test_a_failed_removal_does_not_stop_the_others(self):
        dead = self.a_task(store.STATUS_SUCCEEDED)
        bad, good = "1" * 64, "2" * 64
        self.docker = FakeDocker(
            [make_ref(dead, bad), make_ref(dead, good)], fail=[bad]
        )

        report = self.reconciler().sweep()

        self.assertEqual(self.docker.removed, [good])
        self.assertEqual(len(report.container_failures), 1)


class WorkspaceSweepTests(Base):
    def test_a_workspace_for_a_live_task_is_kept(self):
        live = self.a_task()
        self.a_workspace(live)

        report = self.reconciler().sweep()

        self.assertEqual(self.workspaces.cleaned, [])
        self.assertEqual(report.kept_workspaces, [live])
        self.assertTrue(os.path.isdir(os.path.join(self.root, live, "src")))

    def test_a_workspace_for_a_finished_task_is_removed(self):
        dead = self.a_task(store.STATUS_SUCCEEDED)
        self.a_workspace(dead)

        report = self.reconciler().sweep()

        self.assertEqual(self.workspaces.cleaned, [dead])
        self.assertEqual(report.removed_workspaces, [dead])

    def test_a_directory_that_is_not_a_task_id_is_never_touched(self):
        """This sweep must not delete something it did not create.

        An operator's own directory, a lost+found, a stray file - none of them
        validate as a UUID4, so none of them are candidates. Left alone, and NOT
        counted as a failure, because it is not an error.
        """
        os.makedirs(os.path.join(self.root, "not-a-uuid", "src"))
        with open(os.path.join(self.root, "README"), "w") as fh:
            fh.write("operator's file\n")

        report = self.reconciler().sweep()

        self.assertEqual(self.workspaces.cleaned, [])
        self.assertTrue(os.path.isdir(os.path.join(self.root, "not-a-uuid", "src")))
        self.assertTrue(os.path.isfile(os.path.join(self.root, "README")))
        self.assertEqual(report.workspace_failures, [])

    def test_a_missing_workspace_root_is_not_an_error(self):
        """A fresh host has no workspace root yet. That is not a failure."""
        report = self.reconciler(root=os.path.join(self.tmp, "does-not-exist")).sweep()

        self.assertEqual(report.removed_workspaces, [])
        self.assertEqual(report.workspace_failures, [])
        self.assertTrue(report.ok)

    def test_a_failed_cleanup_is_recorded_by_type(self):
        dead = self.a_task(store.STATUS_CANCELLED)
        self.a_workspace(dead)
        self.workspaces = FakeWorkspaces(fail=[dead])

        report = self.reconciler().sweep()

        self.assertEqual(len(report.workspace_failures), 1)
        recorded_id, recorded_err = report.workspace_failures[0]
        self.assertEqual(recorded_id, dead)
        self.assertEqual(recorded_err, "OSError")
        self.assertFalse(report.ok)


class OneSnapshotTests(Base):
    def test_the_sweep_lists_containers_once(self):
        """One in-flight snapshot, so the two halves cannot disagree.

        If the container half and the workspace half each read `in_flight()`
        separately, a task that finishes in between can have its workspace deleted
        while its container is still present.
        """
        live = self.a_task()
        self.a_workspace(live)
        self.docker.refs = [make_ref(live, "a" * 64)]

        self.reconciler().sweep()

        self.assertEqual(self.docker.list_calls, 1)
        self.assertEqual(self.workspaces.cleaned, [])


class ReportTests(Base):
    def test_an_empty_sweep_is_ok(self):
        report = self.reconciler().sweep()
        self.assertTrue(report.ok)
        self.assertEqual(report.removed_containers, [])
        self.assertEqual(report.removed_workspaces, [])

    def test_as_dict_reports_counts_not_the_full_lists(self):
        """The report is logged, so it carries counts and ids only."""
        dead = self.a_task(store.STATUS_SUCCEEDED)
        cid = "9" * 64
        self.docker.refs = [make_ref(dead, cid)]
        self.a_workspace(dead)

        summary = self.reconciler().sweep().as_dict()

        self.assertEqual(summary["removed_containers"], 1)
        self.assertEqual(summary["removed_workspaces"], 1)
        self.assertEqual(summary["container_failures"], [])
        self.assertTrue(summary["ok"])

    def test_the_report_carries_no_paths(self):
        """A failure entry must be (id, type) - never a message, never a path."""
        dead = self.a_task(store.STATUS_FAILED)
        cid = "8" * 64
        self.docker = FakeDocker([make_ref(dead, cid)], fail=[cid])

        summary = self.reconciler().sweep().as_dict()

        rendered = repr(summary)
        self.assertNotIn(self.root, rendered)
        self.assertNotIn("/tmp/", rendered)


class TemplateAgreementTests(unittest.TestCase):
    def test_the_default_workspace_root_is_the_template_root(self):
        """One source of truth for the path shape (see workspaces.task_workspace)."""
        import inspect

        default = inspect.signature(
            reconcile.Reconciler.__init__
        ).parameters["workspace_root"].default
        self.assertEqual(default, template.WORKSPACE_ROOT)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class SweepIsReachedAndSafeAtStartupTests(Base):
    """F-114c: the reconciler was complete, tested and NEVER CALLED.

    Run 781 measured the consequence - `pi-task-86faa3aa-... Up 8 hours`, the
    container from run 742, one leak per failed dispatch. `Reconciler` had no
    caller anywhere in the tree. Its unit tests passed because they called it
    DIRECTLY, which is why "the sweep works" was never the missing property.
    """

    def _running(self, started_at):
        task_id = str(uuid.uuid4())
        self.store.create(task_id, {"repo_id": "pi-harness"})
        self.store.update_status(task_id, store.STATUS_RUNNING, started_at=started_at)
        return task_id

    def test_the_sweep_is_reached_from_the_REAL_construction_path(self):
        """THE GUARD. Asserted on the source of build_task_service, because that
        is exactly what was missing: the function existed and nothing invoked it.
        """
        source = open(runtime.__file__).read()
        body = source[source.index("def build_task_service"):source.index("def build_app")]
        self.assertIn("sweep_orphans_at_startup(service)", body,
                      "build_task_service never sweeps, so an orphan lives forever")

    def test_an_ORPHAN_container_is_removed(self):
        self.docker.refs = [make_ref(str(uuid.uuid4()), "c" * 64)]
        report = self.reconciler().sweep_at_startup(now=1000.0, started_at=1000.0)
        self.assertEqual(self.docker.removed, ["c" * 64])
        self.assertEqual(report.removed_containers, ["c" * 64])

    def test_a_LIVE_task_container_is_NEVER_removed(self):
        task_id = self._running(started_at=1001.0)
        self.docker.refs = [make_ref(task_id, "c" * 64)]
        report = self.reconciler().sweep_at_startup(now=1002.0, started_at=1000.0)
        self.assertEqual(self.docker.removed, [], "a live task lost its container")
        self.assertEqual(report.kept_in_flight, [task_id])

    def test_a_STALE_running_row_does_NOT_protect_its_container(self):
        """A row left running by a process that died has NO owner. Treating it as
        live is precisely what kept run 742 s container alive for eight hours."""
        task_id = self._running(started_at=10.0)
        self.docker.refs = [make_ref(task_id, "c" * 64)]
        report = self.reconciler().sweep_at_startup(now=1000.0, started_at=900.0)
        self.assertEqual(self.docker.removed, [task_id] if False else ["c" * 64])
        self.assertEqual(report.stale_rows, [task_id])

    def test_a_BACKWARDS_clock_REFUSES_rather_than_guessing(self):
        """If the clock is wrong every epoch comparison is meaningless and the
        sweep could delete a live task. It must refuse loudly."""
        self.docker.refs = [make_ref(str(uuid.uuid4()), "c" * 64)]
        with self.assertRaises(reconcile.ReconcileRefused):
            self.reconciler().sweep_at_startup(now=1.0, started_at=1000.0)
        self.assertEqual(self.docker.removed, [])

