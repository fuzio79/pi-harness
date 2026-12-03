"""Tests for the READ-ONLY sweep audit (D).

WHY THIS FILE EXISTS. The orphan sweep is correct and its filters are correct,
but two of those filters are BLIND SPOTS: `list_tasks()` drops a container that
lost its `pi-harness.role=task` label, and drops any container carrying
`managed`. Nothing measured how often that mattered. The audit reports what the
sweep can reach and what it can never reach, so the answer is evidence.

THE ONE ASSERTION THAT MATTERS is `test_it_reports_what_the_sweep_CANNOT_see`:
an audit built on the sweep's OWN filtered view would report a clean estate while
orphans sat beside it - the F-155 shape, where a label described a route that
could not observe the thing it labelled.

IT MUST ALSO NEVER DELETE. A read-only audit that removes things is a sweep with
a misleading name; one test asserts nothing is ever removed.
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
import store  # noqa: E402
import template  # noqa: E402

IMAGE = "pi-harness-task:ebb82af"


class FakeDocker:
    """`list_tasks` is the FILTERED view; `list_all_containers` is the RAW one.

    Both are supplied separately on purpose: the whole point of the audit is that
these two views disagree.
    """

    def __init__(self, refs=(), raw=(), fail_tasks=False, fail_raw=False):
        self.refs = list(refs)
        self.raw = list(raw)
        self.fail_tasks = fail_tasks
        self.fail_raw = fail_raw
        self.removed = []

    def list_tasks(self):
        if self.fail_tasks:
            raise RuntimeError("daemon said no")
        return list(self.refs)

    def list_all_containers(self):
        if self.fail_raw:
            raise RuntimeError("daemon said no")
        return list(self.raw)

    def remove(self, container_id):
        self.removed.append(container_id)


def ref(task_id, container_id):
    return docker_client.ContainerRef(
        container_id=container_id, task_id=task_id, image=IMAGE,
        name="n", status="exited", labels={},
    )


def row(container_id, image=IMAGE, labels=None):
    return {"Id": container_id, "Image": image, "Labels": labels or {}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-audit-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.store = store.TaskStore(os.path.join(self.tmp, "t.db"))
        self.addCleanup(self.store.close)

    def a_task(self, status=None):
        task_id = str(uuid.uuid4())
        self.store.create(task_id, {"repo_id": "pi-harness", "mode": "inspect",
                                    "provider": "pi-proxy", "model": "m",
                                    "image_ref": IMAGE})
        if status is not None and status != store.STATUS_QUEUED:
            if status not in (store.STATUS_RUNNING, store.STATUS_CANCELLED,
                              store.STATUS_FAILED):
                self.store.update_status(task_id, store.STATUS_RUNNING)
            self.store.update_status(task_id, status)
        return task_id

    def audit(self, docker):
        return reconcile.SweepAuditor(
            store_=self.store, docker=docker, task_image=IMAGE
        ).audit()


class ItReportsBothViews(Base):
    def test_it_reports_what_the_sweep_CANNOT_see(self):
        """THE POINT OF THE WHOLE MODULE.

        A managed container and a role-less container are both invisible to
        `list_tasks()`. They must show up as unreachable, not vanish.
        """
        managed = "a" * 64
        roleless = "b" * 64
        raw = [
            row(managed, labels={"managed": "true"}),
            row(roleless, labels={}),  # no role label -> list_tasks drops it
        ]
        docker = FakeDocker(refs=[], raw=raw)  # filtered view is EMPTY
        report = self.audit(docker)
        self.assertEqual(sorted(report.unreachable_orphans), [managed, roleless],
                         "the audit used the sweep's filtered view, so it reported"
                         " a clean estate while two unreachable orphans sat beside it")
        self.assertEqual(report.reachable_orphans, [])
        self.assertTrue(report.ok)

    def test_a_reachable_orphan_is_reported_reachable(self):
        task_id = self.a_task(store.STATUS_SUCCEEDED)
        cid = "c" * 64
        docker = FakeDocker(refs=[ref(task_id, cid)], raw=[row(cid, labels={})])
        report = self.audit(docker)
        self.assertEqual(report.reachable_orphans, [cid])
        self.assertEqual(report.unreachable_orphans, [])

    def test_an_in_flight_container_is_left_alone_and_labelled_so(self):
        task_id = self.a_task(store.STATUS_RUNNING)
        cid = "d" * 64
        labels = {template.LABEL_TASK: task_id, template.LABEL_ROLE: template.ROLE_TASK}
        docker = FakeDocker(refs=[ref(task_id, cid)], raw=[row(cid, labels=labels)])
        report = self.audit(docker)
        self.assertEqual(report.in_flight, [cid])
        self.assertEqual(report.reachable_orphans, [])
        self.assertEqual(report.unreachable_orphans, [],
                         "an in-flight container must never be reported as an orphan")

    def test_a_foreign_image_is_not_the_sweeps_business(self):
        cid = "e" * 64
        docker = FakeDocker(refs=[], raw=[row(cid, image="other-app:1.0")])
        report = self.audit(docker)
        self.assertEqual(report.reachable_orphans, [])
        self.assertEqual(report.unreachable_orphans, [])

    def test_an_unconfigured_image_matches_NOTHING(self):
        """Empty config must not make every container look like ours."""
        cid = "f" * 64
        docker = FakeDocker(refs=[], raw=[row(cid, labels={})])
        report = reconcile.SweepAuditor(
            store_=self.store, docker=docker, task_image=""
        ).audit()
        self.assertEqual(report.reachable_orphans, [])
        self.assertEqual(report.unreachable_orphans, [])


class ItNeverDeletesAnything(Base):
    def test_the_audit_removes_nothing(self):
        """A read-only audit that deletes is a sweep with a misleading name."""
        cid = "1" * 64
        docker = FakeDocker(refs=[ref("x", cid)], raw=[row(cid, labels={})])
        self.audit(docker)
        self.assertEqual(docker.removed, [],
                         "the audit called remove(); it must only MEASURE")


class FailuresAreReportedNotRaised(Base):
    def test_a_list_tasks_failure_is_reported_and_the_audit_continues(self):
        cid = "2" * 64
        docker = FakeDocker(refs=[], raw=[row(cid, labels={})], fail_tasks=True)
        report = self.audit(docker)
        self.assertFalse(report.ok)
        self.assertTrue(report.failures)
        # It still reports the raw-side finding rather than returning early.
        self.assertEqual(report.unreachable_orphans, [cid])

    def test_a_raw_failure_is_reported(self):
        docker = FakeDocker(refs=[], raw=[], fail_raw=True)
        report = self.audit(docker)
        self.assertFalse(report.ok)

    def test_a_docker_without_the_raw_view_says_so_rather_than_guessing(self):
        class NoRaw:
            def list_tasks(self):
                return []
        report = reconcile.SweepAuditor(
            store_=self.store, docker=NoRaw(), task_image=IMAGE
        ).audit()
        self.assertIn("list_all_containers", report.error)
        self.assertEqual(report.unreachable_orphans, [])

    def test_the_report_carries_no_paths(self):
        report = reconcile.SweepAudit(reachable_orphans=["3" * 64])
        d = report.as_dict()
        for value in d.values():
            self.assertNotIn("/var/lib", str(value))


class ADenialIsNamedNotCounted(Base):
    """F-160 option (c): a permission refusal must be NAMED, not counted.

    WHY. The sweep used to record `type(exc).__name__` for every workspace
    exception, so 25 PermissionErrors became `failures=25` - accurate and
    useless. It named neither WHAT was refused nor WHY, and the correct
    response is an operator command, not a code fix.

    A refusal and a defect need OPPOSITE responses, so they must not share a
    counter. A MUTANT THAT FOLDS THEM BACK TOGETHER MUST FAIL THESE TESTS.
    """

    def setUp(self):
        super().setUp()
        # This class exercises WORKSPACE sweeping, which needs a root dir and
        # real directories to refuse. Kept local so the audit tests above stay
        # independent of the filesystem.
        self.root = os.path.join(self.tmp, "ws")
        os.makedirs(self.root, exist_ok=True)

    def reconciler(self, workspaces):
        return reconcile.Reconciler(
            store_=self.store, docker=FakeDocker(), workspaces=workspaces,
            workspace_root=self.root)

    def test_a_PermissionError_is_recorded_as_DENIED_with_a_reason(self):
        class Denying:
            def cleanup(self, *, workspace_root, task_id):
                raise PermissionError(13, "Permission denied")
        tid = self.a_task(store.STATUS_SUCCEEDED)
        os.makedirs(os.path.join(self.root, tid, "src"))
        report = self.reconciler(Denying()).sweep()
        self.assertEqual(report.workspace_denied, [(tid, "permission denied")])
        self.assertEqual(report.workspace_failures, [],
                         "a permission refusal was counted as a FAILURE, so the"
                         " log says the sweep is broken instead of naming an"
                         " operator task")
        self.assertIn("workspaces_denied", report.as_dict())
        self.assertEqual(report.as_dict()["workspaces_denied"], 1)

    def test_an_ordinary_error_stays_a_FAILURE(self):
        class Broken:
            def cleanup(self, *, workspace_root, task_id):
                raise RuntimeError("boom")
        tid = self.a_task(store.STATUS_SUCCEEDED)
        os.makedirs(os.path.join(self.root, tid, "src"))
        report = self.reconciler(Broken()).sweep()
        self.assertEqual(report.workspace_denied, [],
                         "an unrelated error was excused as a permission denial")
        self.assertEqual(report.workspace_failures, [(tid, "RuntimeError")])

    def test_EPERM_from_a_bare_OSError_is_also_a_denial(self):
        """Not every refusal arrives as PermissionError."""
        class Denying:
            def cleanup(self, *, workspace_root, task_id):
                raise OSError(1, "Operation not permitted")
        tid = self.a_task(store.STATUS_SUCCEEDED)
        os.makedirs(os.path.join(self.root, tid, "src"))
        report = self.reconciler(Denying()).sweep()
        self.assertEqual([r for _t, r in report.workspace_denied],
                         ["permission denied"])

    def test_the_reason_helper_does_not_name_everything(self):
        self.assertEqual(reconcile.denial_reason(PermissionError()),
                         "permission denied")
        self.assertEqual(reconcile.denial_reason(RuntimeError("x")), "")
        self.assertEqual(reconcile.denial_reason(ValueError("x")), "")

class TheLogLineTellsTheOperatorWhatToDO(Base):
    """A count does not say what to do. The named line must.

    A MUTANT SURVIVED with the count in the log but the NAMED line deleted -
    which is exactly the F-160 defect restored: an accurate number and no
    instruction. The wording is the deliverable here, so it is asserted.
    """

    def _runtime_src(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(os.path.dirname(here), "runtime.py"),
                  encoding="utf-8") as fh:
            return fh.read()

    def test_it_says_the_workspaces_were_NOT_removed(self):
        src = self._runtime_src()
        self.assertIn("workspace(s) NOT removed", src,
                      "the log no longer says the workspaces were NOT removed,"
                      " so a denial reads as a quiet success")

    def test_it_says_it_needs_an_OPERATOR_command(self):
        src = self._runtime_src()
        self.assertIn("OPERATOR command", src,
                      "the log does not say who must act; naming the reason"
                      " without naming the owner is half a finding")

    def test_it_says_the_cause_is_ownership_not_a_code_defect(self):
        src = self._runtime_src()
        self.assertIn("owned by another uid", src)
        self.assertIn("not a" , src)

    def test_the_denied_count_is_logged(self):
        src = self._runtime_src()
        self.assertIn("workspaces_denied=", src)

class TheDenialLineIsEMITTEDNotJustWritten(Base):
    """Static wording assertions are necessary and NOT sufficient.

    A MUTANT SURVIVED with every string still in the source: changing
    `if report.workspace_denied:` to `if False:` stops it being PRINTED while
    a text search still finds it. So the function is CALLED here.
    """

    def _report(self, denied):
        return reconcile.ReconcileReport(workspace_denied=list(denied))

    def test_a_denial_is_actually_PRINTED(self):
        import io
        import runtime as runtimemod
        buf = io.StringIO()
        text = runtimemod.report_denied_workspaces(
            self._report([("a" * 36, "permission denied")]), stream=buf)
        self.assertIn("OPERATOR command", text)
        self.assertIn("OPERATOR command", buf.getvalue(),
                      "the denial line is never emitted, so the operator still"
                      " sees only a count")
        self.assertIn("1 workspace(s) NOT removed", text)
        self.assertIn("permission denied", text)

    def test_no_denials_means_no_noise(self):
        import io
        import runtime as runtimemod
        buf = io.StringIO()
        text = runtimemod.report_denied_workspaces(self._report([]), stream=buf)
        self.assertEqual(text, "")
        self.assertEqual(buf.getvalue(), "",
                      "the warning prints even with nothing denied, which trains"
                      " operators to ignore it")

    def test_sweep_orphans_at_startup_CALLS_it(self):
        """The wiring, not just the function: an unused helper helps nobody."""
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(os.path.dirname(here), "runtime.py"),
                  encoding="utf-8") as fh:
            src = fh.read()
        seg = src.split("def sweep_orphans_at_startup", 1)[1]
        seg = seg.split("def report_denied_workspaces", 1)[0]
        self.assertIn("report_denied_workspaces(report)", seg,
                      "the sweep never calls the denial reporter")

if __name__ == "__main__":
    unittest.main()


class WhySomethingIsUnreachableIsRecorded(Base):
    """THE COUNT IS NOT THE FINDING - the REASON is.

    A MUTANT SURVIVED because `unreachable_orphans` came out the same size whether
    a container was unreachable because it carried `managed` or because it had
    lost its role label. Both are unreachable, so a count-only assertion cannot
    tell them apart - and they need different operator responses: a managed
    container is the docker-exec estate and must NEVER be touched, while a
    role-less container is one of ours that has gone anonymous.

    Reporting only the total is the F-155 shape in miniature: a label that
    describes a route without recording which route answered.
    """

    def test_the_TWO_reasons_are_distinguished(self):
        managed = "4" * 64
        roleless = "5" * 64
        raw = [row(managed, labels={"managed": "true"}), row(roleless, labels={})]
        report = self.audit(FakeDocker(refs=[], raw=raw))
        self.assertEqual(report.unreachable_managed, [managed],
                         "a managed container was not attributed to the managed"
                         " estate, so an operator cannot tell the two reasons apart")
        self.assertEqual(report.unreachable_unlabelled, [roleless],
                         "a role-less container was not attributed to the lost-label"
                         " reason")
        self.assertEqual(
            sorted(report.unreachable_orphans),
            sorted(report.unreachable_managed + report.unreachable_unlabelled),
            "the total no longer equals the two recorded reasons")

    def test_the_log_line_distinguishes_them(self):
        """The report is what reaches the operator, so the SPLIT must be in it."""
        d = reconcile.SweepAudit(
            unreachable_managed=["6" * 64], unreachable_unlabelled=["7" * 64]
        ).as_dict()
        self.assertEqual(d["unreachable_managed"], 1)
        self.assertEqual(d["unreachable_unlabelled"], 1)
