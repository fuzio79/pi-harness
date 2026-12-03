"""
Orphan sweep: remove containers and workspaces no task owns.

WHY THIS MODULE EXISTS
----------------------
`app.TaskService._run` already removes its container in a `finally`, which covers
every ordinary exit path. That is exactly why this file is small: with the
`finally` working, reconcile is a BACKSTOP, not the primary mechanism. It handles
the cases the `finally` cannot:

  * the gateway process was killed (SIGKILL, OOM, host reboot) between `create()`
    and the `finally`, so a container and a workspace survived;
  * a `remove()` call failed and was swallowed by `except DockerError: pass`;
  * a workspace directory outlived its task row.

WHAT IT IS NOT
--------------
It is not a scheduler and it does not resume anything. It never deletes a
container belonging to a task that is still `queued` or `running` in the store:
those have an owner, and killing them would turn a slow task into a failed one.

DESIGN RULE: THE STORE IS THE SOURCE OF TRUTH, DOCKER IS THE EVIDENCE.
---------------------------------------------------------------------
A container is an orphan when the store has no non-terminal task for its
`task_id`. That ordering matters: if we trusted the container list instead, a
container whose row had been pruned would look authoritative and we would keep it.
`docker_client.list_tasks()` has already filtered to `pi-harness.role=task` and
refused anything carrying a `managed` label (that is the docker-exec estate,
F-01/F-02), so this module never sees those ids and does not need to re-check.

EVERY REMOVAL IS AN EVENT, NOT A SILENT SUCCESS
-----------------------------------------------
`ReconcileReport` returns what was removed and what failed. A sweep that quietly
swallows an error is worse than no sweep: the orphan stays and nobody knows. So a
failed removal is recorded with the exception TYPE only - a Docker error body can
carry a host path, and this report is logged.

WHAT IS NOT VERIFIED
--------------------
No real Docker daemon has ever been involved. `list_tasks()` and `remove()` are
called through an injected collaborator and exercised with fakes in
`tests/test_reconcile.py`. That the real daemon answers those two endpoints as
documented remains unmeasured, exactly as STATUS.md says for the whole Docker
surface.

See DECISIONS D-07 (fixed template), D-14 (cold start, no warm pool), and
STATUS.md T-21 / T-68 / T-74.
"""

from __future__ import annotations

import errno
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List

import store
import template


def denial_reason(exc: BaseException) -> str:
    """Name a permissions refusal, or "" for anything else.

    WHY THIS EXISTS (F-160). The sweep caught every exception and recorded only
    `type(exc).__name__`, so 25 `PermissionError`s on 25 root-owned workspace
    directories collapsed into the single word `failures=25`. That number is
    accurate and useless: it does not say WHAT was refused, WHY, or that the
    answer is "run an operator command", not "fix the code".

    A refusal because of ownership is not a sweep bug. It is a fact about the
    host, and it needs a different response from an unexpected error.
    """
    if isinstance(exc, PermissionError):
        return "permission denied"
    if isinstance(exc, OSError) and exc.errno in (errno.EACCES, errno.EPERM):
        return "permission denied"
    return ""


@dataclass
class ReconcileReport:
    """What a sweep did. Safe to log: ids, and exception TYPES only."""

    #: Containers whose task_id had no non-terminal row, and which were removed.
    removed_containers: List[str] = field(default_factory=list)
    #: Workspace task_ids whose directory was deleted.
    removed_workspaces: List[str] = field(default_factory=list)
    #: (container_id, exception type name) for a removal that raised.
    container_failures: List[Any] = field(default_factory=list)
    #: (task_id, exception type name) for a workspace cleanup that raised.
    workspace_failures: List[Any] = field(default_factory=list)
    #: Workspaces this process CANNOT remove: (task_id, named reason).
    #: Kept separate from workspace_failures because the response differs - a
    #: permission refusal is an OPERATOR task (the tree is owned by another
    #: uid, e.g. from before the image ran as 1000), while a failure is a
    #: defect here. Folding them into one count is what made F-160 invisible.
    workspace_denied: List[Any] = field(default_factory=list)
    #: Containers left alone because their task is still queued/running.
    kept_in_flight: List[str] = field(default_factory=list)
    #: In-flight rows OLDER than this process: deliberate, they had no owner.
    stale_rows: List[str] = field(default_factory=list)
    #: Workspaces left alone for the same reason.
    kept_workspaces: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when nothing failed. An empty sweep with no failures is ok."""
        return not self.container_failures and not self.workspace_failures

    def as_dict(self) -> Dict[str, Any]:
        """Loggable summary: counts and ids, never a path."""
        return {
            "removed_containers": len(self.removed_containers),
            "removed_workspaces": len(self.removed_workspaces),
            "container_failures": [
                {"container": cid, "error": err}
                for cid, err in self.container_failures
            ],
            "workspace_failures": [
                {"task_id": tid, "error": err}
                for tid, err in self.workspace_failures
            ],
            "kept_in_flight": len(self.kept_in_flight),
            "workspaces_denied": len(self.workspace_denied),
            "kept_workspaces": len(self.kept_workspaces),
            "ok": self.ok,
        }


class ReconcileRefused(Exception):
    """The sweep declined to run. Loud, because a silent skip is a leak."""

class Reconciler:
    """Sweeps orphaned containers and workspaces. Collaborators are injected."""

    def __init__(
        self,
        *,
        store_: store.TaskStore,
        docker: Any,
        workspaces: Any,
        workspace_root: str = template.WORKSPACE_ROOT,
    ) -> None:
        self._store = store_
        self._docker = docker
        self._workspaces = workspaces
        self._workspace_root = workspace_root

    def _in_flight(self) -> set:
        """Task ids the store still considers live. Never touch these."""
        return set(self._store.in_flight())

    # -- containers -----------------------------------------------------
    def _sweep_containers(self, live: set, report: ReconcileReport) -> None:
        for ref in self._docker.list_tasks():
            if ref.task_id in live:
                report.kept_in_flight.append(ref.task_id)
                continue
            try:
                self._docker.remove(ref.container_id)
                report.removed_containers.append(ref.container_id)
            except Exception as exc:  # noqa: BLE001
                # TYPE ONLY: a Docker body can carry a host path, and this report
                # is logged.
                report.container_failures.append(
                    (ref.container_id, type(exc).__name__)
                )

    # -- workspaces -----------------------------------------------------
    def _sweep_workspaces(self, live: set, report: ReconcileReport) -> None:
        try:
            entries = sorted(os.listdir(self._workspace_root))
        except FileNotFoundError:
            # A fresh host has no workspace root yet. Not a failure.
            return
        except OSError as exc:
            report.workspace_failures.append(
                (self._workspace_root, type(exc).__name__)
            )
            return

        for name in entries:
            # A name that is not a UUID4 is NOT ours. Left alone and NOT counted
            # as a failure: it may be an operator's own file, and this sweep must
            # never delete something it did not create.
            if not store.is_valid_task_id(name):
                continue
            if name in live:
                report.kept_workspaces.append(name)
                continue
            try:
                removed = self._workspaces.cleanup(
                    workspace_root=self._workspace_root, task_id=name
                )
                if removed:
                    report.removed_workspaces.append(name)
            except Exception as exc:  # noqa: BLE001
                reason = denial_reason(exc)
                if reason:
                    # A REFUSAL IS NOT A BUG. Record what was refused and why,
                    # so the log names an operator action instead of a count.
                    report.workspace_denied.append((name, reason))
                else:
                    report.workspace_failures.append((name, type(exc).__name__))

    def sweep_at_startup(self, *, now: float, started_at: float) -> ReconcileReport:
        """The BLOCKING backstop, run before the gateway serves (F-114c).

        WHY THIS METHOD EXISTS. The sweep above is correct and was NEVER CALLED.
        Reconciler had no caller anywhere in the tree - not in runtime.py, not in
        app.py - so the orphan it exists to collect accumulated forever. Run 781
        measured it: a task container from run 742 was STILL Up 8 hours, one leak
        per failed dispatch.

        WHY BLOCKING AT STARTUP AND NOT A BACKGROUND THREAD. On a cold start there
        is nothing else to do, and a sweep that finishes before the first request
        is one whose result can be REPORTED. A thread would race the first task
        and could delete its container between create() and attach.

        THE EPOCH GUARD IS THE WHOLE SAFETY ARGUMENT. A startup sweep runs while
        the store may still hold rows left RUNNING by the process that died. Those
        rows are NOT evidence that a container has an owner - the owner is gone.
        Anything started at or after started_at belongs to THIS process and is
        never touched, so the sweep cannot race a task it just accepted.
        """
        report = ReconcileReport()
        fresh = set()
        stale = set()
        for task_id in self._store.in_flight():
            if self._started_since(task_id, started_at):
                fresh.add(task_id)
            else:
                stale.add(task_id)
        if now < started_at:
            raise ReconcileRefused("clock went backwards; refusing to sweep")
        self._sweep_containers(fresh, report)
        self._sweep_workspaces(fresh, report)
        report.stale_rows = sorted(stale)
        return report

    def _started_since(self, task_id: str, started_at: float) -> bool:
        """Was this task started at or after started_at?

        A task with NO started_at has not begun, so it cannot have a container; it
        is treated as FRESH, which keeps it safe and leaves it to the ordinary
        finally to remove.
        """
        row = self._store.get(task_id)
        if row is None:
            return False
        begun = row.get("started_at")
        if begun is None:
            return True
        try:
            return float(begun) >= float(started_at)
        except (TypeError, ValueError):
            # An unparseable timestamp is NOT a licence to delete something.
            return True
    # -- both -----------------------------------------------------------
    def sweep(self) -> ReconcileReport:
        """Run both sweeps against ONE in-flight snapshot.

        One snapshot, not two, so a task that goes terminal between the container
        sweep and the workspace sweep cannot have its workspace deleted while its
        container is still present.
        """
        report = ReconcileReport()
        live = self._in_flight()
        self._sweep_containers(live, report)
        self._sweep_workspaces(live, report)
        return report


# ── D: the READ-ONLY audit, which measures what the sweep CANNOT see ───────
#
# WHY AN AUDIT AND NOT A PERIODIC SWEEP. The sweep is a backstop and it works;
# what nobody knows is how often it WOULD have fired, and - more importantly -
# what it structurally CANNOT see. `list_tasks()` filters by
# `pi-harness.role=task` at the Docker level AND drops any container carrying a
# `managed` label. Both filters are correct and both are BLIND SPOTS: a container
# that lost its role label, or one that carries `managed`, is invisible to the
# sweep and would never be collected. An audit that used the same filtered view
# would report a healthy estate while orphans sat next to it - the F-155 shape,
# where a label described a route that could not observe the thing it labelled.
#
# So this audits the RAW container list and reports THREE numbers:
#   * orphans the sweep can reach (unlabelled task-image containers)
#   * orphans the sweep CANNOT reach (carrying a `managed` label)
#   * containers it deliberately must NOT touch (in flight, or foreign)
#
# IT DELETES NOTHING AND THROWS NOTHING. A read-only audit that can fail a run is
# a monitoring outage waiting for a daemon hiccup; failures are REPORTED as
# strings and a collection error is itself a finding.


@dataclass
class SweepAudit:
    """What the sweep would do, and what it could never do. Safe to log.

    Ids and counts only - never a path, never a Docker body.
    """

    #: Visible to list_tasks(), no in-flight row: the sweep WOULD remove these.
    reachable_orphans: List[str] = field(default_factory=list)
    #: Task-image task containers carrying `managed`; list_tasks() DROPS these.
    unreachable_orphans: List[str] = field(default_factory=list)
    #: WHY each unreachable container is unreachable. Two DIFFERENT reasons
    #: needing two different responses: a managed container belongs to the
    #: docker-exec estate and must never be touched (F-01/F-02), while an
    #: unlabelled one is ours and has gone anonymous. A count cannot tell
    #: them apart, so both are recorded separately as well as in the total.
    unreachable_managed: List[str] = field(default_factory=list)
    unreachable_unlabelled: List[str] = field(default_factory=list)
    #: Task-image containers whose task row is still queued/running.
    in_flight: List[str] = field(default_factory=list)
    #: (container_id, error type) for a collection that failed.
    failures: List[Any] = field(default_factory=list)
    #: Why the audit could not run at all, if it could not.
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.failures and not self.error

    def as_dict(self) -> Dict[str, Any]:
        return {
            "reachable_orphans": len(self.reachable_orphans),
            "unreachable_orphans": len(self.unreachable_orphans),
            "unreachable_managed": len(self.unreachable_managed),
            "unreachable_unlabelled": len(self.unreachable_unlabelled),
            "in_flight": len(self.in_flight),
            "failures": [
                {"container": cid, "error": err} for cid, err in self.failures
            ],
            "error": self.error,
            "ok": self.ok,
        }


class SweepAuditor:
    """Measures the sweep's reach WITHOUT acting on anything.

    `list_tasks()` is the sweep's own (filtered) view; `list_all` is the RAW
    view. The difference is the finding.
    """

    def __init__(self, *, store_: store.TaskStore, docker: Any,
                 task_image: str = "") -> None:
        self._store = store_
        self._docker = docker
        # THE image this gateway requests, from CONFIG - not a guessed
        # prefix. template.py does not hardcode an image repository (it comes
        # from PI_HARNESS_IMAGE), so a literal here would be a second copy of
        # a configured value, free to drift. Empty means cannot-tell, which
        # the audit reports rather than guesses.
        self._task_image = task_image

    def audit(self) -> SweepAudit:
        result = SweepAudit()
        try:
            live = set(self._store.in_flight())
        except Exception as exc:  # noqa: BLE001 - type only, it is logged
            result.error = "store: " + type(exc).__name__
            return result

        # The sweep's OWN view. If this raises, the sweep is blind right now and
        # that is the finding - not a reason to crash.
        try:
            visible = {ref.container_id for ref in self._docker.list_tasks()}
        except Exception as exc:  # noqa: BLE001
            result.failures.append(("<list_tasks>", type(exc).__name__))
            visible = set()

        raw = self._raw_rows(result)
        for row in raw:
            cid = row.get("Id")
            if not isinstance(cid, str):
                continue
            labels = row.get("Labels") or {}
            if not isinstance(labels, dict):
                labels = {}
            image = str(row.get("Image", ""))
            if not self._is_task_image(image):
                continue  # not a task container; not the sweep's business
            task_id = labels.get(template.LABEL_TASK)
            is_managed = "managed" in labels
            if is_managed:
                # list_tasks() DROPS this. The sweep cannot reach it, and this
                # is the estate it must NEVER touch.
                result.unreachable_orphans.append(cid)
                result.unreachable_managed.append(cid)
                continue
            if isinstance(task_id, str) and task_id in live:
                result.in_flight.append(cid)
                continue
            if cid in visible:
                result.reachable_orphans.append(cid)
            else:
                # Not managed, not in flight, and the sweep still cannot see it:
                # it lost its role label or its task-id label. OURS, anonymous -
                # a different situation from the managed estate above.
                result.unreachable_orphans.append(cid)
                result.unreachable_unlabelled.append(cid)
        return result

    def _is_task_image(self, image: str) -> bool:
        """Does this image reference belong to the task image we run?

        Compares the REPOSITORY, ignoring tag and digest: Docker may report
        `repo:tag` or `repo@sha256:...`. An EMPTY configured image matches
        nothing, so an unconfigured gateway reports zero orphans instead of
        claiming every container in the estate.
        """
        if not self._task_image:
            return False
        repo = self._task_image.split("@", 1)[0]
        head, sep, tail = repo.rpartition(":")
        if sep and "/" not in tail:
            repo = head
        return image.split("@", 1)[0].rsplit(":", 1)[0] == repo

    def _raw_rows(self, result: SweepAudit) -> List[Any]:
        """The UNFILTERED container list, via a collaborator that may provide it.

        Injected rather than fetched here, because fetching it would mean this
        module owning a Docker route - and the whole point is that the audit
        must not reuse the sweep's filtered call.
        """
        getter = getattr(self._docker, "list_all_containers", None)
        if getter is None:
            result.error = "docker collaborator has no list_all_containers"
            return []
        try:
            return list(getter())
        except Exception as exc:  # noqa: BLE001
            result.failures.append(("<list_all_containers>", type(exc).__name__))
            return []
