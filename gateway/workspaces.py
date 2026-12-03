"""
Per-task workspace materialisation. SECURITY-CRITICAL — needs review.

WHY THIS MODULE EXISTS
----------------------
`app.py` orchestrates a task by calling, in order: preflight (produce a pristine
clone), then `workspaces.prepare(...)`, then `docker.create(spec)` with the
workspace mounted. The workspace is therefore a DOCKER BIND SOURCE, and the
contents of it are untrusted repo code the agent will run and read.

Two properties matter and neither is provided by the modules around this one:

1. THE WORKSPACE IS `.git`-FREE. `git clone <url> <dir>` would drop a full
   `.git` into the directory mounted into the task container. That hands the task
   the pristine object database, the ability to rewrite the base commit, and an
   object store shared with every future task on this repo. We export a TREE
   instead, so the workspace contains tracked files and nothing else.

2. THE PATH IS SERVER-GENERATED AND VALIDATED BEFORE IT CAN BECOME A BIND
   SOURCE. `task_workspace()` builds `root/<uuid4>/src` from a validated UUID and
   re-checks it against `template.WORKSPACE_RE`, which is the same pattern
   `docker_client.to_binds()` will apply. A failure here means no container.

WHY `git archive` AND NOT `checkout`/`worktree`
-----------------------------------------------
It writes a tree rather than a working copy, so no `.git` exists to mount; it
reads only objects, so no work tree or index of ours is touched; and it applies
`export-subst`/`export-ignore` attributes, which are string operations performed
by git rather than the filter-driver execution path that `--no-textconv` and
`--no-ext-diff` defend against elsewhere in this project.

WHAT THIS FILE DOES NOT GUARANTEE
---------------------------------
It does not sandbox the extracted content. A repo can ship hostile source code;
that is handled by the container template (D-07), the read-only mount in inspect
mode (D-04) and the diff caps, not here. Extraction is hardened against archive
SHAPE attacks (absolute paths, traversal, escaping links, special files, setuid
bits) — not against the program the repo contains.

It also does NOT fetch anything. The clone is preflight's job, over a pinned CA
with the remote dropped afterwards; this module consumes the resulting git dir
and never contacts a network.

KNOWN LIMITATION, recorded rather than hidden: `GatewayConfig.workspace_root` is
configurable, but `template.WORKSPACE_RE` hardcodes
`/var/lib/pi-harness/workspaces`. A custom root is therefore accepted by config
and then REFUSED here. That is fail-closed and correct, but it means the config
key is effectively inert in milestone 1. A test asserts this so a change to
either side has to be deliberate.

See DECISIONS.md D-07 (fixed template), D-10 (diff outside the container),
D-14 (cold start, one container per task — which is WHY a workspace is never
reused for a second task).
"""

from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
from typing import Any, Dict, List, Mapping, Optional

import diff as diffmod
import template

#: Hard ceiling on the archive we will extract. A repo can contain a lot; this is
#: a refusal threshold, not a tuning knob: well above a normal source tree and
#: well below something that fills the host.
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024

#: Ceiling on the number of members. A tar with millions of tiny entries costs
#: inode churn to extract and is not a source repository.
MAX_MEMBERS = 100_000

#: git must not hang a task. The clone already happened in preflight; this is a
#: local read of an object database.
DEFAULTS: Mapping[str, Any] = {
    "timeout_s": 120.0,
    "max_output_bytes": MAX_ARCHIVE_BYTES,
}


class WorkspaceError(Exception):
    """Base class. Callers must treat every subclass as fatal."""


class InvalidWorkspace(WorkspaceError):
    """The requested workspace path is malformed or outside the root.

    Carries no input echo: task_id originates from a URL path, so putting it in
    the message would put caller-controlled text into a log line.
    """


class WorkspaceExists(WorkspaceError):
    """A workspace for this task id already exists.

    REFUSED rather than reused. Reusing would mean two tasks sharing one
    directory: a previous task's writes, and a previous repo's checkout, would be
    visible to the next one. D-14 accepts cold-start cost precisely to avoid that
    class, and a silent reuse here would undo it.
    """


class MaterializeFailed(WorkspaceError):
    """The tree could not be exported. No container is created."""


class UnsafeArchive(WorkspaceError):
    """The archive contains a member we refuse to write (absolute path, '..',
    a link pointing outside, a special file, or too many members). Refused
    BEFORE anything is extracted."""


def _real(path: str) -> str:
    return os.path.realpath(os.path.abspath(path))


def _check_task_id(value: object) -> str:
    """A canonical lowercase UUID4, asserted with the SAME regex template.py uses."""
    if not isinstance(value, str) or not template.TASK_ID_RE.match(value):
        raise InvalidWorkspace("task_id must be a lowercase UUID4")
    return value


def task_workspace(workspace_root: str, task_id: str) -> str:
    """The one place a workspace path is built. Pure function of validated input.

    THE SHAPE IS `root/<uuid4>/src`, and it must match `template.WORKSPACE_RE`,
    because that path later becomes a Docker bind source and `to_binds()`
    re-tests the same pattern. Building it anywhere else would be a second
    source of truth for a security-relevant path.

    NOTE: `app.py`'s diff route currently builds the same path inline
    (`os.path.join(config.workspace_root, task_id, "src")`), bypassing this
    function. It is safe today because both derive from the same constants, but
    it should call this function instead. Recorded rather than silently divergent.
    """
    if not isinstance(workspace_root, str) or not os.path.isabs(workspace_root):
        raise InvalidWorkspace("workspace_root must be an absolute path")
    if ".." in workspace_root.split(os.sep):
        raise InvalidWorkspace("workspace_root must not contain a parent segment")

    checked_id = _check_task_id(task_id)
    path = os.path.join(workspace_root, checked_id, "src")

    # The JOIN is not the guarantee; the PATTERN is. A root with a trailing
    # separator, a symlinked component, or a future edit to the shape all have to
    # pass this test or the caller gets no path at all.
    if not template.WORKSPACE_RE.match(path):
        raise InvalidWorkspace(
            f"workspace must match {template.WORKSPACE_ROOT}/<id>/src"
        )
    return path


class WorkspaceManager:
    """Exports a pinned commit into a per-task workspace directory.

    The runner is injected so the exact argv, environment and cleanup path are
    assertable with no git installed and no repository on disk.
    """

    def __init__(
        self,
        *,
        runner: Optional[Any] = None,
        limits: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self._runner = runner if runner is not None else _default_runner()
        resolved = dict(DEFAULTS)
        if limits:
            resolved.update(limits)
        self._limits = resolved

    # -- git invocation ---------------------------------------------------
    def _archive_argv(self, commit: str) -> List[str]:
        """`git archive` of one commit, as a tar stream on stdout.

        THE COMMIT IS VALIDATED FIRST. `--end-of-options` is passed so a commit
        beginning with `-` could not become an option, and `check_commit` already
        refuses anything that is not 40/64 lowercase hex — so `HEAD`, a branch
        name, or an injected flag never reaches the child.

        Config is passed with -c rather than assumed: a repo-local config could
        otherwise redirect hooks or a pager, and `protocol.allow=never` means even
        a redirected helper cannot reach a transport.
        """
        checked = diffmod.check_commit(commit)
        return [
            "git",
            "-c", "core.hooksPath=/nonexistent/pi-harness/hooks-disabled",
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            "-c", "protocol.allow=never",
            "archive",
            "--format=tar",
            "--end-of-options",
            checked,
        ]

    def _archive_env(self, git_dir: str, scratch: str) -> Dict[str, str]:
        """A clean environment, built from nothing.

        Reuses `diff.clean_env`, which constructs the environment from empty
        rather than filtering `os.environ` — an inherited GIT_EXTERNAL_DIFF or
        GIT_CONFIG would otherwise reinstate an execution path.
        """
        return diffmod.clean_env(
            git_dir,
            os.path.join(scratch, "worktree-untouched"),
            os.path.join(scratch, "index-untouched"),
            scratch,
        )

    # -- extraction --------------------------------------------------------
    @staticmethod
    def _extract(archive_bytes: bytes, destination: str) -> None:
        """Extract a tar stream into `destination`, refusing anything unsafe.

        TWO INDEPENDENT LAYERS, and both are load-bearing:

        1. An explicit member loop, checked BEFORE extraction begins, so a
           refused archive leaves NOTHING on disk rather than a partial tree.

        2. `filter="data"`, which sanitises as it writes. Measured on Python
           3.12.16 with a member whose mode is 0o7777:

               filter="data"  -> mode 0o755, setuid False, setgid False
               no filter      -> mode 0o7777, setuid True,  setgid True

           So the filter is what strips setuid/setgid; the loop below does not
           look at mode bits. Without it a hostile repo could place a setuid
           binary in its own workspace. The container is non-root with
           no-new-privileges (D-07), which blunts that — but "blunted by another
           layer" is not "not written", and extraction is ours to get right.
        """
        os.makedirs(destination, exist_ok=True)
        real_dest = _real(destination)

        with tempfile.TemporaryFile() as buf:
            buf.write(archive_bytes)
            buf.seek(0)
            try:
                with tarfile.open(fileobj=buf, mode="r:") as tar:
                    members = tar.getmembers()
                    if len(members) > MAX_MEMBERS:
                        raise UnsafeArchive(
                            f"archive has more than {MAX_MEMBERS} members"
                        )
                    for member in members:
                        name = member.name
                        if not name or name.startswith("/") or os.path.isabs(name):
                            raise UnsafeArchive("archive member has an absolute name")
                        if ".." in name.split("/"):
                            raise UnsafeArchive("archive member escapes via '..'")
                        if member.isdev() or member.isfifo():
                            raise UnsafeArchive("archive member is a special file")
                        if member.issym() or member.islnk():
                            target = member.linkname or ""
                            if os.path.isabs(target) or ".." in target.split("/"):
                                raise UnsafeArchive("archive member links outside")
                    tar.extractall(real_dest, filter="data")
            except tarfile.TarError as exc:
                raise MaterializeFailed(
                    f"archive is not a readable tar ({type(exc).__name__})"
                ) from exc

    # -- public ------------------------------------------------------------
    def prepare(
        self, *, workspace_root: str, task_id: str, clone_path: str, commit: str
    ) -> str:
        """Export `commit` from `clone_path` into a fresh workspace. Returns path.

        Any failure removes whatever was created, so a retry is not blocked by a
        half-extracted directory that `WorkspaceExists` would then refuse.
        """
        workspace = task_workspace(workspace_root, task_id)

        if not isinstance(clone_path, str) or not os.path.isabs(clone_path):
            raise InvalidWorkspace("clone_path must be an absolute path")
        if not os.path.isdir(clone_path):
            raise MaterializeFailed("the pristine clone is missing")
        # The clone must live under the repo cache. `diff.check_layout` asserts
        # this at diff time; asserting it here too means a wrong clone_path is
        # caught BEFORE a container exists to mount anything.
        cache_root = _real(diffmod.REPO_CACHE_ROOT)
        if not _real(clone_path).startswith(cache_root + os.sep):
            raise InvalidWorkspace(
                f"clone_path must live under {diffmod.REPO_CACHE_ROOT}"
            )

        if os.path.exists(workspace):
            if os.listdir(workspace):
                raise WorkspaceExists("a non-empty workspace already exists")
            # An empty directory from an earlier failed attempt is fine to use.
        else:
            os.makedirs(workspace, exist_ok=True)

        created_parent = os.path.dirname(workspace)
        scratch = tempfile.mkdtemp(prefix="pi-ws-")
        try:
            env = self._archive_env(clone_path, scratch)
            result = self._runner.run(
                self._archive_argv(commit),
                env,
                scratch,
                max_bytes=int(self._limits["max_output_bytes"]),
                timeout=float(self._limits["timeout_s"]),
            )
            if result.returncode != 0:
                # Status only. git stderr can carry a path or a URL.
                raise MaterializeFailed(
                    f"git archive failed with status {result.returncode}"
                )
            if not result.stdout:
                raise MaterializeFailed("git archive produced no output")
            self._extract(result.stdout, workspace)
        except Exception:
            # Leave nothing half-built. A partial workspace would be mounted by a
            # retry and read as a task checkout that silently lost files.
            shutil.rmtree(workspace, ignore_errors=True)
            shutil.rmtree(created_parent, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

        return workspace

    def cleanup(self, *, workspace_root: str, task_id: str) -> bool:
        """Remove a task's workspace directory. Returns True if anything was removed.

        Refuses a path that is not a valid workspace, so a caller cannot aim this
        at an arbitrary directory by supplying a crafted id.
        """
        workspace = task_workspace(workspace_root, task_id)
        parent = os.path.dirname(workspace)
        removed = False
        if os.path.isdir(workspace):
            shutil.rmtree(workspace, ignore_errors=False)
            removed = True
        if os.path.isdir(parent) and not os.listdir(parent):
            try:
                os.rmdir(parent)
            except OSError:
                pass
        return removed


def _default_runner() -> Any:
    """The real git runner, imported lazily.

    Imported at call time rather than at module import so this module can be
    exercised on a host with no git, and so an import cycle through `preflight`
    (which imports `diff`, which this module also imports) is impossible.

    REUSES `preflight.SubprocessRunner` deliberately. It already writes child
    stderr to a temp FILE rather than a pipe — reading only stdout while a chatty
    child fills a stderr pipe deadlocks, and a deadlock here would stop every
    task. Duplicating that would be a second implementation of a subtle,
    already-reviewed thing.
    """
    import preflight as preflightmod

    return preflightmod.SubprocessRunner()
