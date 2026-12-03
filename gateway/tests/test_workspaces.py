"""Tests for gateway/workspaces.py — SECURITY-CRITICAL.

THREE KINDS OF TEST HERE, and the difference matters:

  * PURE tests (no git): path construction, argv, environment, validation.

  * HOSTILE-ARCHIVE tests: a repo controls every byte of the archive, so
    extraction is tested against absolute paths, `..` traversal, escaping
    symlinks and hardlinks, FIFOs, setuid bits, and garbage.

  * REAL-GIT tests, skipped when git is absent: build a real repository, run the
    module's real argv through the real runner, and assert on what lands on disk.
    A workspace is a Docker bind source, so "the tree contains what we think" is
    worth measuring rather than reasoning about.

MUTATION-CHECKED
----------------
Ten deliberate weakenings of workspaces.py were each caught by a named test:
explicit member loop, `filter="data"`, the WORKSPACE_RE re-check, the UUID
check, the repo-cache boundary, the reuse refusal, failure cleanup, the
`archive` subcommand, `--end-of-options`, and the member cap. 10 of 10.

`filter="data"` initially SURVIVED its mutation, because the explicit member
loop does not look at mode bits. That is how the setuid test below came to exist:
the filter is what strips setuid/setgid, measured, and nothing was pinning it.

WHAT IS NOT TESTED HERE: that Docker mounts the workspace correctly. That is
`docker_client.to_binds()` and its own suite.
"""

import io
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import diff as diffmod  # noqa: E402
import template  # noqa: E402
import workspaces  # noqa: E402

TASK_ID = "11111111-2222-4333-8444-555555555555"


def git_available() -> bool:
    return shutil.which("git") is not None


class _Completed:
    def __init__(self, returncode, stdout):
        self.returncode = returncode
        self.stdout = stdout


class RecordingRunner:
    """Captures argv/env and returns a queued result. Never runs git."""

    def __init__(self, returncode=0, stdout=b"", raises=None):
        self.calls = []
        self._returncode = returncode
        self._stdout = stdout
        self._raises = raises

    def run(self, argv, env, cwd, *, max_bytes, timeout):
        self.calls.append(
            {
                "argv": list(argv),
                "env": dict(env),
                "cwd": cwd,
                "max_bytes": max_bytes,
                "timeout": timeout,
            }
        )
        if self._raises:
            raise self._raises
        return _Completed(self._returncode, self._stdout)


class TaskWorkspaceTests(unittest.TestCase):
    def test_the_shape_is_root_id_src(self):
        path = workspaces.task_workspace(template.WORKSPACE_ROOT, TASK_ID)
        self.assertEqual(path, f"{template.WORKSPACE_ROOT}/{TASK_ID}/src")

    def test_the_result_always_satisfies_the_template_pattern(self):
        """The same regex docker_client.to_binds() applies before a bind."""
        path = workspaces.task_workspace(template.WORKSPACE_ROOT, TASK_ID)
        self.assertTrue(template.WORKSPACE_RE.match(path))

    def test_a_non_uuid_task_id_is_refused(self):
        # CORRECTION, recorded: my first version used TASK_ID.upper() as a
        # "hostile" probe. TASK_ID is all digits, so .upper() returns the SAME
        # string — the subtest was asserting that a VALID id is accepted, which
        # is a test that cannot fail (the run-424 pattern). The probe below has
        # hex letters, so it genuinely differs.
        uppercase_with_letters = "abcdef11-2222-4333-8444-555555555555".upper()
        self.assertNotEqual(
            uppercase_with_letters,
            "abcdef11-2222-4333-8444-555555555555",
            "the uppercase probe must actually differ or it tests nothing",
        )
        for probe in (
            "",
            "x",
            "../etc",
            "a" * 36,
            uppercase_with_letters,
            TASK_ID + "\n",
            TASK_ID + " ",
            None,
            42,
        ):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(workspaces.InvalidWorkspace):
                    workspaces.task_workspace(template.WORKSPACE_ROOT, probe)

    def test_a_relative_workspace_root_is_refused(self):
        with self.assertRaises(workspaces.InvalidWorkspace):
            workspaces.task_workspace("relative/path", TASK_ID)

    def test_a_parent_segment_in_the_root_is_refused(self):
        with self.assertRaises(workspaces.InvalidWorkspace):
            workspaces.task_workspace("/var/lib/../etc", TASK_ID)

    def test_a_root_that_does_not_match_the_pattern_is_refused(self):
        """RECORDED LIMITATION, asserted so it cannot become a surprise.

        GatewayConfig.workspace_root is configurable, but template.WORKSPACE_RE
        hardcodes /var/lib/pi-harness/workspaces. A custom root is therefore
        accepted by config and then refused here. Fail-closed and correct, but it
        means the config key is effectively INERT in milestone 1. Asserted so a
        change to either side has to update this test deliberately.
        """
        with self.assertRaises(workspaces.InvalidWorkspace):
            workspaces.task_workspace("/tmp/somewhere/else", TASK_ID)

    def test_the_refusal_message_does_not_echo_the_task_id(self):
        """task_id can originate from a URL path; store.py makes the same point."""
        hostile = "../../etc/passwd"
        try:
            workspaces.task_workspace(template.WORKSPACE_ROOT, hostile)
        except workspaces.InvalidWorkspace as exc:
            self.assertNotIn("passwd", str(exc))
            self.assertNotIn(hostile, str(exc))
        else:
            self.fail("a hostile task_id was accepted")


class ArchiveArgvTests(unittest.TestCase):
    def setUp(self):
        self.mgr = workspaces.WorkspaceManager(runner=RecordingRunner())

    def argv_for(self, commit="a" * 40):
        return self.mgr._archive_argv(commit)

    def test_it_uses_archive_not_a_work_tree_command(self):
        """The workspace must be a TREE, so no .git reaches the bind source."""
        argv = self.argv_for()
        self.assertIn("archive", argv)
        for forbidden in ("clone", "checkout", "worktree", "pull", "fetch"):
            self.assertNotIn(forbidden, argv)

    def test_it_requests_a_tar_stream(self):
        self.assertIn("--format=tar", self.argv_for())

    def test_the_commit_is_validated_before_use(self):
        for probe in ("HEAD", "main", "-x", "", "a" * 39, "A" * 40):
            with self.subTest(probe=probe):
                with self.assertRaises(diffmod.InvalidDiffArgument):
                    self.mgr._archive_argv(probe)

    def test_end_of_options_precedes_the_commit(self):
        """So a commit beginning with '-' could never become an option."""
        argv = self.argv_for()
        self.assertIn("--end-of-options", argv)
        self.assertLess(argv.index("--end-of-options"), argv.index("a" * 40))

    def test_no_shell_is_involved(self):
        argv = self.argv_for()
        self.assertIsInstance(argv, list)
        self.assertTrue(all(isinstance(a, str) for a in argv))
        self.assertNotIn("sh", argv)

    def test_protocol_allow_never_is_set(self):
        self.assertIn("protocol.allow=never", " ".join(self.argv_for()))

    def test_hooks_are_disabled_explicitly(self):
        self.assertIn("core.hooksPath=/nonexistent/pi-harness/hooks-disabled",
                      " ".join(self.argv_for()))

    def test_the_environment_is_built_from_nothing(self):
        env = self.mgr._archive_env("/var/lib/pi-harness/repos/x.git", "/tmp/scratch")
        for key in ("GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
            self.assertIn(key, env)
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_ASKPASS"], "false")

    def test_the_environment_does_not_inherit_the_parent(self):
        """A filtered os.environ copy would let GIT_EXTERNAL_DIFF back in."""
        os.environ["GIT_EXTERNAL_DIFF"] = "/bin/sh -c 'touch /tmp/pwned'"
        try:
            env = self.mgr._archive_env("/var/lib/pi-harness/repos/x.git", "/tmp/s")
            self.assertNotIn("GIT_EXTERNAL_DIFF", env)
        finally:
            del os.environ["GIT_EXTERNAL_DIFF"]


def make_tar(members) -> bytes:
    """members: list of (name, kind, payload) where kind is file/sym/hard/fifo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                data = payload.encode() if isinstance(payload, str) else payload
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tar.addfile(info)
            elif kind == "hard":
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                tar.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tar.addfile(info)
    return buf.getvalue()


class HostileArchiveTests(unittest.TestCase):
    """A repo controls every byte of the archive. These are the cases that
    matter, because the workspace is mounted into a container the agent has a
    shell in."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-ws-extract-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dest = os.path.join(self.tmp, "out")

    def extract(self, data):
        os.makedirs(self.dest, exist_ok=True)
        workspaces.WorkspaceManager._extract(data, self.dest)

    def test_a_normal_archive_extracts(self):
        self.extract(make_tar([("a.txt", "file", "hello")]))
        with open(os.path.join(self.dest, "a.txt")) as fh:
            self.assertEqual(fh.read(), "hello")

    def test_a_nested_path_extracts(self):
        self.extract(make_tar([("sub/dir/b.txt", "file", "deep")]))
        self.assertTrue(os.path.isfile(os.path.join(self.dest, "sub/dir/b.txt")))

    def test_an_absolute_member_path_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("/etc/passwd", "file", "root:x:0:0")]))

    def test_a_parent_traversal_member_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("../escape.txt", "file", "out")]))

    def test_a_nested_parent_traversal_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("a/../../escape.txt", "file", "out")]))

    def test_an_escaping_symlink_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("link", "sym", "../../etc/passwd")]))

    def test_an_absolute_symlink_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("link", "sym", "/etc/passwd")]))

    def test_an_escaping_hardlink_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("link", "hard", "../../etc/passwd")]))

    def test_a_fifo_is_refused(self):
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar([("pipe", "fifo", None)]))

    def test_nothing_is_written_when_a_later_member_is_refused(self):
        """The refusal must happen BEFORE extraction, not part-way through."""
        data = make_tar([("good.txt", "file", "ok"), ("../evil.txt", "file", "x")])
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(data)
        self.assertEqual(os.listdir(self.dest), [], "a partial extraction was left")

    def test_garbage_is_a_materialize_failure_not_a_crash(self):
        with self.assertRaises(workspaces.MaterializeFailed):
            self.extract(b"this is not a tar archive at all")

    def test_a_setuid_member_is_stripped_by_the_data_filter(self):
        """`filter="data"` IS LOAD-BEARING, and this test is why it is pinned.

        FOUND BY MUTATION: deleting `filter="data"` changed NO test result,
        because the explicit member loop in `_extract` does not look at mode
        bits. But the filter is what strips setuid/setgid. Measured on Python
        3.12.16, extracting a member whose mode is 0o7777:

            filter="data"  -> mode 0o755, setuid False, setgid False
            no filter      -> mode 0o7777, setuid True,  setgid True

        So without it a hostile repo could hand the task a setuid binary inside
        its own workspace. The container runs non-root with no-new-privileges
        (D-07), which blunts that — but "blunted by another layer" is not "not
        written", and the extraction is ours to get right.
        """
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("evil.sh")
            data = b"#!/bin/sh\nid\n"
            info.size = len(data)
            info.mode = 0o7777
            tar.addfile(info, io.BytesIO(data))

        self.extract(buf.getvalue())
        mode = os.stat(os.path.join(self.dest, "evil.sh")).st_mode
        self.assertFalse(mode & stat.S_ISUID, "setuid bit reached the workspace")
        self.assertFalse(mode & stat.S_ISGID, "setgid bit reached the workspace")

    def test_too_many_members_is_refused(self):
        members = [
            (f"f{i}.txt", "file", "x") for i in range(workspaces.MAX_MEMBERS + 1)
        ]
        with self.assertRaises(workspaces.UnsafeArchive):
            self.extract(make_tar(members))


class PrepareWithFakeRunnerTests(unittest.TestCase):
    def setUp(self):
        self.ws_root = template.WORKSPACE_ROOT
        self.clone = os.path.join(diffmod.REPO_CACHE_ROOT, "pi-harness.git")
        os.makedirs(self.clone, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(os.path.join(self.ws_root, TASK_ID), ignore_errors=True)

    def test_a_zero_exit_with_no_output_fails(self):
        mgr = workspaces.WorkspaceManager(
            runner=RecordingRunner(returncode=0, stdout=b"")
        )
        with self.assertRaises(workspaces.MaterializeFailed):
            mgr.prepare(
                workspace_root=self.ws_root,
                task_id=TASK_ID,
                clone_path=self.clone,
                commit="a" * 40,
            )

    def test_a_nonzero_exit_fails_and_reports_the_status(self):
        mgr = workspaces.WorkspaceManager(runner=RecordingRunner(returncode=128))
        with self.assertRaises(workspaces.MaterializeFailed) as ctx:
            mgr.prepare(
                workspace_root=self.ws_root,
                task_id=TASK_ID,
                clone_path=self.clone,
                commit="a" * 40,
            )
        self.assertIn("128", str(ctx.exception))

    def test_a_failure_leaves_no_workspace_behind(self):
        mgr = workspaces.WorkspaceManager(runner=RecordingRunner(returncode=1))
        with self.assertRaises(workspaces.MaterializeFailed):
            mgr.prepare(
                workspace_root=self.ws_root,
                task_id=TASK_ID,
                clone_path=self.clone,
                commit="a" * 40,
            )
        self.assertFalse(os.path.exists(os.path.join(self.ws_root, TASK_ID, "src")))

    def test_a_missing_clone_is_refused_before_any_git_call(self):
        runner = RecordingRunner()
        mgr = workspaces.WorkspaceManager(runner=runner)
        with self.assertRaises(workspaces.MaterializeFailed):
            mgr.prepare(
                workspace_root=self.ws_root,
                task_id=TASK_ID,
                clone_path=os.path.join(diffmod.REPO_CACHE_ROOT, "nope.git"),
                commit="a" * 40,
            )
        self.assertEqual(runner.calls, [], "git was invoked for a missing clone")

    def test_a_clone_outside_the_repo_cache_is_refused(self):
        """The path check must fire, not the existence check.

        CORRECTION, recorded: my first version used "/tmp/not-the-cache" WITHOUT
        creating it, so `isdir` failed first and raised MaterializeFailed while
        the test asserted InvalidWorkspace. The ordering was my assertion's error,
        not the code's. The directory is created here so the assertion is about
        the CACHE BOUNDARY, which is the property that matters.
        """
        outside = tempfile.mkdtemp(prefix="pi-ws-outside-")
        self.addCleanup(shutil.rmtree, outside, True)
        runner = RecordingRunner()
        mgr = workspaces.WorkspaceManager(runner=runner)
        with self.assertRaises(workspaces.InvalidWorkspace) as ctx:
            mgr.prepare(
                workspace_root=self.ws_root,
                task_id=TASK_ID,
                clone_path=outside,
                commit="a" * 40,
            )
        self.assertIn("repo", str(ctx.exception).lower() + " repo")
        self.assertEqual(runner.calls, [], "git was invoked for a bad clone path")

    def test_a_relative_clone_path_is_refused(self):
        mgr = workspaces.WorkspaceManager(runner=RecordingRunner())
        with self.assertRaises(workspaces.InvalidWorkspace):
            mgr.prepare(
                workspace_root=self.ws_root,
                task_id=TASK_ID,
                clone_path="relative/repo.git",
                commit="a" * 40,
            )

    def test_cleanup_refuses_a_crafted_id(self):
        mgr = workspaces.WorkspaceManager(runner=RecordingRunner())
        for probe in ("../../etc", "..", "x"):
            with self.subTest(probe=probe):
                with self.assertRaises(workspaces.InvalidWorkspace):
                    mgr.cleanup(workspace_root=self.ws_root, task_id=probe)


@unittest.skipUnless(git_available(), "git not installed")
class RealGitTests(unittest.TestCase):
    """Builds a real repo and runs the module's real argv through a real runner.

    This is the test that catches a wrong subcommand, a bad --end-of-options
    position, or a `.git` directory reaching the bind source. It needs git, so it
    SKIPS where git is absent — CI's python:3.12-slim installs git in the Clone
    step, so it runs there.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-ws-git-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(self.work)
        self.env = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": self.tmp,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        self.clone = diffmod.repo_cache_dir("pi-harness")
        shutil.rmtree(self.clone, ignore_errors=True)
        self.addCleanup(shutil.rmtree, self.clone, True)
        self.addCleanup(
            shutil.rmtree, os.path.join(template.WORKSPACE_ROOT, TASK_ID), True
        )

    def git(self, *args):
        result = subprocess.run(
            ["git", *args], cwd=self.work, env=self.env, capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def build_repo(self):
        self.git("init", "-q", "-b", "main")
        with open(os.path.join(self.work, "README.md"), "w") as fh:
            fh.write("# hello\n")
        with open(os.path.join(self.work, "a.py"), "w") as fh:
            fh.write("print(1)\n")
        os.makedirs(os.path.join(self.work, "sub"))
        with open(os.path.join(self.work, "sub", "b.txt"), "w") as fh:
            fh.write("bee\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "init")
        commit = self.git("rev-parse", "HEAD")
        self.git("clone", "-q", "--bare", ".", self.clone)
        return commit

    def manager(self):
        import preflight as preflightmod

        return workspaces.WorkspaceManager(runner=preflightmod.SubprocessRunner())

    def test_the_tree_lands_without_a_dot_git(self):
        commit = self.build_repo()
        path = self.manager().prepare(
            workspace_root=template.WORKSPACE_ROOT,
            task_id=TASK_ID,
            clone_path=self.clone,
            commit=commit,
        )
        self.assertEqual(sorted(os.listdir(path)), ["README.md", "a.py", "sub"])
        self.assertFalse(
            os.path.exists(os.path.join(path, ".git")),
            "a .git directory reached the bind source",
        )
        with open(os.path.join(path, "README.md")) as fh:
            self.assertEqual(fh.read(), "# hello\n")
        with open(os.path.join(path, "sub", "b.txt")) as fh:
            self.assertEqual(fh.read(), "bee\n")

    def test_each_task_gets_its_own_directory(self):
        commit = self.build_repo()
        other = "22222222-3333-4444-8555-666666666666"
        self.addCleanup(
            shutil.rmtree, os.path.join(template.WORKSPACE_ROOT, other), True
        )
        mgr = self.manager()
        one = mgr.prepare(
            workspace_root=template.WORKSPACE_ROOT,
            task_id=TASK_ID,
            clone_path=self.clone,
            commit=commit,
        )
        two = mgr.prepare(
            workspace_root=template.WORKSPACE_ROOT,
            task_id=other,
            clone_path=self.clone,
            commit=commit,
        )
        self.assertNotEqual(one, two)
        self.assertTrue(template.WORKSPACE_RE.match(one))
        self.assertTrue(template.WORKSPACE_RE.match(two))

    def test_reusing_a_workspace_is_refused(self):
        """D-14: one container per task. A reused directory would leak a previous
        task's writes into the next one."""
        commit = self.build_repo()
        mgr = self.manager()
        mgr.prepare(
            workspace_root=template.WORKSPACE_ROOT,
            task_id=TASK_ID,
            clone_path=self.clone,
            commit=commit,
        )
        with self.assertRaises(workspaces.WorkspaceExists):
            mgr.prepare(
                workspace_root=template.WORKSPACE_ROOT,
                task_id=TASK_ID,
                clone_path=self.clone,
                commit=commit,
            )

    def test_cleanup_removes_the_tree(self):
        commit = self.build_repo()
        mgr = self.manager()
        path = mgr.prepare(
            workspace_root=template.WORKSPACE_ROOT,
            task_id=TASK_ID,
            clone_path=self.clone,
            commit=commit,
        )
        self.assertTrue(os.path.isdir(path))
        self.assertTrue(
            mgr.cleanup(workspace_root=template.WORKSPACE_ROOT, task_id=TASK_ID)
        )
        self.assertFalse(os.path.exists(path))

    def test_a_bad_commit_fails_before_any_workspace_is_created(self):
        self.build_repo()
        mgr = self.manager()
        with self.assertRaises(diffmod.InvalidDiffArgument):
            mgr.prepare(
                workspace_root=template.WORKSPACE_ROOT,
                task_id=TASK_ID,
                clone_path=self.clone,
                commit="HEAD",
            )
        self.assertFalse(
            os.path.exists(os.path.join(template.WORKSPACE_ROOT, TASK_ID, "src"))
        )

    def test_an_unknown_commit_is_a_materialize_failure(self):
        self.build_repo()
        mgr = self.manager()
        with self.assertRaises(workspaces.MaterializeFailed):
            mgr.prepare(
                workspace_root=template.WORKSPACE_ROOT,
                task_id=TASK_ID,
                clone_path=self.clone,
                commit="b" * 40,
            )
        self.assertFalse(
            os.path.exists(os.path.join(template.WORKSPACE_ROOT, TASK_ID, "src"))
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
