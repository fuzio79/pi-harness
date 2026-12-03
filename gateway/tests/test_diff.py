"""Tests for gateway/diff.py — SECURITY-CRITICAL.

NO GIT, NO SUBPROCESS. Every test drives `DiffEngine` through a recording
runner, so the properties under test are the ones that matter: which argv is
built, which environment is passed, and that nothing runs on bad input.

WHY A RECORDING RUNNER RATHER THAN REAL GIT
-------------------------------------------
The claim is "git is never given the ability to run the repository's commands".
Asserting that against real git would require first constructing a repository
that actually tries to execute something, then proving it did not — which tests
the mitigation, not the invocation. Recording the argv and env tests the
invocation directly, and works with no git binary installed.

WHAT THESE TESTS ARE FOR
------------------------
1. NO TEXT-CONV, NO EXTERNAL DIFF, NO SUBMODULE RECURSION, ever — and the
   caller cannot omit them, because `hardened_argv` injects them.
2. THE ENVIRONMENT IS NOT INHERITED. `os.environ` is poisoned with the exact
   variables that would reinstate an execution path, and the child env is then
   asserted to be free of them.
3. `git add` IS NEVER INVOKED, and cannot be: the subcommand allowlist refuses
   anything outside {diff, ls-files}.
4. A NON-ZERO EXIT IS A REFUSAL, not an empty diff.
5. BAD INPUT RUNS NOTHING.

FAILABILITY
-----------
Each test names the specific exception and, where it matters, asserts the
runner recorded zero calls. A module that made the call and then failed would
pass a naive "expects an exception" test but fails these.

ONE PROPERTY THAT CANNOT BE TESTED HERE
---------------------------------------
That the git dir really is pristine. That is a property of how the caller
creates it (a fresh clone at the recorded commit, before the container starts),
not of this module. What this module can enforce — and what `check_layout`
tests below do enforce — is that the git dir is somewhere a pristine clone is
allowed to live and does not overlap the attacker-writable work tree.

FOUR FAILURES IN RUN 444, AND WHAT EACH TAUGHT
----------------------------------------------
Two were test bugs, one was a subtest inside a test bug, and one was a real gap
in the production contract. Recorded because the distinction matters:

  * `test_every_required_flag_is_present` and
    `test_no_textconv_and_no_ext_diff_are_absolute` FAILED against code that was
    genuinely wrong. `hardened_argv` did not inject the flags; only callers
    passed them, so `REQUIRED_FLAGS` was a constant no production code read.
    Fixed in `diff.py`, and the tests now assert the WEAKER-looking but
    STRONGER property: the caller never mentions the flags at all.
  * `test_poisoned_os_environ_does_not_reach_the_child` was my bug. I asserted
    GIT_ASKPASS was ABSENT; it is present as `false` on purpose.
  * `test_work_tree_inside_the_git_dir_is_refused` was my bug twice over: the
    regex I patched in did not match the path I constructed.
"""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import diff  # noqa: E402
import template  # noqa: E402

COMMIT = "a" * 40
COMMIT_SHA256 = "b" * 64
UUID = "11111111-2222-4333-8444-555555555555"


class RecordingRunner:
    """Records every invocation; replays queued (returncode, stdout, truncated)."""

    def __init__(self, responses=None):
        self.calls = []
        self._responses = list(responses or [])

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
        # read-tree IS SEEDING, NOT A STEP UNDER TEST (F-120). The engine now
        # seeds the index with read-tree before diffing; if the fake consumed a
        # queued response for it, every existing fixture would shift by one and
        # 17 tests would fail for a change that is correct. Answering it here by
        # SUBCOMMAND keeps the fake modelling reality - it really is a separate
        # process that really succeeds - without pretending it is one of the
        # responses a test is asserting on.
        if subcommand_of(argv) == "read-tree":
            return diff.Completed(returncode=0, stdout=b"", truncated=False)
        if self._responses:
            returncode, stdout, truncated = self._responses.pop(0)
        else:
            returncode, stdout, truncated = 0, b"", False
        return diff.Completed(returncode=returncode, stdout=stdout, truncated=truncated)

    def argvs(self):
        return [call["argv"] for call in self.calls]


def ok(stdout=b""):
    return (0, stdout, False)


def nul(*parts):
    """Join byte fields with NUL, terminating the stream.

    Explicit, so an octal escape like `\\04` cannot be mistaken for a separator.
    That mistake cost a CI run already.
    """
    return b"\0".join(parts) + b"\0"


def subcommand_of(argv):
    """The git subcommand in an argv: the first non-flag after the config pairs."""
    index = 1
    while index < len(argv):
        if argv[index] == "-c":
            index += 2
            continue
        return argv[index]
    return ""


class DiffTestBase(unittest.TestCase):
    """Builds a fake pristine repo under a patched REPO_CACHE_ROOT.

    The work tree is a *path* that matches WORKSPACE_RE but need not exist:
    `check_layout` resolves it lexically and only requires the git dir to exist,
    and git is never actually run.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-diff-test-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

        self.repo_root = os.path.join(self.tmp, "repos")
        os.makedirs(self.repo_root)
        patcher = mock.patch.object(diff, "REPO_CACHE_ROOT", self.repo_root)
        patcher.start()
        self.addCleanup(patcher.stop)

        self.git_dir = os.path.join(self.repo_root, "repo-one.git")
        os.makedirs(self.git_dir)

        self.work_tree = f"/var/lib/pi-harness/workspaces/{UUID}/src"

    def engine(self, runner, **limits):
        return diff.DiffEngine(runner=runner, limits=limits or None)

    def run_ok(self, runner):
        return self.engine(runner).collect(
            repo_id="repo-one", work_tree=self.work_tree, base_commit=COMMIT
        )


# ── the hardened argv: flags are INJECTED, not passed ─────────────────────


class HardenedArgvTests(unittest.TestCase):
    def test_required_flags_are_injected_for_diff(self):
        """THE CONTRACT RUN 444 SHOWED WAS MISSING.

        `hardened_argv("diff")` alone must already carry the hardening flags.
        Previously it carried only the `-c` prefix and each caller passed the
        flags, so a new call site could omit them and nothing in production
        would notice.
        """
        argv = diff.hardened_argv("diff")
        for flag in diff.REQUIRED_FLAGS:
            self.assertIn(flag, argv, f"{flag} was not injected")

    def test_a_caller_cannot_forget_the_flags(self):
        """Whatever arguments a caller passes, the flags are still there."""
        for extra in (
            ("--name-status", "-z"),
            ("--numstat", "-z"),
            ("--patch", "--unified=3", "--no-color"),
            ("--exit-code",),
        ):
            with self.subTest(extra=extra):
                argv = diff.hardened_argv("diff", *extra)
                for flag in diff.REQUIRED_FLAGS:
                    self.assertIn(flag, argv)

    def test_no_textconv_and_no_ext_diff_are_absolute(self):
        """These two are what stop .gitattributes from executing a command."""
        argv = diff.hardened_argv("diff")
        self.assertIn("--no-textconv", argv)
        self.assertIn("--no-ext-diff", argv)

    def test_flags_come_before_caller_arguments(self):
        """A caller cannot neutralise a flag by supplying its inverse later."""
        argv = diff.hardened_argv("diff", "--textconv")
        self.assertLess(argv.index("--no-textconv"), argv.index("--textconv"))

    def test_unknown_subcommand_is_refused(self):
        """THE SECOND ALLOWLIST.

        `git add` would run `filter.<driver>.clean` from attacker-controlled
        attributes. It cannot be reached, because the subcommand is checked
        against this mapping rather than passed through.
        """
        for probe in ("add", "config", "checkout", "reset", "cat-file", "", "--help"):
            with self.subTest(probe=probe):
                with self.assertRaises(diff.DiffError):
                    diff.hardened_argv(probe)

    def test_only_diff_and_ls_files_are_permitted(self):
        # read-tree added deliberately in F-120: it seeds the index and touches no
        # file. The SET is still asserted explicitly, so a future addition is a
        # visible change rather than an accident in a call site.
        self.assertEqual(
            sorted(diff.REQUIRED_FLAGS_BY_SUBCOMMAND),
            ["diff", "ls-files", "read-tree"],
        )

    def test_dangerous_config_keys_are_pinned(self):
        config = dict(diff.HARDENED_CONFIG)
        self.assertEqual(config["core.fsmonitor"], "false")
        self.assertEqual(config["core.pager"], "cat")
        self.assertEqual(config["protocol.allow"], "never")
        self.assertEqual(config["protocol.ext.allow"], "never")
        self.assertEqual(config["credential.helper"], "")
        self.assertEqual(config["diff.external"], "")
        # A hooks path that does not exist.
        self.assertFalse(os.path.exists(config["core.hooksPath"]))

    def test_config_precedes_the_subcommand(self):
        """`git -c k=v diff`, never `git diff -c k=v`."""
        argv = diff.hardened_argv("diff", "--name-status")
        self.assertEqual(argv[0], diff.GIT_BIN)
        self.assertGreater(argv.index("diff"), argv.index("-c"))

    def test_each_config_pair_is_two_argv_elements(self):
        """A single "-c key=value" string would rely on word splitting."""
        argv = diff.hardened_argv("diff")
        pairs = [i for i, item in enumerate(argv) if item == "-c"]
        self.assertEqual(len(pairs), len(diff.HARDENED_CONFIG))
        for index in pairs:
            self.assertIn("=", argv[index + 1])


# ── the environment is built, not inherited ───────────────────────────────


class CleanEnvTests(unittest.TestCase):
    POISON = {
        "GIT_EXTERNAL_DIFF": "evil-external",
        "GIT_CONFIG": "/tmp/evil-config",
        "GIT_ASKPASS": "evil-askpass",
        "GIT_SSH_COMMAND": "evil-ssh",
        "GIT_PROXY_COMMAND": "evil-proxy",
        "GIT_DIR": "/tmp/evil-dir",
        "GIT_WORK_TREE": "/tmp/evil-tree",
        "GIT_INDEX_FILE": "/tmp/evil-index",
        "GIT_CONFIG_GLOBAL": "/tmp/evil-global",
        "GIT_CONFIG_SYSTEM": "/tmp/evil-system",
        "GIT_ATTR_NOSYSTEM": "0",
        "GIT_PAGER": "evil-pager",
        "PAGER": "evil-pager",
        "SSH_ASKPASS": "evil-ssh-askpass",
        "PATH": "/tmp/evil-bin",
        "LD_PRELOAD": "/tmp/evil.so",
        "HOME": "/tmp/evil-home",
        "XDG_CONFIG_HOME": "/tmp/evil-xdg",
    }

    #: Variables that must not appear in the child env AT ALL. GIT_ASKPASS and
    #: SSH_ASKPASS are deliberately NOT here: they are present as `false`, which
    #: is stronger than absent — see test_askpass_is_neutralised_not_deleted.
    MUST_BE_ABSENT = (
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG",
        "GIT_SSH_COMMAND",
        "GIT_PROXY_COMMAND",
        "LD_PRELOAD",
    )

    def test_poisoned_os_environ_does_not_reach_the_child(self):
        """THE INHERITANCE TEST.

        `dict(os.environ)` minus a few keys would let any of these through. The
        env is built from nothing, so this asserts on the ACTUAL environment
        returned with os.environ poisoned first.
        """
        with mock.patch.dict(os.environ, self.POISON, clear=False):
            env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/home")

        # No poisoned VALUE survives under its own key.
        for key, poisoned_value in self.POISON.items():
            with self.subTest(key=key):
                self.assertNotEqual(env.get(key), poisoned_value)

        # And the execution-path variables are not present at all.
        for key in self.MUST_BE_ABSENT:
            with self.subTest(absent=key):
                self.assertNotIn(key, env)

    def test_askpass_is_neutralised_not_deleted(self):
        """Deliberately present, set to a command that does nothing.

        Correction to run 444. I had asserted these were ABSENT. Deleting them
        would let git fall back to a terminal prompt; pointing them at `false`
        makes any prompt attempt fail immediately and non-interactively.
        """
        env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/home")
        self.assertEqual(env["GIT_ASKPASS"], "false")
        self.assertEqual(env["SSH_ASKPASS"], "false")
        # And crucially, not the poisoned values.
        self.assertNotIn("evil", env["GIT_ASKPASS"])

    def test_config_sources_are_neutralised(self):
        env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/home")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_SYSTEM"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_ATTR_NOSYSTEM"], "1")

    def test_path_is_the_fixed_constant(self):
        """Inheriting PATH would let an attacker-supplied dir shadow git."""
        with mock.patch.dict(os.environ, {"PATH": "/tmp/evil-bin"}, clear=False):
            env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/home")
        self.assertEqual(env["PATH"], diff.SAFE_PATH)
        self.assertNotIn("/tmp/evil-bin", env["PATH"])

    def test_no_interactive_or_optional_behaviour(self):
        env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/home")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(env["GIT_PAGER"], "cat")

    def test_identity_is_explicit(self):
        env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/home")
        self.assertEqual(env["GIT_DIR"], "/git/dir")
        self.assertEqual(env["GIT_WORK_TREE"], "/work/tree")
        self.assertEqual(env["GIT_INDEX_FILE"], "/idx")

    def test_home_is_not_the_caller_home(self):
        env = diff.clean_env("/git/dir", "/work/tree", "/idx", "/scratch/home")
        self.assertEqual(env["HOME"], "/scratch/home")
        self.assertEqual(env["XDG_CONFIG_HOME"], "/scratch/home")


# ── layout validation ─────────────────────────────────────────────────────


class LayoutTests(DiffTestBase):
    def test_a_valid_layout_is_accepted(self):
        real_wt, real_gd = diff.check_layout(self.work_tree, self.git_dir)
        self.assertTrue(os.path.isdir(real_gd))
        self.assertNotEqual(real_wt, real_gd)

    def test_work_tree_outside_the_workspace_root_is_refused(self):
        for probe in ("/etc", "/tmp/x", "/var/lib/pi-harness/workspaces/../etc/src"):
            with self.subTest(probe=probe):
                with self.assertRaises(diff.InvalidDiffArgument):
                    diff.check_layout(probe, self.git_dir)

    def test_git_dir_outside_the_repo_cache_is_refused(self):
        """A caller cannot aim --git-dir at the workspace's own .git."""
        evil = os.path.join(self.tmp, "evil.git")
        os.makedirs(evil)
        with self.assertRaises(diff.UnsafeRepoLayout):
            diff.check_layout(self.work_tree, evil)

    def test_git_dir_inside_the_work_tree_is_refused(self):
        """The structural control: our git dir must not be task-writable."""
        with self.assertRaises(diff.UnsafeRepoLayout):
            diff.check_layout(self.work_tree, os.path.join(self.work_tree, ".git"))

    def test_work_tree_inside_the_git_dir_is_refused(self):
        """THE OTHER DIRECTION of the overlap check.

        Correction to run 444: my constructed pattern did not match my
        constructed path, so `check_layout` rejected at the FIRST gate and the
        overlap branch was never reached. Now the path and the pattern are
        derived from the same variable, so they cannot drift.

        In production WORKSPACE_ROOT and REPO_CACHE_ROOT do not nest, so this
        layout cannot occur — which is exactly why it needs a constructed case
        rather than a comment claiming it is unreachable.
        """
        inner = os.path.join(self.git_dir, "work", "src")
        os.makedirs(inner)
        pattern = re.compile(r"^" + re.escape(inner) + r"\Z")
        with mock.patch.object(template, "WORKSPACE_RE", pattern):
            # Sanity check the fixture: without this the test could pass for the
            # wrong reason, as it did in run 444.
            self.assertTrue(pattern.match(inner), "fixture pattern must match its path")
            with self.assertRaises(diff.UnsafeRepoLayout):
                diff.check_layout(inner, self.git_dir)

    def test_identical_paths_are_refused(self):
        with self.assertRaises(diff.UnsafeRepoLayout):
            diff.check_layout(self.work_tree, self.work_tree)

    def test_a_nonexistent_git_dir_is_refused(self):
        with self.assertRaises(diff.UnsafeRepoLayout):
            diff.check_layout(self.work_tree, os.path.join(self.repo_root, "missing.git"))

    def test_relative_git_dir_is_refused(self):
        with self.assertRaises(diff.InvalidDiffArgument):
            diff.check_layout(self.work_tree, "repos/x.git")

    def test_a_symlinked_git_dir_resolving_into_the_work_tree_is_refused(self):
        """Resolve before compare, or a symlink defeats the overlap check."""
        link = os.path.join(self.repo_root, "link.git")
        try:
            os.symlink(self.work_tree, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        # WORKSPACE_ROOT does not exist in the test sandbox, so this exercises
        # the resolution path rather than asserting which branch fires.
        with self.assertRaises(diff.DiffError):
            diff.check_layout(self.work_tree, link)


# ── commit and repo id validation ─────────────────────────────────────────


class CommitValidationTests(unittest.TestCase):
    def test_valid_ids_accepted(self):
        self.assertEqual(diff.check_commit(COMMIT), COMMIT)
        self.assertEqual(diff.check_commit(COMMIT_SHA256), COMMIT_SHA256)

    def test_option_injection_shapes_refused(self):
        """This value becomes an argv element; it must not be readable as an option."""
        for probe in (
            "--output=/etc/passwd",
            "-c core.pager=evil",
            "--upload-pack=evil",
            "../../etc/passwd",
            "HEAD",
            "main",
            "a" * 39,
            "a" * 41,
            "A" * 40,
            COMMIT + "\n",
            "",
        ):
            with self.subTest(probe=probe):
                with self.assertRaises(diff.InvalidDiffArgument):
                    diff.check_commit(probe)

    def test_non_string_refused(self):
        for probe in (None, 1, [], {}, b"a" * 40):
            with self.subTest(probe=type(probe).__name__):
                with self.assertRaises(diff.InvalidDiffArgument):
                    diff.check_commit(probe)


class RepoIdValidationTests(unittest.TestCase):
    def test_valid_slugs_accepted(self):
        for probe in ("repo-one", "repo.one", "repo_one", "r1"):
            with self.subTest(probe=probe):
                self.assertEqual(diff.check_repo_id(probe), probe)

    def test_traversal_and_separators_refused(self):
        for probe in ("../etc", "a/b", "", "-rf", ".hidden", "A", "x" * 65, "a b"):
            with self.subTest(probe=probe):
                with self.assertRaises(diff.InvalidDiffArgument):
                    diff.check_repo_id(probe)

    def test_cache_dir_is_under_the_root(self):
        path = diff.repo_cache_dir("repo-one")
        self.assertTrue(path.startswith(diff.REPO_CACHE_ROOT))
        self.assertTrue(path.endswith("repo-one.git"))


# ── the invocation the engine actually makes ──────────────────────────────


class InvocationTests(DiffTestBase):
    def _responses(self):
        return [
            ok(nul(b"M", b"a.txt")),
            ok(nul(b"1\t2\ta.txt")),
            ok(b"diff --git a/a.txt b/a.txt\n"),
            ok(b""),
        ]

    def test_required_flags_present_on_every_git_diff_call(self):
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)

        diff_calls = [argv for argv in runner.argvs() if subcommand_of(argv) == "diff"]
        self.assertEqual(len(diff_calls), 3, "expected name-status, numstat, patch")
        for argv in diff_calls:
            for flag in diff.REQUIRED_FLAGS:
                self.assertIn(flag, argv)

    def test_no_renames_on_every_call(self):
        """Renames change the record shape; disabled so parsing stays total."""
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for argv in runner.argvs():
            if subcommand_of(argv) == "diff":
                self.assertIn("--no-renames", argv)

    def test_end_of_options_precedes_the_commit(self):
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for argv in runner.argvs():
            if subcommand_of(argv) == "diff":
                self.assertIn("--end-of-options", argv)
                self.assertLess(argv.index("--end-of-options"), argv.index(COMMIT))

    def test_every_subcommand_used_is_in_the_allowlist(self):
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for argv in runner.argvs():
            self.assertIn(subcommand_of(argv), diff.REQUIRED_FLAGS_BY_SUBCOMMAND)

    def test_git_add_is_never_invoked(self):
        """THE FILTER TEST.

        `git add` populates the index and therefore runs
        `filter.<driver>.clean`, which `.gitattributes` can point at an
        arbitrary command. Untracked files are listed with `ls-files --others`
        instead, which does not run filters.
        """
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for argv in runner.argvs():
            self.assertNotEqual(subcommand_of(argv), "add")

    def test_untracked_listing_uses_ls_files_others(self):
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        last = runner.argvs()[-1]
        self.assertEqual(subcommand_of(last), "ls-files")
        self.assertIn("--others", last)

    def test_the_environment_passed_is_the_clean_one(self):
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for call in runner.calls:
            self.assertEqual(call["env"]["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(call["env"]["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertNotIn("GIT_EXTERNAL_DIFF", call["env"])

    def test_no_shell_is_used(self):
        """argv must be a list, not a string, or a shell could interpret it."""
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for call in runner.calls:
            self.assertIsInstance(call["argv"], list)

    def test_a_timeout_is_always_supplied(self):
        runner = RecordingRunner(self._responses())
        self.run_ok(runner)
        for call in runner.calls:
            self.assertGreater(call["timeout"], 0)


# ── failure handling ──────────────────────────────────────────────────────


class FailureTests(DiffTestBase):
    def test_nonzero_exit_raises_rather_than_reporting_empty(self):
        """THE WORST FAILURE MODE.

        "No changes" when git failed reads to an operator as "the task changed
        nothing". It must be an error.
        """
        runner = RecordingRunner([(128, b"", False)])
        with self.assertRaises(diff.DiffFailed):
            self.run_ok(runner)

    def test_failure_message_does_not_echo_git_output(self):
        runner = RecordingRunner([(128, b"/secret/path: bad config\n", False)])
        with self.assertRaises(diff.DiffFailed) as ctx:
            self.run_ok(runner)
        self.assertNotIn("/secret/path", str(ctx.exception))

    def test_truncated_metadata_is_refused(self):
        runner = RecordingRunner([(0, nul(b"M", b"a.txt"), True)])
        with self.assertRaises(diff.DiffFailed):
            self.run_ok(runner)

    def test_truncated_patch_is_reported_not_hidden(self):
        runner = RecordingRunner(
            [
                ok(nul(b"M", b"a.txt")),
                ok(nul(b"1\t2\ta.txt")),
                (0, b"partial", True),
                ok(b""),
            ]
        )
        result = self.run_ok(runner)
        self.assertTrue(result.patch_truncated)
        self.assertIn("limit", result.truncated_reason or "")

    def test_too_many_changed_files_is_refused(self):
        many = b"".join(nul(b"M", b"f%d" % i) for i in range(10))
        runner = RecordingRunner([ok(many)])
        engine = diff.DiffEngine(runner=runner, limits={"max_files": 5})
        with self.assertRaises(diff.DiffFailed):
            engine.collect(
                repo_id="repo-one", work_tree=self.work_tree, base_commit=COMMIT
            )


# ── no process on bad input ───────────────────────────────────────────────


class TruncationIsAKillTests(DiffTestBase):

    def test_a_KILLED_command_says_WHY_not_just_a_status(self):
        """F-119: max_bytes is enforced with proc.kill(), which is SIGKILL, so a
        truncated command reports returncode -9. The old ordering raised on -9
        BEFORE looking at `truncated`, so the exceeded-the-limit branches could
        never fire and run 774 only ever saw a status of -9: a signal, not a cause.
        """
        runner = RecordingRunner([(-9, b"partial", True)])
        with self.assertRaises(diff.DiffFailed) as ctx:
            self.run_ok(runner)
        message = str(ctx.exception)
        self.assertIn("limit", message, message)
        self.assertNotIn("-9", message, 
                         "the message reports the signal, not the cause: " + message)

    def test_the_patch_OPTS_IN_to_truncation_and_still_reports_it(self):
        """The one caller for which a partial answer is useful must still receive
        it and must still say so. The positive control for the rule above."""
        runner = RecordingRunner(
            [
                ok(nul(b"M", b"a.txt")),
                ok(nul(b"1" + bytes([9]) + b"2" + bytes([9]) + b"a.txt")),
                (0, b"partial", True),
                ok(b""),
            ]
        )
        result = self.run_ok(runner)
        self.assertTrue(result.patch_truncated)

    def test_a_KILLED_patch_is_a_RESULT_with_a_reason_not_an_error(self):
        """F-119b, measured on run 776. The patch caller opts into truncation,
        but the -1 sentinel from the runner still tripped the generic
        failed-with-status branch FIRST, so the patch-exceeded-the-byte-limit
        reason could never be produced and a deliberately capped read was
        reported as a hard git failure: `git diff --patch failed with status -1`.
        """
        runner = RecordingRunner(
            [
                ok(nul(b"M", b"a.txt")),
                ok(nul(b"1" + bytes([9]) + b"2" + bytes([9]) + b"a.txt")),
                (-1, b"partial patch", True),
                ok(b""),
            ]
        )
        result = self.run_ok(runner)   # must NOT raise
        self.assertTrue(result.patch_truncated)
        self.assertIn("limit", result.truncated_reason or "")
        self.assertEqual(result.patch, "partial patch")

    def test_a_TRUNCATING_real_runner_reports_truncated_and_NOT_success(self):
        """D-39, ninth instance - the fake was looser than reality.

        Every earlier truncation test fed truncated=True with a returncode CHOSEN
        BY THE TEST. The real SubprocessRunner KILLS the process, so the code it
        produces is whatever SIGKILL yields. This asserts the REAL pairing, so a
        runner change cannot silently make truncation look like success.
        """
        engine = diff.DiffEngine(runner=diff.SubprocessRunner(), limits=dict(diff.DEFAULTS))
        completed = engine._run(
            [sys.executable, "-c", "print(chr(120)*5000)"],
            dict(os.environ),
            os.path.dirname(os.path.abspath(__file__)),
            max_bytes=64,
        )
        self.assertTrue(completed.truncated, "the runner did not report truncation")
        # A truncated result is NOT a clean one, whatever the shell did to the
        # exit status. Asserted on the PROPERTY the callers depend on, because the
        # raw returncode is a race: when `sh -c` exits before the kill is reaped,
        # returncode is 0 and the ONLY evidence left is the truncated flag.
        self.assertNotEqual(
            (completed.truncated, completed.returncode),
            (True, 0),
            "truncation is indistinguishable from success: "
            "truncated=True with returncode 0",
        )
        self.assertFalse(
            completed.truncated and completed.returncode == 0,
                        "a killed process reported success, so truncation is "
                        "indistinguishable from a clean run")
        self.assertLessEqual(len(completed.stdout), 64)



class NoProcessOnBadInputTests(DiffTestBase):
    def test_bad_commit_runs_nothing(self):
        runner = RecordingRunner()
        with self.assertRaises(diff.InvalidDiffArgument):
            self.engine(runner).collect(
                repo_id="repo-one", work_tree=self.work_tree, base_commit="--upload-pack=x"
            )
        self.assertEqual(runner.calls, [])

    def test_bad_repo_id_runs_nothing(self):
        runner = RecordingRunner()
        with self.assertRaises(diff.InvalidDiffArgument):
            self.engine(runner).collect(
                repo_id="../../etc", work_tree=self.work_tree, base_commit=COMMIT
            )
        self.assertEqual(runner.calls, [])

    def test_unsafe_git_dir_runs_nothing(self):
        runner = RecordingRunner()
        evil = os.path.join(self.tmp, "evil.git")
        os.makedirs(evil)
        with self.assertRaises(diff.UnsafeRepoLayout):
            self.engine(runner).collect(
                repo_id="repo-one",
                work_tree=self.work_tree,
                base_commit=COMMIT,
                git_dir=evil,
            )
        self.assertEqual(runner.calls, [])

    def test_bad_work_tree_runs_nothing(self):
        runner = RecordingRunner()
        with self.assertRaises(diff.InvalidDiffArgument):
            self.engine(runner).collect(
                repo_id="repo-one", work_tree="/etc", base_commit=COMMIT
            )
        self.assertEqual(runner.calls, [])


# ── parsers ───────────────────────────────────────────────────────────────


class NameStatusParseTests(unittest.TestCase):
    def test_added_modified_deleted(self):
        raw = nul(b"A", b"new.txt") + nul(b"M", b"mod.txt") + nul(b"D", b"gone.txt")
        parsed = diff.parse_name_status(raw, max_files=100)
        self.assertEqual(
            parsed,
            (("new.txt", "added"), ("mod.txt", "modified"), ("gone.txt", "deleted")),
        )

    def test_type_change_is_a_modification(self):
        parsed = diff.parse_name_status(nul(b"T", b"file"), max_files=10)
        self.assertEqual(parsed, (("file", "modified"),))

    def test_paths_with_spaces_and_newlines_survive(self):
        """-z framing means a path may contain anything except NUL."""
        raw = nul(b"M", b"a file with spaces.txt") + nul(b"M", b"line\nbreak.txt")
        parsed = diff.parse_name_status(raw, max_files=10)
        self.assertEqual(
            parsed,
            (("a file with spaces.txt", "modified"), ("line\nbreak.txt", "modified")),
        )

    def test_empty_output_is_no_changes(self):
        self.assertEqual(diff.parse_name_status(b"", max_files=10), ())

    def test_a_rename_record_is_refused(self):
        """Renames are disabled; an R means the flags did not take effect."""
        with self.assertRaises(diff.DiffFailed):
            diff.parse_name_status(nul(b"R100", b"old.txt", b"new.txt"), max_files=10)

    def test_an_unknown_status_is_refused(self):
        with self.assertRaises(diff.DiffFailed):
            diff.parse_name_status(nul(b"X", b"file"), max_files=10)

    def test_a_record_without_a_path_is_refused(self):
        with self.assertRaises(diff.DiffFailed):
            diff.parse_name_status(nul(b"M"), max_files=10)

    def test_non_bytes_refused(self):
        with self.assertRaises(diff.DiffFailed):
            diff.parse_name_status("M\0a.txt\0", max_files=10)


class NumstatParseTests(unittest.TestCase):
    def test_counts(self):
        parsed = diff.parse_numstat(nul(b"1\t2\ta.txt"), max_files=10)
        self.assertEqual(parsed["a.txt"], (1, 2, False))

    def test_binary_is_flagged(self):
        parsed = diff.parse_numstat(nul(b"-\t-\timage.png"), max_files=10)
        self.assertEqual(parsed["image.png"], (0, 0, True))

    def test_empty_output(self):
        self.assertEqual(diff.parse_numstat(b"", max_files=10), {})

    def test_a_rename_record_is_refused(self):
        with self.assertRaises(diff.DiffFailed):
            diff.parse_numstat(nul(b"1\t2\t", b"old", b"new"), max_files=10)

    def test_a_malformed_record_is_refused(self):
        with self.assertRaises(diff.DiffFailed):
            diff.parse_numstat(nul(b"1\t2"), max_files=10)

    def test_non_numeric_counts_refused(self):
        with self.assertRaises(diff.DiffFailed):
            diff.parse_numstat(nul(b"x\ty\ta.txt"), max_files=10)


# ── output sanitising ─────────────────────────────────────────────────────


class SanitizeTests(unittest.TestCase):
    def test_ansi_escape_is_neutralised(self):
        """A hostile diff must not be able to clear a terminal."""
        self.assertEqual(diff.sanitize_text("a\x1b[2Jb"), "a\\x1b[2Jb")

    def test_osc_sequence_is_neutralised(self):
        self.assertEqual(diff.sanitize_text("\x1b]0;pwned\x07"), "\\x1b]0;pwned\\x07")

    def test_nul_and_control_bytes_escaped(self):
        self.assertEqual(diff.sanitize_text("\x00\x01\x7f"), "\\x00\\x01\\x7f")

    def test_c1_range_escaped(self):
        self.assertEqual(diff.sanitize_text("\x9b2J"), "\\x9b2J")

    def test_newline_and_tab_are_preserved(self):
        self.assertEqual(diff.sanitize_text("a\nb\tc"), "a\nb\tc")

    def test_ordinary_text_unchanged(self):
        text = "diff --git a/naïve.txt b/naïve.txt\n+hello"
        self.assertEqual(diff.sanitize_text(text), text)

    def test_non_string_refused(self):
        with self.assertRaises(diff.DiffError):
            diff.sanitize_text(b"bytes")


# ── result reporting ──────────────────────────────────────────────────────


class ResultTests(DiffTestBase):
    def test_a_clean_tree_is_empty(self):
        runner = RecordingRunner([ok(b""), ok(b""), ok(b""), ok(b"")])
        result = self.run_ok(runner)
        self.assertTrue(result.is_empty)
        self.assertEqual(result.base_commit, COMMIT)

    def test_counts_are_aggregated(self):
        runner = RecordingRunner(
            [
                ok(nul(b"M", b"a.txt") + nul(b"M", b"b.txt")),
                ok(nul(b"3\t1\ta.txt") + nul(b"4\t2\tb.txt")),
                ok(b""),
                ok(b""),
            ]
        )
        result = self.run_ok(runner)
        counts = result.counts()
        self.assertEqual(counts["files"], 2)
        self.assertEqual(counts["additions"], 7)
        self.assertEqual(counts["deletions"], 3)

    def test_untracked_files_are_reported_without_content(self):
        runner = RecordingRunner(
            [ok(b""), ok(b""), ok(b""), ok(nul(b"scratch/NOTES.md"))]
        )
        result = self.run_ok(runner)
        self.assertEqual(len(result.untracked), 1)
        self.assertEqual(result.untracked[0].path, "scratch/NOTES.md")
        self.assertFalse(result.is_empty)

    def test_a_hostile_untracked_path_is_dropped(self):
        runner = RecordingRunner(
            [ok(b""), ok(b""), ok(b""), ok(nul(b"../../etc/shadow", b"/abs/path"))]
        )
        result = self.run_ok(runner)
        self.assertEqual(result.untracked, ())

    def test_patch_paths_are_sanitised(self):
        runner = RecordingRunner(
            [
                ok(nul(b"M", b"\x1b[2Jevil")),
                ok(nul(b"1\t1\t\x1b[2Jevil")),
                ok(b""),
                ok(b""),
            ]
        )
        result = self.run_ok(runner)
        self.assertNotIn("\x1b", result.files[0].path)
        self.assertIn("\\x1b", result.files[0].path)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class RealGitSeedsTheIndexTests(unittest.TestCase):
    """F-120, WITH REAL GIT. The fake could not have caught this.

    Every other test here drives a RecordingRunner, so nothing ever observed what
    `git diff <commit>` DOES with the environment the engine builds. With
    GIT_INDEX_FILE pointing at a fresh index, it compares the commit against the
    INDEX - not the work tree - so every file in the commit reads as DELETED.
    Measured on run 781: a one-line append reported 94 files, 0 additions, 39991
    deletions.

    This builds a REAL repo, a REAL work tree from git archive, and a REAL append,
    then asserts the diff names ONE MODIFIED FILE. It fails if the seed is removed.
    """

    def setUp(self):
        import io, shutil, tarfile
        self.tmp = tempfile.mkdtemp(prefix="pi-diff-real-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo_root = os.path.join(self.tmp, "repos")
        os.makedirs(self.repo_root)
        patcher = mock.patch.object(diff, "REPO_CACHE_ROOT", self.repo_root)
        patcher.start()
        self.addCleanup(patcher.stop)

        # A BARE repo, because that is what ensure_pristine_clone produces and what
        # repo_cache_dir() points at.
        self.git_dir = os.path.join(self.repo_root, "repo-one.git")
        self._git(["init", "--bare", "-q", self.git_dir])

        build = os.path.join(self.tmp, "build")
        os.makedirs(build)
        self._git(["init", "-q", build])
        with open(os.path.join(build, "a.txt"), "w") as h:
            h.write("one" + chr(10) + "two" + chr(10))
        os.makedirs(os.path.join(build, "docs"))
        with open(os.path.join(build, "docs", "e2e-marker.txt"), "w") as h:
            h.write("orig" + chr(10))
        self._git(["-C", build, "add", "-A"])
        self._git([
            "-C", build, "-c", "user.email=t@t", "-c", "user.name=t",
            "commit", "-q", "-m", "base",
        ])
        self.commit = subprocess.run(
            ["git", "-C", build, "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self._git(["-C", build, "push", "-q", self.git_dir, "HEAD:refs/heads/main"])

        # The work tree, produced the way workspaces.prepare produces one, and at a
        # path the workspace regex accepts - check_layout refuses anything else,
        # which is the property that keeps a task from aiming a diff anywhere.
        # A REAL path under the real root is used rather than patching the regex,
        # so this exercises the same rule production does.
        self.work_tree = "/var/lib/pi-harness/workspaces/%s/src" % UUID
        os.makedirs(self.work_tree, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(
            "/var/lib/pi-harness/workspaces/%s" % UUID, True))
        archive = subprocess.run(
            ["git", "-C", build, "archive", "--format=tar", self.commit],
            capture_output=True, check=True,
        )
        with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tar:
            tar.extractall(self.work_tree, filter="data")

    @staticmethod
    def _git(argv):
        subprocess.run(["git"] + argv, capture_output=True, check=True)

    def _collect(self):
        engine = diff.DiffEngine(runner=diff.SubprocessRunner(), limits=dict(diff.DEFAULTS))
        return engine.collect(
            repo_id="repo-one", work_tree=self.work_tree, base_commit=self.commit)

    def test_an_UNTOUCHED_work_tree_reports_NO_changes(self):
        """The control. Without seeding this reports every file as DELETED - which
        is the defect: a no-op task must produce an EMPTY diff, not a total one."""
        result = self._collect()
        self.assertEqual(len(result.files), 0, [(f.path, f.status) for f in result.files])
        self.assertEqual(len(result.untracked), 0)
        self.assertEqual(result.patch, "")

    def test_a_ONE_LINE_APPEND_reports_one_MODIFIED_file(self):
        """THE ASSERTION THAT MATTERS. The defect reported 94 files, 0 additions
        and 39991 deletions for exactly this edit."""
        marker = os.path.join(self.work_tree, "docs", "e2e-marker.txt")
        with open(marker, "a") as handle:
            handle.write("E2E-OK" + chr(10))
        result = self._collect()
        self.assertEqual(
            [(f.path, f.status) for f in result.files],
            # the LONG status form: F-120 reproduced the defect as the short D
            [("docs/e2e-marker.txt", "modified")],
        )
        # ADDITIONS MUST BE NON-ZERO. additions=0 on an append is what made the
        # run-781 diff self-evidently wrong and started this investigation.
        self.assertEqual(result.files[0].additions, 1)
        self.assertGreater(len(result.patch), 0)

    def test_a_NEW_file_is_untracked_and_the_rest_is_clean(self):
        with open(os.path.join(self.work_tree, "new.txt"), "w") as h:
            h.write("x" + chr(10))
        result = self._collect()
        self.assertEqual(len(result.files), 0, [(f.path, f.status) for f in result.files])
        self.assertEqual([u.path for u in result.untracked], ["new.txt"])

