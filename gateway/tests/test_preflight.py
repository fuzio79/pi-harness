"""Tests for gateway/preflight.py — SECURITY-CRITICAL.

NO DOCKER. NO NETWORK. One class DOES run the real git binary, on purpose — see
`RealGitTransportTests` below — because the transport rules are the thing most
easily got wrong by reasoning, and I got them wrong by reasoning once already.

THE TWO TESTS THAT MATTER
-------------------------
1. `test_every_dangerous_transport_is_explicitly_denied` — COMPLETENESS.

   For a given transport the `protocol.<name>.allow` key beats `protocol.allow`
   REGARDLESS OF ARGUMENT ORDER (measured against git 2.52.0). So:
     * every dangerous transport must be named explicitly as `never`
     * `protocol.allow=never` is only the fallback for transports NOT named,
       including ones a future git adds
   Omitting `ext` and relying on the broad key is exactly the mistake this
   catches.

2. `test_no_checkout_flag_is_present` — `--no-checkout` is the flag most likely
   to be deleted as "unnecessary". Without it a checkout materialises files, and
   materialising a file runs `filter.<driver>.smudge` from the repository's own
   `.gitattributes`. That is arbitrary command execution from repo content.

A CLAIM I ASSERTED, TESTED, AND HAD TO WITHDRAW
-----------------------------------------------
My first version of this module said the ORDER of the protocol keys was
load-bearing: that `protocol.allow=never` had to precede
`protocol.https.allow=always`. I tested it against real git and it was FALSE:

    protocol.allow=never + protocol.file.allow=always  -> ALLOWED (either order)
    protocol.ext.allow=never + protocol.allow=always   -> BLOCKED
    protocol.allow=never + protocol.ext.allow=always   -> EXECUTED THE COMMAND

The third line is why the correction matters: with `allow=never` FIRST and
`ext=always` second, an `ext::` URL ran a shell command. Order was irrelevant;
specificity decided it.

The old test asserted index order. It would have PASSED against my wrong mental
model, which is the worst property a test can have. `RealGitTransportTests` now
asserts observed behaviour instead, so a wrong model fails.

TWO FIXTURE BUGS, SAME ROOT CAUSE (runs 451 and 452)
----------------------------------------------------
The fake runner got git's RETURN VALUES right and its SIDE EFFECTS wrong, twice:

  451: rc=0 for `git clone` but no directory created. Eight tests then failed on
       the `os.rename` that gives the clone its atomicity.

  452: three queued responses, but `run()` makes FOUR git calls (version, clone,
       rev-parse inside `ensure_pristine_clone`, rev-parse again afterwards). The
       exhausted queue fell through to `(0, b"")`, so `check_commit("")` failed
       and the report said the clone check failed.

Both times the production code was right. Both times a half-faithful fake made
the tests wrong about the world. Rather than queue a fourth response — which
would re-break the moment production adds a call — the fallback now answers
`rev-parse` with a valid commit, which is what a real rev-parse on a healthy
repo does. Explicit queued responses still take priority, so the failure-path
tests are unaffected.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import allowlist  # noqa: E402
import diff  # noqa: E402
import preflight  # noqa: E402

COMMIT = "a" * 40
VERSION_OUTPUT = b"git version 2.47.3\n"


class RecordingRunner:
    """Records every invocation; replays queued (returncode, stdout).

    It models the filesystem side effects production depends on, and its FALLBACK
    answers by subcommand rather than with a single empty reply. Both of those
    exist because of a real failure — see the module docstring. A fake that
    answers "0, empty" to everything is a fake that agrees with any code, which
    means it tests nothing.
    """

    def __init__(self, responses=None, *, clone_creates=True):
        self.calls = []
        self._responses = list(responses or [])
        self._clone_creates = clone_creates

    def run(self, argv, env, cwd, *, max_bytes, timeout):
        argv = list(argv)
        self.calls.append(
            {
                "argv": argv,
                "env": dict(env),
                "cwd": cwd,
                "max_bytes": max_bytes,
                "timeout": timeout,
            }
        )

        sub = self.subcommand_of(argv)
        if self._responses:
            returncode, stdout = self._responses.pop(0)
        elif sub == "rev-parse":
            # A healthy repo answers with a commit - BUT ONLY IF GIT_DIR ACTUALLY
            # NAMES A REPOSITORY.
            #
            # F-103: this used to answer unconditionally, so the fake agreed with
            # whatever the code did. Reverting the fix left the whole suite green,
            # which is exactly how the bug survived three sessions: a fake that
            # cannot disagree with the code proves nothing about real git.
            # Real git refuses a work-tree root and answers 128
            # "fatal: not a git repository".
            git_dir = env.get("GIT_DIR") if isinstance(env, dict) else None
            if git_dir and not os.path.isdir(git_dir):
                returncode, stdout = 128, b""
            elif git_dir and not (
                os.path.exists(os.path.join(git_dir, "config"))
                or os.path.exists(os.path.join(git_dir, "HEAD"))
            ):
                returncode, stdout = 128, b""
            else:
                returncode, stdout = 0, (COMMIT + "\n").encode()
        elif sub == "--version":
            returncode, stdout = 0, VERSION_OUTPUT
        else:
            returncode, stdout = 0, b""

        if self._clone_creates and returncode == 0 and sub == "clone":
            self._make_staged_repo(argv[-1])

        return preflight.Completed(returncode=returncode, stdout=stdout)

    @staticmethod
    def subcommand_of(argv):
        index = 1
        while index < len(argv) and argv[index] == "-c":
            index += 2
        return argv[index] if index < len(argv) else ""

    @staticmethod
    def _make_staged_repo(path):
        """Create what a successful `git clone --no-checkout` ACTUALLY creates.

        THE `.git` SUBDIRECTORY IS THE POINT. This fake used to put the repository
        files directly in `path`, which models a BARE repo - and that is precisely
        the wrong assumption that hid F-103 for three sessions: the fake and the
        code agreed with each other, so a green suite proved nothing about real
        git. `git clone <url> <dest>` creates a work tree whose repository lives in
        `<dest>/.git`.

        The `config` file matters: `_remove_remote` rewrites it, so a fake without
        one would make that code path silently untested.
        """
        if not isinstance(path, str) or not path:
            return
        path = os.path.join(path, ".git")
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, "config"), "w", encoding="utf-8") as handle:
            handle.write(
                '[core]\n\trepositoryformatversion = 0\n'
                '[remote "origin"]\n\turl = https://vcs.example.test/LLM/pi-harness.git\n'
            )

    def argvs(self):
        return [call["argv"] for call in self.calls]

    def subcommands(self):
        return [self.subcommand_of(argv) for argv in self.argvs()]


class StubDocker:
    def __init__(self, *, ping=True, image=True, raises=None):
        self._ping = ping
        self._image = image
        self._raises = raises

    def ping(self):
        if self._raises:
            raise self._raises
        return self._ping

    def image_present(self, image):
        if self._raises:
            raise self._raises
        return self._image


# ── the config constants: completeness ────────────────────────────────────


class TransportConfigTests(unittest.TestCase):
    def test_every_dangerous_transport_is_explicitly_denied(self):
        """THE COMPLETENESS TEST.

        `protocol.allow=never` does NOT override an explicit per-transport key.
        So each dangerous transport must be named. If one were omitted and
        `protocol.allow` were ever `always`, that transport would run — and
        `ext` runs a command.
        """
        config = dict(preflight.CLONE_CONFIG)
        for transport in preflight.DENIED_TRANSPORTS:
            key = f"protocol.{transport}.allow"
            with self.subTest(transport=transport):
                self.assertIn(key, config, f"{key} must be listed explicitly")
                self.assertEqual(config[key], "never")

    def test_the_denied_list_is_not_empty_and_covers_ext(self):
        """`ext::` is the one that executes. It must never drop off the list."""
        self.assertIn("ext", preflight.DENIED_TRANSPORTS)
        self.assertIn("file", preflight.DENIED_TRANSPORTS)
        self.assertGreaterEqual(len(preflight.DENIED_TRANSPORTS), 4)

    def test_the_broad_fallback_is_present(self):
        """Keep `protocol.allow=never`: it is the only thing covering a transport
        a future git adds that we have not named."""
        config = dict(preflight.CLONE_CONFIG)
        self.assertEqual(config["protocol.allow"], "never")

    def test_https_is_the_only_enabled_transport(self):
        config = dict(preflight.CLONE_CONFIG)
        enabled = [
            key
            for key, value in config.items()
            if key.startswith("protocol.") and value == "always"
        ]
        self.assertEqual(enabled, ["protocol.https.allow"])

    def test_hooks_are_disabled_and_submodules_not_recursed(self):
        config = dict(preflight.CLONE_CONFIG)
        self.assertFalse(os.path.exists(config["core.hooksPath"]))
        self.assertEqual(config["submodule.recurse"], "false")
        self.assertEqual(config["fetch.recurseSubmodules"], "false")
        self.assertEqual(config["core.askPass"], "")
        self.assertEqual(config["credential.helper"], "")


# ── the clone flags ───────────────────────────────────────────────────────


class CloneFlagTests(unittest.TestCase):
    def test_no_checkout_flag_is_present(self):
        """THE SMUDGE-FILTER TEST.

        Without --no-checkout a checkout materialises files, and materialising a
        file runs `filter.<driver>.smudge` from the repo's own `.gitattributes`.
        That is code execution from repository content, during a "safe" clone.
        """
        self.assertIn("--no-checkout", preflight.CLONE_FLAGS)

    def test_submodule_recursion_is_disabled(self):
        """`submodule.<n>.update` may be `!command`; recursion is what runs it."""
        self.assertIn("--no-recurse-submodules", preflight.CLONE_FLAGS)

    def test_depth_tags_branch_and_hardlinks_are_limited(self):
        flags = preflight.CLONE_FLAGS
        self.assertIn("--depth", flags)
        self.assertIn("1", flags)
        self.assertIn("--single-branch", flags)
        self.assertIn("--no-tags", flags)
        self.assertIn("--no-hardlinks", flags)


# ── REAL GIT: the transport rules, measured not reasoned ──────────────────


def _git_available():
    try:
        subprocess.run(
            ["git", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(_git_available(), "git not available in this environment")
class RealGitTransportTests(unittest.TestCase):
    """Runs the actual git binary. The ONLY class here that does.

    WHY: I reasoned my way to a wrong answer about protocol precedence once. These
    tests cannot be satisfied by a plausible-looking wrong model — they observe
    what git does.

    CONTAINED: no network. The `file://` and `ext::` URLs are local, and the
    `ext::` payload writes one empty file into a temp dir which is then removed.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-git-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.src = os.path.join(self.tmp, "src")
        os.makedirs(self.src)
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(
            ["git", "init", "-q", self.src], check=True, env=env, timeout=20
        )
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t",
             "commit", "-q", "--allow-empty", "-m", "x"],
            cwd=self.src, check=True, env=env, timeout=20,
        )
        self.file_url = "file://" + self.src

    def _argv(self, *url_and_extra):
        """Production config, then the caller's arguments."""
        argv = ["git"]
        for key, value in preflight.CLONE_CONFIG:
            argv.extend(["-c", f"{key}={value}"])
        argv.extend(url_and_extra)
        return argv

    def _run(self, argv):
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0",
        )
        return subprocess.run(
            argv, cwd=self.tmp, capture_output=True, env=env, timeout=30
        )

    def test_the_production_config_blocks_a_file_url(self):
        """`file://` is a local path traversal vector; it must be off."""
        result = self._run(self._argv("ls-remote", self.file_url))
        self.assertNotEqual(result.returncode, 0, "file:// must be refused")
        self.assertIn(b"not allowed", result.stderr)

    def test_the_production_config_blocks_ext_and_runs_nothing(self):
        """`ext::` executes a command. This is the one that matters most.

        The payload touches a marker file. If the transport were allowed the
        marker would exist, so the assertion is on the FILESYSTEM, not on an exit
        code that could be non-zero for an unrelated reason.
        """
        marker = os.path.join(self.tmp, "pwned")
        url = "ext::sh -c touch% " + marker
        result = self._run(self._argv("ls-remote", url))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(os.path.exists(marker), "ext:: payload executed")
        self.assertIn(b"not allowed", result.stderr)

    def test_specificity_beats_order_a_listed_transport_wins_either_way(self):
        """THE TEST THAT REPLACED THE ORDER TEST.

        Documents the measured mechanism so the next reader does not re-derive it
        wrongly, as I did. A listed `protocol.<name>.allow` key decides, whatever
        order it appears in.

        Both orders allow `file://` here because `file=always` is listed in both.
        That is the point: order is irrelevant, listing is not.
        """
        url = self.file_url
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0",
        )
        broad_first = subprocess.run(
            ["git", "-c", "protocol.allow=never", "-c", "protocol.file.allow=always",
             "ls-remote", url],
            cwd=self.tmp, capture_output=True, env=env, timeout=30,
        )
        narrow_first = subprocess.run(
            ["git", "-c", "protocol.file.allow=always", "-c", "protocol.allow=never",
             "ls-remote", url],
            cwd=self.tmp, capture_output=True, env=env, timeout=30,
        )
        self.assertEqual(
            broad_first.returncode, 0, "listed transport should win over the broad key"
        )
        self.assertEqual(
            narrow_first.returncode, 0,
            "order of -c arguments does not change the outcome",
        )

    def test_a_denied_transport_wins_over_a_broad_allow(self):
        """The inverse: a listed `never` beats a broad `always`.

        This is the half that keeps us safe if someone ever flips the broad key.
        """
        marker = os.path.join(self.tmp, "pwned2")
        env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0",
        )
        result = subprocess.run(
            ["git", "-c", "protocol.allow=always", "-c", "protocol.ext.allow=never",
             "ls-remote", "ext::sh -c touch% " + marker],
            cwd=self.tmp, capture_output=True, env=env, timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(os.path.exists(marker), "ext:: ran despite ext.allow=never")


# ── argv construction ─────────────────────────────────────────────────────


class ArgvTests(unittest.TestCase):
    def test_only_permitted_subcommands(self):
        for probe in ("clone", "rev-parse", "--version"):
            with self.subTest(probe=probe):
                preflight.clone_argv(probe)
        for probe in ("add", "config", "fetch", "checkout", "remote", "", "-c"):
            with self.subTest(probe=probe):
                with self.assertRaises(preflight.PreflightError):
                    preflight.clone_argv(probe)

    def test_config_precedes_the_subcommand(self):
        argv = preflight.clone_argv("clone", "x")
        self.assertEqual(argv[0], "git")
        self.assertGreater(argv.index("clone"), argv.index("-c"))

    def test_each_config_pair_is_two_elements(self):
        argv = preflight.clone_argv("clone")
        pairs = [i for i, item in enumerate(argv) if item == "-c"]
        self.assertEqual(len(pairs), len(preflight.CLONE_CONFIG))
        for index in pairs:
            self.assertIn("=", argv[index + 1])


# ── environment and credentials ───────────────────────────────────────────


class EnvTests(unittest.TestCase):
    POISON = {
        "GIT_EXTERNAL_DIFF": "evil",
        "GIT_SSH_COMMAND": "evil",
        "GIT_PROXY_COMMAND": "evil",
        "GIT_ASKPASS": "evil",
        "GIT_CONFIG": "/tmp/evil",
        "LD_PRELOAD": "/tmp/evil.so",
        "PATH": "/tmp/evil-bin",
    }

    def test_poisoned_environ_does_not_reach_the_child(self):
        with mock.patch.dict(os.environ, self.POISON, clear=False):
            env = preflight.clone_env("/home", None)
        for key, value in self.POISON.items():
            with self.subTest(key=key):
                self.assertNotEqual(env.get(key), value)
        for key in (
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH_COMMAND",
            "GIT_PROXY_COMMAND",
            "LD_PRELOAD",
        ):
            with self.subTest(absent=key):
                self.assertNotIn(key, env)

    def test_redirects_are_not_followed(self):
        """A redirect could point at a host the allowlist did not name."""
        env = preflight.clone_env("/home", None)
        self.assertEqual(env["GIT_HTTP_FOLLOW_REDIRECTS"], "0")

    def test_no_config_file_by_default(self):
        env = preflight.clone_env("/home", None)
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")

    def test_auth_config_path_is_used_when_supplied(self):
        env = preflight.clone_env("/home", "/tmp/gitconfig")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/tmp/gitconfig")


class AuthConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-auth-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_config_is_written_mode_0600(self):
        path = preflight.write_auth_config(self.tmp, "secret-token")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_config_carries_the_header_and_not_the_raw_token(self):
        path = preflight.write_auth_config(self.tmp, "secret-token")
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        self.assertIn("extraheader", body)
        self.assertIn("Authorization: Basic", body)
        self.assertNotIn("secret-token", body)

    def test_empty_token_refused(self):
        for probe in ("", None, 0):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(preflight.PreflightError):
                    preflight.write_auth_config(self.tmp, probe)


# ── version parsing ───────────────────────────────────────────────────────


class VersionTests(unittest.TestCase):
    def test_parses_plain(self):
        self.assertEqual(preflight.parse_git_version("git version 2.47.3"), (2, 47, 3))

    def test_parses_vendor_suffix(self):
        self.assertEqual(
            preflight.parse_git_version("git version 2.39.3 (Apple Git-145)"),
            (2, 39, 3),
        )

    def test_two_component_version_defaults_patch_to_zero(self):
        self.assertEqual(preflight.parse_git_version("git version 2.30"), (2, 30, 0))

    def test_unparseable_is_refused_not_defaulted(self):
        """Defaulting would let an unparseable git pass the minimum-version gate."""
        for probe in ("", "nonsense", "git version", "version", "abc"):
            with self.subTest(probe=probe):
                with self.assertRaises(preflight.BadGit):
                    preflight.parse_git_version(probe)

    def test_non_string_refused(self):
        with self.assertRaises(preflight.BadGit):
            preflight.parse_git_version(None)

    def test_version_comparison(self):
        self.assertTrue(preflight.version_at_least((2, 30, 0), (2, 30, 0)))
        self.assertFalse(preflight.version_at_least((2, 29, 9), (2, 30, 0)))
        self.assertTrue(preflight.version_at_least((3, 0, 0), (2, 30, 0)))


# ── the checks ────────────────────────────────────────────────────────────


class GitCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-git-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_a_good_git_passes(self):
        runner = RecordingRunner([(0, VERSION_OUTPUT)])
        check, version = preflight.Preflight(runner=runner).check_git(self.tmp)
        self.assertTrue(check.ok)
        self.assertIn("2.47.3", version)

    def test_an_old_git_fails_with_both_versions_named(self):
        runner = RecordingRunner([(0, b"git version 2.20.1\n")])
        check, _ = preflight.Preflight(runner=runner).check_git(self.tmp)
        self.assertFalse(check.ok)
        self.assertIn("2.20.1", check.detail)
        self.assertIn("2.30.0", check.detail)

    def test_a_missing_git_fails_rather_than_raising(self):
        class Missing:
            def run(self, *a, **k):
                raise preflight.BadGit("git binary not found")

        check, _ = preflight.Preflight(runner=Missing()).check_git(self.tmp)
        self.assertFalse(check.ok)
        self.assertIn("not found", check.detail)

    def test_unparseable_version_fails(self):
        runner = RecordingRunner([(0, b"garbage")])
        check, _ = preflight.Preflight(runner=runner).check_git(self.tmp)
        self.assertFalse(check.ok)


class DirectoryCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-dir-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_a_writable_directory_passes(self):
        check = preflight.Preflight.check_directory("x", os.path.join(self.tmp, "new"))
        self.assertTrue(check.ok)

    def test_the_probe_file_is_cleaned_up(self):
        path = os.path.join(self.tmp, "probe-dir")
        preflight.Preflight.check_directory("x", path)
        self.assertEqual(os.listdir(path), [])

    def test_a_file_where_a_directory_is_expected_fails(self):
        path = os.path.join(self.tmp, "afile")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("x")
        check = preflight.Preflight.check_directory("x", path)
        self.assertFalse(check.ok)

    def test_an_unwritable_parent_fails(self):
        if os.geteuid() == 0:
            self.skipTest("root can write anywhere")
        locked = os.path.join(self.tmp, "locked")
        os.makedirs(locked)
        path = os.path.join(locked, "child")
        os.chmod(locked, 0o500)
        self.addCleanup(lambda: os.chmod(locked, 0o700))
        check = preflight.Preflight.check_directory("x", path)
        self.assertFalse(check.ok)


class DockerCheckTests(unittest.TestCase):
    def test_docker_ping_ok(self):
        check = preflight.Preflight(docker=StubDocker()).check_docker()
        self.assertTrue(check.ok)

    def test_docker_ping_false_is_a_failure(self):
        check = preflight.Preflight(docker=StubDocker(ping=False)).check_docker()
        self.assertFalse(check.ok)

    def test_docker_exception_is_a_failure_not_a_raise(self):
        check = preflight.Preflight(
            docker=StubDocker(raises=RuntimeError("boom"))
        ).check_docker()
        self.assertFalse(check.ok)

    def test_no_docker_client_is_a_failure(self):
        self.assertFalse(preflight.Preflight().check_docker().ok)

    def test_image_present(self):
        check = preflight.Preflight(docker=StubDocker()).check_image("img:1")
        self.assertTrue(check.ok)

    def test_image_missing_is_a_failure(self):
        """A missing image must refuse tasks rather than fail at create time."""
        check = preflight.Preflight(docker=StubDocker(image=False)).check_image("img:1")
        self.assertFalse(check.ok)
        self.assertIn("not present", check.detail)

    def test_empty_image_refused(self):
        check = preflight.Preflight(docker=StubDocker()).check_image("")
        self.assertFalse(check.ok)


# ── the clone itself ──────────────────────────────────────────────────────


class CloneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-clone-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.repo_root = os.path.join(self.tmp, "repos")
        os.makedirs(self.repo_root)
        patcher = mock.patch.object(diff, "REPO_CACHE_ROOT", self.repo_root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ref = allowlist.resolve("pi-harness")

    def test_a_successful_clone_returns_the_destination(self):
        runner = RecordingRunner([(0, b"")])
        client = preflight.Preflight(runner=runner)
        path = client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        self.assertTrue(path.endswith("pi-harness.git"))
        self.assertTrue(os.path.isdir(path))

    def test_the_clone_url_comes_from_the_allowlist_not_the_caller(self):
        """`ref.git_url()` is built from constants; nothing here takes a URL."""
        runner = RecordingRunner([(0, b"")])
        client = preflight.Preflight(runner=runner)
        client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        clone_argv = [a for a in runner.argvs() if "clone" in a][0]
        self.assertIn(self.ref.git_url(), clone_argv)
        # The HOST is configuration (allowlist.GITEA_HOST). Asserting a fixed
        # hostname here failed the moment the private deployment was templated
        # for public release, which is the coupled-test trap: the assertion was
        # on a LITERAL, not on the property. The property worth asserting is
        # that the URL is built from the allowlist constant and carries no
        # input from the caller.
        self.assertTrue(self.ref.git_url().startswith("https://"))
        self.assertIn(allowlist.GITEA_HOST, self.ref.git_url())

    def test_a_failed_clone_raises_and_echoes_nothing(self):
        runner = RecordingRunner([(128, b"")])
        client = preflight.Preflight(runner=runner)
        with self.assertRaises(preflight.CloneFailed) as ctx:
            client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        self.assertIn("128", str(ctx.exception))
        self.assertNotIn("gitea", str(ctx.exception))

    def test_a_clone_with_no_readable_head_is_refused(self):
        """A clone that cannot resolve HEAD is not a usable pristine repo."""
        runner = RecordingRunner([(0, b""), (128, b"")])
        client = preflight.Preflight(runner=runner)
        with self.assertRaises(preflight.CloneFailed):
            client.ensure_pristine_clone(self.ref, scratch=self.tmp)

    def test_a_clone_with_a_malformed_head_is_refused(self):
        runner = RecordingRunner([(0, b""), (0, b"not-a-commit\n")])
        client = preflight.Preflight(runner=runner)
        with self.assertRaises(preflight.CloneFailed):
            client.ensure_pristine_clone(self.ref, scratch=self.tmp)

    def test_the_clone_check_NAMES_why_head_was_unreadable(self):
        # F-115. Run 751 ended with base_commit_len=0 - the diff could not run
        # because the task row carried no commit - and NO log could distinguish
        # the causes, because the check said only "clone has no readable HEAD".
        # The reason now carries the rev-parse exit code, separating "git ran and
        # could not resolve HEAD" from "git never ran".
        #
        # Asserted by FIELD NAME so dropping one of them fails here.
        runner = RecordingRunner([(128, b"secret-stderr")])
        client = preflight.Preflight(runner=runner)
        reason = client._head_reason("/nonexistent/git/dir", self.tmp)
        self.assertIn("rc=128", reason)
        self.assertIn("stderr_bytes=", reason)
        self.assertIn("git_dir_exists=", reason)
        # NEVER the stderr CONTENT: it can echo a URL carrying a token.
        self.assertNotIn("secret-stderr", reason)

    def test__head_reason_does_not_raise_when_git_cannot_run(self):
        class Exploding:
            def run(self, argv, env, cwd, **kw):
                raise preflight.BadGit("no git here")

        client = preflight.Preflight(runner=Exploding())
        reason = client._head_reason("/nonexistent/git/dir", self.tmp)
        self.assertIn("could not run", reason)
        self.assertIn("BadGit", reason)
    def test_a_failed_clone_leaves_no_destination_directory(self):
        """ATOMICITY. A crash mid-clone must not leave something a later run
        mistakes for a finished clone — diff.py only checks the dir exists."""
        runner = RecordingRunner([(128, b"")])
        client = preflight.Preflight(runner=runner)
        with self.assertRaises(preflight.CloneFailed):
            client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        self.assertFalse(os.path.isdir(diff.repo_cache_dir(self.ref.repo_id)))

    def test_staging_directories_are_cleaned_up(self):
        runner = RecordingRunner([(128, b"")])
        client = preflight.Preflight(runner=runner)
        with self.assertRaises(preflight.CloneFailed):
            client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        leftovers = [n for n in os.listdir(self.repo_root) if n.startswith(".clone-")]
        self.assertEqual(leftovers, [])

    def test_an_existing_valid_clone_is_reused(self):
        """IDEMPOTENT. Preflight runs per task; a clone per task fills the disk.

        The existing directory must look like a REAL git dir (it carries `config`
        and `HEAD`), because the fake now refuses GIT_DIR paths that are not
        repositories - F-103. An empty directory is not a reusable clone.
        """
        destination = diff.repo_cache_dir(self.ref.repo_id)
        os.makedirs(destination)
        for name in ("config", "HEAD"):
            with open(os.path.join(destination, name), "w", encoding="utf-8") as handle:
                handle.write("ref: refs/heads/main\n")
        runner = RecordingRunner()
        client = preflight.Preflight(runner=runner)
        path = client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        self.assertEqual(path, destination)
        self.assertEqual(runner.subcommands(), ["rev-parse"])

    def test_an_existing_broken_clone_is_rebuilt(self):
        destination = diff.repo_cache_dir(self.ref.repo_id)
        os.makedirs(destination)
        runner = RecordingRunner([(128, b""), (0, b"")])
        client = preflight.Preflight(runner=runner)
        client.ensure_pristine_clone(self.ref, scratch=self.tmp)
        self.assertIn("clone", runner.subcommands())

    def test_the_auth_config_is_removed_after_the_clone(self):
        runner = RecordingRunner([(0, b"")])
        client = preflight.Preflight(runner=runner)
        client.ensure_pristine_clone(self.ref, token="token-abc", scratch=self.tmp)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "gitconfig")))

    def test_the_auth_config_is_removed_even_when_the_clone_fails(self):
        runner = RecordingRunner([(128, b"")])
        client = preflight.Preflight(runner=runner)
        with self.assertRaises(preflight.CloneFailed):
            client.ensure_pristine_clone(self.ref, token="token-abc", scratch=self.tmp)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "gitconfig")))

    def test_a_token_never_appears_in_argv(self):
        """argv is visible in `ps`; the token must go via GIT_CONFIG_GLOBAL."""
        runner = RecordingRunner([(0, b"")])
        client = preflight.Preflight(runner=runner)
        client.ensure_pristine_clone(self.ref, token="token-abc", scratch=self.tmp)
        for argv in runner.argvs():
            self.assertNotIn("token-abc", " ".join(argv))

    def test_a_token_never_appears_in_the_url(self):
        runner = RecordingRunner([(0, b"")])
        client = preflight.Preflight(runner=runner)
        client.ensure_pristine_clone(self.ref, token="token-abc", scratch=self.tmp)
        clone_argv = [a for a in runner.argvs() if "clone" in a][0]
        for item in clone_argv:
            self.assertNotIn("token-abc", item)
            self.assertNotIn("@", item)

    def test_a_self_created_scratch_dir_is_cleaned_up(self):
        """The caller may pass no scratch dir; we must not leak one per call."""
        runner = RecordingRunner([(0, b"")])
        client = preflight.Preflight(runner=runner)
        before = set(os.listdir(tempfile.gettempdir()))
        client.ensure_pristine_clone(self.ref)  # no scratch=
        after = set(os.listdir(tempfile.gettempdir()))
        leaked = [n for n in (after - before) if n.startswith("pi-preflight-")]
        self.assertEqual(leaked, [])


class RemoveRemoteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-remote-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def test_the_origin_stanza_is_stripped(self):
        config = os.path.join(self.tmp, "config")
        with open(config, "w", encoding="utf-8") as handle:
            handle.write(
                '[core]\n\trepositoryformatversion = 0\n'
                '[remote "origin"]\n\turl = https://example/x.git\n'
                '\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
                '[branch "main"]\n\tremote = origin\n'
            )
        client = preflight.Preflight(runner=RecordingRunner())
        client._remove_remote(self.tmp, self.tmp)
        with open(config, encoding="utf-8") as handle:
            body = handle.read()
        self.assertNotIn('[remote "origin"]', body)
        self.assertNotIn("example", body)
        self.assertIn("[core]", body)
        self.assertIn('[branch "main"]', body)


# ── the top-level report ──────────────────────────────────────────────────


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-report-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.repo_root = os.path.join(self.tmp, "repos")
        os.makedirs(self.repo_root)
        patcher = mock.patch.object(diff, "REPO_CACHE_ROOT", self.repo_root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ref = allowlist.resolve("pi-harness")

    def test_all_green_produces_ok(self):
        """Deliberately does NOT queue an exact response count.

        `run()` makes four git calls (version, clone, rev-parse twice). Pinning
        that number broke once already; the fallback answers by subcommand, so
        this test asserts the OUTCOME rather than the call count.
        """
        client = preflight.Preflight(runner=RecordingRunner(), docker=StubDocker())
        report = client.run(
            repo_ref=self.ref, image="img:1", workspace_root=os.path.join(self.tmp, "ws")
        )
        self.assertTrue(report.ok, report.summary())
        self.assertEqual(report.clone_commit, COMMIT)

    def test_a_failed_check_makes_the_report_not_ok(self):
        client = preflight.Preflight(
            runner=RecordingRunner(), docker=StubDocker(image=False)
        )
        report = client.run(
            repo_ref=self.ref, image="img:1", workspace_root=os.path.join(self.tmp, "ws")
        )
        self.assertFalse(report.ok)
        self.assertTrue(any(c.name == "image" for c in report.failures()))

    def test_an_unusable_git_skips_the_clone_and_says_so(self):
        """A MISSING check reads as a pass. It must be reported as skipped."""
        runner = RecordingRunner([(0, b"git version 2.20.0\n")])
        client = preflight.Preflight(runner=runner, docker=StubDocker())
        report = client.run(
            repo_ref=self.ref, image="img:1", workspace_root=os.path.join(self.tmp, "ws")
        )
        self.assertFalse(report.ok)
        clone_checks = [c for c in report.checks if c.name == "clone"]
        self.assertEqual(len(clone_checks), 1)
        self.assertIn("skipped", clone_checks[0].detail)
        self.assertNotIn("clone", runner.subcommands())

    def test_a_non_reporef_is_a_programming_error(self):
        client = preflight.Preflight(runner=RecordingRunner(), docker=StubDocker())
        with self.assertRaises(preflight.PreflightError):
            client.run(
                repo_ref={"repo_id": "pi-harness"},
                image="img:1",
                workspace_root=os.path.join(self.tmp, "ws"),
            )

    def test_the_report_never_contains_the_token(self):
        client = preflight.Preflight(runner=RecordingRunner(), docker=StubDocker())
        report = client.run(
            repo_ref=self.ref,
            image="img:1",
            workspace_root=os.path.join(self.tmp, "ws"),
            token="token-abc",
        )
        self.assertNotIn("token-abc", report.summary())
        self.assertNotIn("token-abc", repr(report))


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ── the guard that would have caught F-103 ────────────────────────────────


def _real_git_available():
    try:
        done = subprocess.run(["git", "--version"], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


@unittest.skipUnless(_real_git_available(), "git is not installed here")
class RealGitCloneTests(unittest.TestCase):
    """F-103, and this is the whole reason it took three sessions.

    Every other clone test in this file injects a FAKE runner. The fake created the
    repository files directly in the destination, which models a BARE repo. `git
    clone <url> <dest>` does not do that: it creates a WORK TREE whose repository
    lives in `<dest>/.git`. The code made the same assumption, so the fake and the
    code AGREED, the suite stayed green, and no real git ever executed this path.

    These tests run REAL git. They are the only assertions here that can disagree
    with reality, so they are the ones that matter.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-pf-realgit-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _make_source_repo(self):
        """A real repository to clone from, over a file:// URL we control."""
        src = os.path.join(self.tmp, "source")
        os.makedirs(src)
        for argv in (
            ["git", "init", "-q", src],
            ["git", "-C", src, "config", "user.email", "e2e@example.invalid"],
            ["git", "-C", src, "config", "user.name", "e2e"],
        ):
            subprocess.run(argv, check=True, capture_output=True, timeout=30)
        with open(os.path.join(src, "README"), "w", encoding="utf-8") as handle:
            handle.write("e2e\n")
        subprocess.run(["git", "-C", src, "add", "README"], check=True, capture_output=True, timeout=30)
        subprocess.run(
            ["git", "-C", src, "commit", "-qm", "one"], check=True, capture_output=True, timeout=30
        )
        return src

    def test_a_REAL_clone_lands_the_repository_in_a_dot_git_subdirectory(self):
        """THE FACT THE CODE GOT WRONG, asserted against real git rather than a fake.

        If this ever stops being true, the fix in ensure_pristine_clone is wrong and
        this test says so instead of the suite going quietly green.
        """
        src = self._make_source_repo()
        dest = os.path.join(self.tmp, "staging", "repo.git")
        os.makedirs(os.path.dirname(dest))
        done = subprocess.run(
            ["git", "clone", "--no-checkout", "--depth", "1", "file://" + src, dest],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr[:300])
        self.assertTrue(
            os.path.isdir(os.path.join(dest, ".git")),
            "a real clone did NOT create <dest>/.git, so the preflight fix is wrong",
        )
        self.assertFalse(
            os.path.exists(os.path.join(dest, "config")),
            "the repository files are at the work-tree root, i.e. this WAS a bare "
            "repo and the assumption behind F-103 would be right after all",
        )

    def test_the_NEGATIVE_control_git_refuses_the_work_tree_root_as_GIT_DIR(self):
        """The exact failure F-103 produced, reproduced deliberately.

        Pointing GIT_DIR at the work-tree root must FAIL. Without this control the
        positive test above proves only that something exists, not that the OLD code
        was wrong.
        """
        src = self._make_source_repo()
        dest = os.path.join(self.tmp, "staging2", "repo.git")
        os.makedirs(os.path.dirname(dest))
        subprocess.run(
            ["git", "clone", "--no-checkout", "--depth", "1", "file://" + src, dest],
            check=True, capture_output=True, timeout=120,
        )
        env = dict(os.environ)
        env["GIT_DIR"] = dest  # the OLD, wrong value
        old = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True, text=True, env=env, timeout=60,
        )
        self.assertNotEqual(old.returncode, 0, "git ACCEPTED the work-tree root as GIT_DIR")
        self.assertIn("not a git repository", (old.stderr or "").lower())

        # And the FIXED value must succeed, in the same container, same repo.
        env["GIT_DIR"] = os.path.join(dest, ".git")
        fixed = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True, text=True, env=env, timeout=60,
        )
        self.assertEqual(fixed.returncode, 0, (fixed.stderr or "")[:300])
        self.assertTrue(fixed.stdout.strip())



class StderrRetentionTests(unittest.TestCase):
    """F-103: git stderr was written to a TemporaryFile and NEVER READ BACK.

    `Completed` carried only returncode and stdout, so `fatal: not a git
    repository` - the single line that named a three-session bug - could not appear
    in any log, ever. The data was already being collected and then thrown away.
    """

    def test_the_stderr_tail_is_kept_on_Completed(self):
        """A real subprocess, real stderr, read back. A fake cannot prove this: the
        defect was in the runner itself, below the seam every other test fakes."""
        runner = preflight.SubprocessRunner()
        done = runner.run(
            ["sh", "-c", "printf out; printf err-tail >&2"],
            dict(os.environ),
            os.getcwd(),
            max_bytes=4096,
            timeout=30,
        )
        self.assertEqual(done.returncode, 0)
        self.assertEqual(done.stdout, b"out")
        self.assertEqual(
            done.stderr,
            b"err-tail",
            "git stderr is discarded again, so a failing git call cannot be diagnosed",
        )

    def test_the_stderr_tail_is_BOUNDED(self):
        """git writes heavily to stderr; an unbounded buffer is a memory hazard."""
        runner = preflight.SubprocessRunner()
        done = runner.run(
            ["sh", "-c", "i=0; while [ $i -lt 400 ]; do printf xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done"],
            dict(os.environ),
            os.getcwd(),
            max_bytes=4096,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0)
        self.assertLessEqual(
            len(done.stderr),
            preflight.STDERR_KEEP_BYTES,
            "stderr retention is unbounded",
        )
        self.assertGreater(len(done.stderr), 0, "stderr was not retained at all")

    def test_a_failed_command_still_returns_its_stderr(self):
        """THE NEGATIVE CONTROL, and the exact F-103 shape: a git command that FAILS
        must hand back the reason. Without this the positive test above could pass
        while a failure path silently dropped it."""
        runner = preflight.SubprocessRunner()
        done = runner.run(
            ["sh", "-c", "printf 'fatal: not a git repository' >&2; exit 128"],
            dict(os.environ),
            os.getcwd(),
            max_bytes=4096,
            timeout=30,
        )
        self.assertEqual(done.returncode, 128)
        self.assertIn(b"not a git repository", done.stderr)
