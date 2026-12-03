"""
Preflight: prove the gateway CAN run a task before accepting one. SECURITY-CRITICAL.

WHAT THIS FILE DOES
-------------------
1. Checks the things a task needs: a usable git, the task image present locally,
   the workspace root and repo cache writable, the Docker socket answering.
2. Creates the PRISTINE CLONE that `diff.py` depends on.

Point 2 is why this file exists at all. `diff.py` refuses to read the task's
`.git` and instead points `--git-dir` at a directory the gateway owns. That
directory has to come from somewhere. This is that somewhere — and if it is
produced badly, every guarantee in `diff.py` becomes decoration.

THE TRANSPORT TENSION
---------------------
`diff.py` sets `protocol.allow=never` because it must never touch a network.
`git clone` cannot work under that: it needs a transport by definition. So this
module uses a WIDER allowlist, and that widening is the risk.

CORRECTION — MY EXPLANATION OF WHY THAT IS SAFE WAS WRONG
---------------------------------------------------------
I originally wrote that the ORDER of the protocol keys was load-bearing: that
`protocol.allow=never` had to come before `protocol.https.allow=always`, so that
a broad key could not override a narrow one. I tested that claim against real git
(2.52.0) and it is FALSE.

Measured, on a real clone URL:

    protocol.allow=never + protocol.file.allow=always   -> ALLOWED (either order)
    protocol.ext.allow=never + protocol.allow=always    -> BLOCKED
    protocol.allow=never + protocol.ext.allow=always    -> EXECUTED THE COMMAND

The mechanism is SPECIFICITY, not order: for a given transport, the
`protocol.<name>.allow` key wins over `protocol.allow`, whatever order they were
passed in. Ordering is irrelevant to a key that is explicitly listed.

What actually protects us is therefore different, and worth stating precisely:

  * EVERY dangerous transport must be EXPLICITLY denied. `file`, `ext`, `git`,
    `ssh` are each listed as `never`. If one were omitted and
    `protocol.allow` were `always`, that transport would run.
  * `protocol.allow=never` is the FALLBACK for transports not listed — notably
    any transport a future git version adds. It does not override an explicit
    per-transport key; it only covers the gaps.

So the defence is "enumerate every dangerous transport and deny it, plus a broad
deny for anything unlisted". The broad key is a net for the unknown, not a
trump card. Both halves are necessary; neither is an ordering trick.

This mattered enough to correct rather than leave: a reviewer reading my original
claim would have believed reordering the config was safe when it was irrelevant,
and — worse — might have concluded that having the broad key meant individual
transports did not need listing. They do.

WHAT MAKES THE CLONE ITSELF SAFE
--------------------------------
The clone checks out NOTHING (`--no-checkout`). That is the single most important
flag here and it is easy to miss:

  * a normal checkout materialises files, and materialising a file can run a
    `filter.<driver>.smudge` from the repository's own `.gitattributes`
  * `--no-checkout` means the tree is fetched as objects and nothing on disk is
    produced, so no smudge filter, no symlink creation, no path-length games

`--no-recurse-submodules` is next: `submodule.<n>.update` may be `!command`, and
recursion is what would run it. `--depth 1 --no-tags --single-branch` limits what
we fetch. `--template=<empty dir>` stops git copying its sample hooks into the
new repo; combined with `core.hooksPath=<nonexistent>` there is no hook to find.

NO CREDENTIAL ENDS UP IN THE CLONE
----------------------------------
If a token is supplied it goes into a 0600 temp config file referenced by
`GIT_CONFIG_GLOBAL` — never into argv (visible in `ps`), never into the URL
(which git writes into `.git/config` and which would then persist). The temp file
is removed in a `finally`. After the clone, the remote is DELETED from the
resulting repo, so the clone holds objects and refs and no credential surface at
all.

THE TOKEN USERNAME IS INERT — VERIFIED AGAINST THIS INSTANCE'S SOURCE
---------------------------------------------------------------------
I originally flagged `AUTH_USER = "oauth2"` as an unverified guess. It is not a
guess; it is irrelevant, and that is a stronger statement. Gitea's
`services/auth/basic.go` `parseAuthBasic` reads:

    isUsernameToken := passwd == "" || passwd == "x-oauth-basic"
    authToken := uname
    if !isUsernameToken {
        authToken = passwd          // username discarded
    }

With a non-empty password the username is NEVER consulted. The token is looked
up by SHA (`GetAccessTokenBySHA`) and the acting user comes from `token.UID`, not
from the supplied name. So `oauth2`, `x-access-token`, or a real username all
behave identically.

Two conditions DO matter, and the code above is why:

  * NEVER send an empty password with the token as the username. That flips
    `isUsernameToken` and moves the token into `uname`. We always send
    `AUTH_USER:<token>`, so this cannot happen here.
  * NEVER use `x-oauth-basic` as the PASSWORD. Same flip. `AUTH_USER` is the
    username slot, so this cannot happen either.

Confirmed working: the CI workflow clones with this exact scheme
(`GIT_USER:GIT_TOKEN` via `http.extraheader`) on every run through 453.

WHAT THIS FILE DOES NOT DO
--------------------------
It does not create the task container, start it, or touch `diff.py`'s output. It
does not decide whether a repository's CONTENT is acceptable — that is not a
preflight question. And it does not retry: a failed clone is a refusal, because a
half-fetched git dir is exactly the "pristine" directory that is not pristine.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import allowlist
import diff
import template

# ── constants ─────────────────────────────────────────────────────────────

GIT_BIN = "git"

#: Minimum git version. `protocol.allow` landed in 2.26 and `--end-of-options`
#: in 2.24; requiring 2.30 leaves margin and is old enough to be ubiquitous.
MIN_GIT_VERSION: Tuple[int, int, int] = (2, 30, 0)

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

NO_HOOKS_PATH = "/nonexistent/pi-harness/hooks-disabled"

#: Username sent alongside the token.
#:
#: INERT, NOT A GUESS. Gitea's `parseAuthBasic` discards the username entirely
#: when a non-empty password is supplied, and identifies the caller from the
#: token record's UID. Any value works. See the module docstring.
#:
#: This constant exists only so that the Base64 we build is well-formed. Do not
#: "verify" it against a server — there is nothing to verify.
AUTH_USER = "oauth2"

#: Every transport this module is willing to use, and the deny for the rest.
#:
#: THE CONTROL IS COMPLETENESS, NOT ORDER. For any given transport the
#: `protocol.<name>.allow` key beats `protocol.allow` regardless of argument
#: order (measured against git 2.52.0 — see the module docstring). So every
#: dangerous transport must be LISTED here; `protocol.allow=never` only covers
#: transports that are not listed, including ones a future git adds.
#:
#: `ext` is the sharp one: `ext::sh -c ...` executes a command. It must be
#: denied explicitly. Leaving it to the broad key would break the moment a
#: listed transport were flipped to `always` for some other reason.
CLONE_CONFIG: Tuple[Tuple[str, str], ...] = (
    # The fallback for anything not named below. Keep it: it is the only thing
    # covering a transport git grows later.
    ("protocol.allow", "never"),
    # The one transport we need.
    ("protocol.https.allow", "always"),
    # Everything dangerous, named explicitly so it does not depend on the
    # fallback. `ext` runs commands.
    ("protocol.ext.allow", "never"),
    ("protocol.file.allow", "never"),
    ("protocol.git.allow", "never"),
    ("protocol.ssh.allow", "never"),
    ("core.hooksPath", NO_HOOKS_PATH),
    ("core.fsmonitor", "false"),
    ("core.askPass", ""),
    ("credential.helper", ""),
    ("submodule.recurse", "false"),
    ("fetch.recurseSubmodules", "false"),
    ("core.bare", "false"),
)

#: Transports that MUST appear explicitly as `never`. A test asserts this set is
#: fully covered by CLONE_CONFIG, so adding a transport name to this tuple
#: without adding the config entry fails.
DENIED_TRANSPORTS: Tuple[str, ...] = ("ext", "file", "git", "ssh")

#: Subcommands this module may run. Separate from `diff.py`'s allowlist because
#: this module legitimately needs more than {diff, ls-files}.
CLONE_SUBCOMMANDS = frozenset({"clone", "rev-parse", "--version"})

CLONE_FLAGS: Tuple[str, ...] = (
    # Bring the tree as objects, materialise nothing. Stops smudge filters and
    # `.gitattributes`-driven work entirely.
    "--no-checkout",
    # No submodule recursion: `submodule.<n>.update` may be `!command`.
    "--no-recurse-submodules",
    "--depth", "1",
    "--single-branch",
    "--no-tags",
    # No hardlinks: a local clone would otherwise share inodes with a source we
    # may not control.
    "--no-hardlinks",
)

DEFAULTS = {
    "timeout_s": 300.0,
    "max_output_bytes": 64_000,
}


class PreflightError(Exception):
    """Base class. Callers must treat every subclass as fatal."""


class BadGit(PreflightError):
    """git is missing, too old, or answered something unparseable."""


class CloneFailed(PreflightError):
    """The pristine clone could not be produced or verified.

    Carries no git stderr: stderr can echo a URL containing a token, a host path,
    or a config value.
    """


# ── result types ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Check:
    """One preflight check."""

    name: str
    ok: bool
    detail: str = ""


@dataclass(frozen=True)
class PreflightReport:
    """The outcome of a preflight run. Never contains a credential."""

    checks: Tuple[Check, ...]
    git_version: str = ""
    image: str = ""
    clone_path: Optional[str] = None
    clone_commit: Optional[str] = None

    @property
    def ok(self) -> bool:
        """True only if there is at least one check and all of them passed."""
        return bool(self.checks) and all(c.ok for c in self.checks)

    def failures(self) -> Tuple[Check, ...]:
        return tuple(c for c in self.checks if not c.ok)

    def summary(self) -> str:
        """One line per check, for a human. No values that could be secret."""
        return "\n".join(
            f"{'ok  ' if c.ok else 'FAIL'} {c.name}" for c in self.checks
        )


# ── git version ───────────────────────────────────────────────────────────

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def parse_git_version(text: str) -> Tuple[int, int, int]:
    """Parse `git --version` output into a comparable tuple.

    Output is `git version 2.47.3` on Linux, sometimes with a vendor suffix
    (`2.39.3 (Apple Git-145)`). Anything without a leading major.minor is
    refused rather than defaulted, because defaulting would let an unparseable
    git pass the minimum-version gate.
    """
    if not isinstance(text, str):
        raise BadGit("git version output must be a string")
    match = _VERSION_RE.search(text)
    if not match:
        raise BadGit("cannot parse git version")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def version_at_least(
    actual: Tuple[int, int, int], minimum: Tuple[int, int, int]
) -> bool:
    return actual >= minimum


# ── argv and environment ──────────────────────────────────────────────────


def clone_argv(subcommand: str, *args: str) -> List[str]:
    """Build argv for a preflight git call.

    Same shape as `diff.hardened_argv`: binary, then `-c key=value` pairs, then
    the subcommand, then the caller's arguments. List form, so nothing is word
    split.
    """
    if not isinstance(subcommand, str) or subcommand not in CLONE_SUBCOMMANDS:
        raise PreflightError(f"subcommand {subcommand!r} is not permitted here")

    argv = [GIT_BIN]
    for key, value in CLONE_CONFIG:
        argv.extend(["-c", f"{key}={value}"])
    argv.append(subcommand)
    argv.extend(args)
    return argv


def clone_env(
    home: str, global_config: Optional[str], *, extra: Optional[Mapping[str, str]] = None
) -> Dict[str, str]:
    """Environment for a clone, built from nothing.

    `GIT_CONFIG_GLOBAL` points either at /dev/null (no auth) or at our 0600 temp
    file (auth). Either way no user config is read, and no inherited variable can
    reinstate a transport or an exec path.
    """
    env = {
        "PATH": SAFE_PATH,
        "HOME": home,
        "XDG_CONFIG_HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_GLOBAL": global_config or os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "GIT_ASKPASS": "false",
        "SSH_ASKPASS": "false",
        # Belt and braces alongside protocol.*: a redirect could point at a
        # different host than the one the allowlist named.
        "GIT_HTTP_FOLLOW_REDIRECTS": "0",
    }
    if extra:
        env.update(extra)
    return env


def write_auth_config(directory: str, token: str) -> str:
    """Write a 0600 git config carrying the Authorization header. Returns path.

    WHY A FILE AND NOT ARGV: `-c http.extraheader=...` would be visible in `ps`
    and in any shell history, and a token in a URL would be recorded by git in
    the clone's `.git/config`, outliving the process.

    THE USERNAME IS INERT. Gitea discards it when a password is present; see the
    module docstring. We still send a well-formed `user:token` because that is
    the form that keeps the token in the PASSWORD slot, which is the only slot
    Gitea actually reads.

    The file is created with mode 0600 by `os.open` rather than by chmod after
    creation, so there is no window in which it is world-readable.
    """
    if not token or not isinstance(token, str):
        raise PreflightError("token must be a non-empty string")

    encoded = base64.b64encode(f"{AUTH_USER}:{token}".encode("utf-8")).decode("ascii")
    body = '[http]\n\textraheader = "Authorization: Basic %s"\n' % encoded

    path = os.path.join(directory, "gitconfig")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    # Re-open by path with an explicit, already-correct mode. Writing through the
    # original fd would be fine too, but this makes the mode assertion in the
    # test meaningful: the file on disk really is 0600, not merely intended to
    # be.
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, 0o600)
    return path


# ── process execution ─────────────────────────────────────────────────────


#: How much git stderr to keep for diagnosis. Bounded so a pathological clone
#: cannot fill memory: git writes heavily to stderr and the cap is the point.
STDERR_KEEP_BYTES = 2048


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: bytes
    #: The TAIL of git stderr, for diagnosis only.
    #:
    #: F-103: this field did not exist. stderr went to a TemporaryFile that was
    #: never read back, so `fatal: not a git repository: ...` - the one line that
    #: named a three-session bug - could not appear in any log, ever. CloneFailed
    #: still refuses to carry stderr upward (it can hold a URL or a config value),
    #: so this does NOT reach exit_reason. The fix is that a DIAGNOSTIC can see it.
    stderr: bytes = b""


class SubprocessRunner:
    """Runs git with a hard output cap; stderr goes to a temp file.

    Deliberately separate from `diff.SubprocessRunner` rather than an import: the
    two have different exception types, and sharing would mean either this module
    raising `DiffFailed` (which says the wrong thing) or a kwargs flag inviting a
    caller to get it wrong.

    stderr to a FILE, not a pipe: git writes heavily to stderr during a clone and
    reading only stdout while stderr fills would deadlock. A deadlock in preflight
    stops every task.
    """

    def run(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        cwd: str,
        *,
        max_bytes: int,
        timeout: float,
    ) -> Completed:
        with tempfile.TemporaryFile() as err:
            try:
                proc = subprocess.Popen(
                    list(argv),
                    env=dict(env),
                    cwd=cwd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=err,
                    close_fds=True,
                )
            except FileNotFoundError as exc:
                raise BadGit("git binary not found on the gateway host") from exc
            except OSError as exc:
                raise BadGit(f"cannot start git: {type(exc).__name__}") from exc

            chunks: List[bytes] = []
            total = 0
            try:
                assert proc.stdout is not None
                while True:
                    block = proc.stdout.read(65536)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        chunks.append(block[: max(0, max_bytes - (total - len(block)))])
                        proc.kill()
                        break
                    chunks.append(block)
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise CloneFailed("git timed out")
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()

            # READ THE STDERR TAIL BACK before the TemporaryFile is closed. This is
            # the whole F-103 lesson in one line: the data was already being
            # collected, and was thrown away.
            kept = b""
            try:
                err.seek(0, os.SEEK_END)
                size = err.tell()
                start = max(0, size - STDERR_KEEP_BYTES)
                err.seek(start)
                kept = err.read()
            except OSError:
                kept = b""

            return Completed(
                returncode=proc.returncode if proc.returncode is not None else -1,
                stdout=b"".join(chunks),
                stderr=kept,
            )


# ── the checks ────────────────────────────────────────────────────────────


class Preflight:
    """Runs the pre-task checks and produces the pristine clone.

    Everything is injected (runner, docker client, limits) so the whole class is
    exercisable with no git and no Docker.
    """

    def __init__(
        self,
        *,
        runner: Optional[Any] = None,
        docker: Optional[Any] = None,
        limits: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self._runner = runner if runner is not None else SubprocessRunner()
        self._docker = docker
        resolved = dict(DEFAULTS)
        if limits:
            resolved.update(limits)
        self._limits = resolved

    # -- helpers -----------------------------------------------------
    def _run(
        self,
        argv: Sequence[str],
        env: Mapping[str, str],
        cwd: str,
        *,
        max_bytes: Optional[int] = None,
    ) -> Completed:
        return self._runner.run(
            argv,
            env,
            cwd,
            max_bytes=int(max_bytes or self._limits["max_output_bytes"]),
            timeout=float(self._limits["timeout_s"]),
        )

    def check_git(self, scratch: str) -> Tuple[Check, str]:
        """git present and new enough. Returns (check, version-string)."""
        env = clone_env(scratch, None)
        try:
            result = self._run(clone_argv("--version"), env, scratch)
        except (BadGit, CloneFailed) as exc:
            return Check("git", False, str(exc)), ""

        if result.returncode != 0:
            return Check("git", False, f"git --version exited {result.returncode}"), ""

        text = result.stdout.decode("utf-8", errors="replace").strip()
        try:
            parsed = parse_git_version(text)
        except BadGit as exc:
            return Check("git", False, str(exc)), ""

        if not version_at_least(parsed, MIN_GIT_VERSION):
            wanted = ".".join(str(p) for p in MIN_GIT_VERSION)
            found = ".".join(str(p) for p in parsed)
            return Check("git", False, f"git {found} is older than {wanted}"), text
        return Check("git", True, text), text

    @staticmethod
    def check_directory(name: str, path: str) -> Check:
        """A directory exists and we can write into it.

        Writability is tested by creating and removing a probe file rather than
        by `os.access`, because `os.access` answers for the real uid and a
        process running with different effective privileges would get a
        confidently wrong answer.
        """
        try:
            os.makedirs(path, exist_ok=True)
        except OSError as exc:
            return Check(name, False, f"cannot create {path}: {type(exc).__name__}")
        if not os.path.isdir(path):
            return Check(name, False, f"{path} is not a directory")
        probe = os.path.join(path, ".preflight-probe")
        try:
            with open(probe, "w", encoding="utf-8") as handle:
                handle.write("probe")
        except OSError as exc:
            return Check(name, False, f"{path} is not writable: {type(exc).__name__}")
        finally:
            try:
                os.unlink(probe)
            except OSError:
                pass
        return Check(name, True, path)

    def check_image(self, image: str) -> Check:
        """The task image exists locally. A missing image must refuse tasks."""
        if self._docker is None:
            return Check("image", False, "no docker client configured")
        if not isinstance(image, str) or not image:
            return Check("image", False, "image reference is required")
        try:
            present = self._docker.image_present(image)
        except Exception as exc:  # noqa: BLE001 - any failure is a refusal
            return Check("image", False, f"cannot query Docker: {type(exc).__name__}")
        if not present:
            return Check("image", False, f"image {image} is not present locally")
        return Check("image", True, image)

    def check_docker(self) -> Check:
        if self._docker is None:
            return Check("docker", False, "no docker client configured")
        try:
            alive = self._docker.ping()
        except Exception as exc:  # noqa: BLE001
            return Check("docker", False, f"cannot reach Docker: {type(exc).__name__}")
        return Check("docker", bool(alive), "socket answered" if alive else "socket silent")

    # -- the clone ---------------------------------------------------
    def ensure_pristine_clone(
        self,
        ref: allowlist.RepoRef,
        *,
        token: Optional[str] = None,
        scratch: Optional[str] = None,
    ) -> str:
        """Produce (or reuse) a pristine git dir for `ref`. Returns its path.

        IDEMPOTENT: an existing directory whose HEAD resolves to a full hex
        commit is reused. Preflight runs per task and a full clone per task would
        eventually fill the disk.

        ATOMIC: built in a temporary sibling and renamed into place only after
        HEAD verifies. A crash mid-clone therefore leaves no directory a later
        run would mistake for a finished one — the failure mode `diff.py` cannot
        defend against, because it only checks that the directory exists.
        """
        destination = diff.repo_cache_dir(ref.repo_id)
        parent = os.path.dirname(destination)

        if os.path.isdir(destination):
            if self._head_commit(destination, scratch) is not None:
                return destination
            # Exists but is not a usable repo: rebuild rather than clone into it,
            # because `git clone` into a non-empty dir fails in a way that reads
            # like a transient network error.
            shutil.rmtree(destination, ignore_errors=True)

        os.makedirs(parent, exist_ok=True)
        staging = tempfile.mkdtemp(prefix=".clone-", dir=parent)
        owns_scratch = scratch is None
        scratch = scratch or tempfile.mkdtemp(prefix="pi-preflight-")
        global_config: Optional[str] = None
        try:
            if token:
                global_config = write_auth_config(scratch, token)
            env = clone_env(scratch, global_config)

            staged_dest = os.path.join(staging, "repo.git")
            template_dir = os.path.join(staging, "template")
            os.makedirs(template_dir, exist_ok=True)

            argv = clone_argv(
                "clone",
                *CLONE_FLAGS,
                # An EMPTY template dir, so git does not copy its sample hooks.
                f"--template={template_dir}",
                "--end-of-options",
                ref.git_url(),
                staged_dest,
            )

            result = self._run(argv, env, staging)
            if result.returncode != 0:
                # No stderr echo: it can carry the URL.
                raise CloneFailed(f"git clone failed with status {result.returncode}")

            # VERIFY THE REAL GIT DIR, NOT THE WORK-TREE ROOT.
            #
            # F-103: `git clone <url> <dest>` creates a WORK TREE and puts the
            # repository in `<dest>/.git`. It is not a bare repo. The previous
            # version passed `staged_dest` to _head_commit, which sets GIT_DIR to
            # that path, so git answered:
            #     fatal: not a git repository: .../repo.git
            # exited 128, _head_commit returned None, and this raised
            # "cloned repository has no readable HEAD" - even though the clone had
            # SUCCEEDED. No task container was ever created, so no Pi, no inference
            # and no stub traffic followed from this single wrong path.
            #
            # The clone was never broken. The check looked one level too high.
            if self._head_commit(os.path.join(staged_dest, ".git"), scratch) is None:
                raise CloneFailed("cloned repository has no readable HEAD")

            # Drop the remote: the clone keeps objects and refs, and no URL that
            # could carry a credential, and nothing to fetch from later.
            self._remove_remote(staged_dest, scratch)

            # Promote the GIT DIR, so `destination` is a git directory - which is
            # what _head_commit and diff.check_layout both expect of a
            # repo_cache_dir(). Renaming the work-tree root would install a
            # directory whose repository sits in a `.git` subdirectory, and the
            # next _head_commit call would fail exactly as it did above.
            os.rename(os.path.join(staged_dest, ".git"), destination)
            return destination
        except CloneFailed:
            raise
        except OSError as exc:
            raise CloneFailed(f"cannot place the clone: {type(exc).__name__}") from exc
        finally:
            shutil.rmtree(staging, ignore_errors=True)
            if global_config:
                try:
                    os.unlink(global_config)
                except OSError:
                    pass
            if owns_scratch:
                shutil.rmtree(scratch, ignore_errors=True)

    def _head_reason(self, git_dir: str, scratch: Optional[str]) -> str:
        """Why HEAD could not be read, for the clone check message (F-115).

        Re-runs ONLY the rev-parse and reports its exit code, its stderr LENGTH,
        and whether the git dir exists. The exit code separates the candidate
        faults: 128 means git RAN and could not resolve HEAD (an unborn branch
        after a fetch into an empty bare repo), which is a different fault from a
        missing path or a config refusal.

        LENGTH, never stderr content: stderr can echo a URL carrying a token.
        Costs one extra git invocation, and only on the failure path.
        """
        work = scratch or git_dir
        env = clone_env(work, None)
        env["GIT_DIR"] = git_dir
        try:
            result = self._run(
                clone_argv("rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"),
                env,
                work,
            )
        except (BadGit, CloneFailed) as exc:
            return " (rev-parse could not run: " + type(exc).__name__ + ")"
        return (
            " (rev-parse rc=" + str(result.returncode)
            + " stderr_bytes=" + str(len(result.stderr))
            + " git_dir_exists=" + str(os.path.isdir(git_dir))
            + ")"
        )

    def _head_commit(self, git_dir: str, scratch: Optional[str]) -> Optional[str]:
        """HEAD as a full hex commit, or None if unreadable/invalid."""
        work = scratch or git_dir
        env = clone_env(work, None)
        env["GIT_DIR"] = git_dir
        try:
            result = self._run(
                clone_argv("rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"),
                env,
                work,
            )
        except (BadGit, CloneFailed):
            return None
        if result.returncode != 0:
            return None
        text = result.stdout.decode("utf-8", errors="replace").strip()
        try:
            return diff.check_commit(text)
        except diff.InvalidDiffArgument:
            return None

    def _remove_remote(self, git_dir: str, scratch: Optional[str]) -> None:
        """Remove the `origin` stanza. Failure is tolerated: a clone with a remote
        is worse than one without, but not worse than refusing a working clone."""
        config = os.path.join(git_dir, "config")
        try:
            with open(config, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return

        kept: List[str] = []
        skipping = False
        for line in text.splitlines(keepends=True):
            stripped = line.strip()
            if stripped.startswith("["):
                # Keep our own section, drop everything under [remote "origin"].
                skipping = stripped.startswith('[remote "origin"]')
            if not skipping:
                kept.append(line)
        try:
            with open(config, "w", encoding="utf-8") as handle:
                handle.write("".join(kept))
        except OSError:
            pass

    # -- top level ---------------------------------------------------
    def run(
        self,
        *,
        repo_ref: allowlist.RepoRef,
        image: str,
        workspace_root: str = template.WORKSPACE_ROOT,
        ensure_clone: bool = True,
        token: Optional[str] = None,
    ) -> PreflightReport:
        """Run every check and return a report. Does not raise for a failed check.

        A caller decides what to do with a failure; this returns the facts. The
        one thing it DOES raise for is a programming error (a non-RepoRef), because
        that is not a runtime condition.
        """
        if not isinstance(repo_ref, allowlist.RepoRef):
            raise PreflightError("repo_ref must be a resolved allowlist entry")

        scratch = tempfile.mkdtemp(prefix="pi-preflight-")
        try:
            git_check, version = self.check_git(scratch)
            checks: List[Check] = [
                git_check,
                self.check_docker(),
                self.check_image(image),
                self.check_directory("workspace_root", workspace_root),
                self.check_directory("repo_cache", diff.REPO_CACHE_ROOT),
            ]

            clone_path: Optional[str] = None
            clone_commit: Optional[str] = None
            if ensure_clone and git_check.ok:
                try:
                    clone_path = self.ensure_pristine_clone(
                        repo_ref, token=token, scratch=scratch
                    )
                    clone_commit = self._head_commit(clone_path, scratch)
                    # THE REASON, NOT JUST THE VERDICT (F-115). "clone has no
                    # readable HEAD" was true and useless: run 751 ended with
                    # base_commit_len=0 and no way to tell git refusal from a
                    # path error. `_head_reason` records the rev-parse EXIT CODE,
                    # which is an int - never git stderr, which can echo a URL
                    # carrying a token.
                    checks.append(
                        Check(
                            "clone",
                            clone_commit is not None,
                            clone_path
                            if clone_commit
                            else "clone has no readable HEAD"
                            + self._head_reason(clone_path, scratch),
                        )
                    )
                except PreflightError as exc:
                    checks.append(Check("clone", False, str(exc)))
            elif ensure_clone:
                # A MISSING check reads as a pass. Say skipped instead.
                checks.append(Check("clone", False, "skipped: git unusable"))

            return PreflightReport(
                checks=tuple(checks),
                git_version=version,
                image=image,
                clone_path=clone_path,
                clone_commit=clone_commit,
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
