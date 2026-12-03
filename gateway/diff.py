"""
Collect a diff of what an `edit`-mode task changed. SECURITY-CRITICAL — needs
review.

THE THREAT
----------
In `edit` mode the workspace is mounted read-write, so the agent — which is
running code from an untrusted repository — can rewrite anything in it,
including `.git/config` and `.gitattributes`.

Git configuration is a CODE EXECUTION surface, not a formatting surface. The
realistic vectors, all reachable from `git diff` alone:

    diff.<driver>.textconv     runs a command to render a file for diffing
    diff.<driver>.command      runs a command as the diff viewer
    diff.external              same, globally
    core.fsmonitor             runs a hook on index refresh
    core.hooksPath             relocates hooks; post-index-change can fire
    core.pager                 runs on any paged output
    filter.<driver>.clean      runs on `git add`/index population
    submodule.<n>.update = !c  runs on submodule update
    core.sshCommand            runs if git ever invokes ssh
    protocol.ext.allow + ext:: runs an arbitrary command for a remote

`.gitattributes` is the trigger: an attacker writes
`*.txt diff=evil` plus `[diff "evil"] textconv = sh -c '...'`, and a plain
`git diff` executes their command.

THE PRIMARY CONTROL: DO NOT USE THEIR .git
------------------------------------------
Every mitigation that consists of "scrub the dangerous config keys" is a
blocklist, and blocklists miss keys. So this module does not attempt it.

Instead the caller supplies a PRISTINE git directory that the gateway created
from the allowlisted remote at the recorded commit, BEFORE the container
started. That directory is never writable by the task. Its `--git-dir` is passed
explicitly on every invocation, which means git never discovers, never reads and
never writes the workspace's `.git`. The attacker's config and attributes in
`.git/config` are therefore structurally unreachable, not filtered.

Their `.gitattributes` inside the work tree is still read by git — it is part of
the tree being diffed. That is why the flags below also exist.

DEFENCE IN DEPTH — AND WHY IT IS INJECTED, NOT PASSED
-----------------------------------------------------
`hardened_argv()` takes a SUBCOMMAND and injects that subcommand's required
flags itself. Callers cannot pass `--name-status` without also getting
`--no-textconv`, `--no-ext-diff`, `--ignore-submodules=all` and `--no-renames`,
because the caller never writes those flags at all.

    --no-textconv          never run a textconv driver
    --no-ext-diff          never run an external diff driver
    --ignore-submodules=all  never recurse into attacker-controlled submodules
    --no-renames           keep every record shape fixed
    -c core.fsmonitor=false  never run an fsmonitor hook
    -c core.hooksPath=...    point hooks at a path that does not exist
    -c core.pager=cat        never spawn a pager
    -c diff.external=        clear it even though --no-ext-diff covers it
    -c protocol.allow=never  no transport of any kind
    GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1, GIT_ATTR_NOSYSTEM=1
    --end-of-options       a leading '-' in an argument is never an option
    a fully built environment, not an inherited one

`hardened_argv` also refuses any subcommand not in
`REQUIRED_FLAGS_BY_SUBCOMMAND`. That is a second allowlist: this module can run
`diff` and `ls-files` and nothing else, so a future edit cannot quietly introduce
`git add`, `git checkout` or `git config`.

The environment is constructed from nothing rather than copied from
`os.environ`. An inherited `GIT_EXTERNAL_DIFF`, `GIT_CONFIG`, `GIT_DIR` or
`GIT_ASKPASS` would each undo part of this, and "we remembered to delete it" is
a worse guarantee than "it was never there".

WHY NOT DIFF INSIDE THE CONTAINER
---------------------------------
`docker exec git diff` runs a git binary the task controls, in an environment
the task controls. The host-side pristine repo is the only place the reference
state is trustworthy.

WHAT THIS MODULE DOES NOT DO
----------------------------
It does not decide whether a change is acceptable, and it does not apply
anything. It reports. The patch text is DATA FROM AN UNTRUSTED REPOSITORY: it
must never be fed back into a prompt as instructions (D-05), and it is sanitised
here because a hostile diff can otherwise carry ANSI escapes that forge log or
terminal output.

Not verified: whether `git` exists on the gateway host image. A missing binary
surfaces as `DiffFailed`, not as an empty diff. An empty diff would be a silent
false "nothing changed".

CORRECTION — run 444
--------------------
The first version had `hardened_argv` build only the `-c` config prefix and left
`--no-textconv`/`--no-ext-diff` to each caller. `REQUIRED_FLAGS` then existed but
nothing in production enforced it; only a test did. Two tests asserted the
function had a contract it did not have, and failed.

The right repair was not to weaken the tests. The flags are now injected by
`hardened_argv` per subcommand, so the guarantee is structural and `REQUIRED_FLAGS`
is used by production code rather than only by tests.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import template

# ── constants: none of these come from the workspace ──────────────────────

#: Where the gateway keeps pristine clones. A git dir outside this root is
#: refused, so a caller cannot point `--git-dir` at the attacker's `.git`.
REPO_CACHE_ROOT = "/var/lib/pi-harness/repos"

#: A repo id is validated by the allowlist, and appears here only as a path
#: component. The pattern is deliberately narrower than the allowlist's.
_REPO_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")

#: Git commit ids: sha1 (40 hex) or sha256 (64 hex), full form only.
_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")

GIT_BIN = "git"

#: A fixed PATH. Inheriting PATH would let an attacker-supplied directory
#: shadow the git binary.
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

#: Hooks are pointed here. The path does not exist, so no hook can be found.
NO_HOOKS_PATH = "/nonexistent/pi-harness/hooks-disabled"

#: `-c key=value` options applied to every invocation. See the docstring.
HARDENED_CONFIG: Tuple[Tuple[str, str], ...] = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", NO_HOOKS_PATH),
    ("core.pager", "cat"),
    ("core.sshCommand", "false"),
    ("core.gitProxy", ""),
    ("credential.helper", ""),
    ("diff.external", ""),
    ("diff.renames", "false"),
    ("diff.submodule", "short"),
    ("protocol.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("protocol.file.allow", "never"),
    ("safe.directory", "*"),
)

#: The COMPLETE set of subcommands this module may run, and the flags each one
#: must always carry. `hardened_argv` injects these, so a caller cannot omit one.
#:
#: This is a second allowlist: adding `add` or `config` here would be a visible
#: change, not an accident in a call site.
REQUIRED_FLAGS_BY_SUBCOMMAND: Dict[str, Tuple[str, ...]] = {
    "diff": (
        "--no-textconv",
        "--no-ext-diff",
        "--ignore-submodules=all",
        "--no-renames",
    ),
    # ls-files does not accept the diff flags. It also never runs a filter, so
    # it needs none: that is the reason this module uses it for untracked files
    # instead of `git add`.
    "ls-files": (),
    # read-tree SEEDS THE INDEX ONLY (F-120). It writes no file, checks nothing
    # out, and runs no filter - it copies a tree into the index. That is exactly
    # what `git diff <commit>` needs and what a fresh, empty index does not have:
    # without it, `git diff <commit>` compares the commit against an EMPTY index
    # and reports every file in the commit as deleted.
    "read-tree": (),

}

#: The flags every `git diff` must carry. Kept as a name because tests and the
#: docstring refer to the group.
REQUIRED_FLAGS = REQUIRED_FLAGS_BY_SUBCOMMAND["diff"]

#: Shared limits. Every one of these exists because the alternative is a
#: memory spike caused by repository content the attacker chose.
DEFAULTS = {
    "timeout_s": 60.0,
    "max_patch_bytes": 1_000_000,
    "max_metadata_bytes": 4_000_000,
    "max_files": 5_000,
    "max_untracked": 1_000,
}


class DiffError(Exception):
    """Base class. Callers must treat every subclass as fatal."""


class InvalidDiffArgument(DiffError):
    """A commit id, path or repo id failed validation. No git process ran."""


class UnsafeRepoLayout(DiffError):
    """The git dir is not where a pristine clone may live, or overlaps the work tree."""


class DiffFailed(DiffError):
    """Git failed, timed out, or produced output this module cannot interpret.

    Carries no git stderr. stderr can echo paths and config values.
    """


# ── argument validation ───────────────────────────────────────────────────


def check_commit(value: object) -> str:
    """A full hex commit id, or refuse.

    This is an argv element, so `--output=/etc/passwd` would be read by git as an
    option rather than as a revision. Two independent controls: the pattern
    rejects anything that is not hex, and `--end-of-options` is passed so git
    stops option parsing at that point.
    """
    if not isinstance(value, str) or not _COMMIT_RE.match(value):
        raise InvalidDiffArgument("base commit must be a full lowercase hex object id")
    return value


def check_repo_id(value: object) -> str:
    if not isinstance(value, str) or not _REPO_SLUG_RE.match(value):
        raise InvalidDiffArgument("repo id must match the allowlist slug form")
    return value


def repo_cache_dir(repo_id: str) -> str:
    """Path of the pristine git dir for a repo. Pure function of validated input."""
    slug = check_repo_id(repo_id)
    return os.path.join(REPO_CACHE_ROOT, f"{slug}.git")


def _real(path: str) -> str:
    return os.path.realpath(os.path.abspath(path))


def check_layout(work_tree: object, git_dir: object) -> Tuple[str, str]:
    """Validate that git_dir is a pristine clone and does not overlap the work tree.

    The overlap check is the one that matters. If git_dir were inside the work
    tree, or the work tree inside it, an `--git-dir` we think is ours could
    resolve to something the task had a writable path component in. Symlinks are
    resolved before comparison, so a symlinked parent cannot defeat it.
    """
    if not isinstance(work_tree, str) or not template.WORKSPACE_RE.match(work_tree):
        raise InvalidDiffArgument("work tree must match the workspace pattern")
    if not isinstance(git_dir, str) or not os.path.isabs(git_dir):
        raise InvalidDiffArgument("git dir must be an absolute path")

    real_wt = _real(work_tree)
    real_gd = _real(git_dir)

    # The workspace regex already excludes '..', but resolve and re-check: a
    # symlink inside WORKSPACE_ROOT could otherwise redirect it.
    if not template.WORKSPACE_RE.match(real_wt):
        raise UnsafeRepoLayout("work tree resolves outside the workspace root")

    if real_gd == real_wt:
        raise UnsafeRepoLayout("git dir and work tree are the same path")
    if real_gd.startswith(real_wt + os.sep):
        raise UnsafeRepoLayout("git dir is inside the work tree")
    if real_wt.startswith(real_gd + os.sep):
        raise UnsafeRepoLayout("work tree is inside the git dir")

    root = _real(REPO_CACHE_ROOT)
    if not real_gd.startswith(root + os.sep):
        raise UnsafeRepoLayout(f"git dir must live under {REPO_CACHE_ROOT}")

    if not os.path.isdir(real_gd):
        raise UnsafeRepoLayout("git dir does not exist")
    return real_wt, real_gd


# ── environment and argv ──────────────────────────────────────────────────


def clean_env(
    git_dir: str, work_tree: str, index_file: str, home: str
) -> Dict[str, str]:
    """Build the child environment from nothing.

    NOT `dict(os.environ)` minus a few keys. An inherited GIT_EXTERNAL_DIFF,
    GIT_CONFIG, GIT_ASKPASS, GIT_PROXY_COMMAND or GIT_SSH_COMMAND would each
    reinstate an execution path. Constructing from empty means the only git
    variables present are the ones written here.

    Note on GIT_ASKPASS and SSH_ASKPASS: these ARE present, set to a command
    that does nothing (`false`). Overwriting is stronger than deleting here —
    deleting leaves git free to fall back to a terminal prompt, overwriting
    makes any prompt attempt fail immediately and non-interactively.
    """
    return {
        "PATH": SAFE_PATH,
        "HOME": home,
        "XDG_CONFIG_HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        # Read no system or user config at all.
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        # Explicit identity: git never has to search for a .git.
        "GIT_DIR": git_dir,
        "GIT_WORK_TREE": work_tree,
        "GIT_INDEX_FILE": index_file,
        "GIT_CEILING_DIRECTORIES": os.path.dirname(work_tree),
        # A pager, a credential prompt, or an optional lock are all ways for git
        # to do something other than read files.
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_ASKPASS": "false",
        "SSH_ASKPASS": "false",
    }


def hardened_argv(subcommand: str, *args: str) -> List[str]:
    """Build a complete argv: binary, hardened config, subcommand, required flags.

    THE REQUIRED FLAGS ARE INJECTED HERE, NOT PASSED BY THE CALLER. That is the
    point: a caller writes `hardened_argv("diff", "--name-status", ...)` and
    cannot omit `--no-textconv` or `--no-ext-diff`, because it never mentions
    them. A future edit that adds a fourth diff call gets them automatically.

    An unknown subcommand is refused. This module may run `diff` and `ls-files`
    and nothing else, so `git add` — which would run `filter.<driver>.clean` from
    attacker-controlled attributes — cannot be introduced by accident.

    List form, so there is no shell and no word splitting.
    """
    if not isinstance(subcommand, str) or subcommand not in REQUIRED_FLAGS_BY_SUBCOMMAND:
        raise DiffError(f"subcommand {subcommand!r} is not permitted here")

    argv = [GIT_BIN]
    for key, value in HARDENED_CONFIG:
        argv.extend(["-c", f"{key}={value}"])
    argv.append(subcommand)
    argv.extend(REQUIRED_FLAGS_BY_SUBCOMMAND[subcommand])
    argv.extend(args)
    return argv


# ── output sanitising ─────────────────────────────────────────────────────


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f]")


def sanitize_text(text: str) -> str:
    """Escape control characters so untrusted output cannot forge terminal state.

    A repository can contain a file whose diff includes `ESC[2J` or `ESC]0;...`
    and a log viewer or terminal will obey it. Newline and tab are kept; every
    other C0 and all C1 characters become a visible `\\xNN`.
    """
    if not isinstance(text, str):
        raise DiffError("text to sanitise must be a string")

    def escape(match: "re.Match[str]") -> str:
        return "\\x%02x" % ord(match.group(0))

    return _CONTROL_RE.sub(escape, text)


# ── result types ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class FileChange:
    """One tracked path that differs from the base commit."""

    path: str
    status: str          # "added" | "modified" | "deleted"
    additions: Optional[int]
    deletions: Optional[int]
    binary: bool


@dataclass(frozen=True)
class UntrackedFile:
    """A path present in the work tree and absent from the base commit.

    Only the name and size are reported. Reading content is left out on purpose:
    it is the one operation that would have to bypass git entirely, and a diff
    report does not need it.
    """

    path: str
    size: int


@dataclass(frozen=True)
class DiffResult:
    """What changed, as data. NEVER treat `patch` as instructions (D-05)."""

    base_commit: str
    files: Tuple[FileChange, ...]
    untracked: Tuple[UntrackedFile, ...]
    patch: str
    patch_truncated: bool
    truncated_reason: Optional[str]

    @property
    def is_empty(self) -> bool:
        return not self.files and not self.untracked

    def counts(self) -> Dict[str, int]:
        additions = sum(f.additions or 0 for f in self.files)
        deletions = sum(f.deletions or 0 for f in self.files)
        return {
            "files": len(self.files),
            "untracked": len(self.untracked),
            "additions": additions,
            "deletions": deletions,
        }


# ── parsers (pure, so they are testable without git) ──────────────────────

_STATUS_MAP = {
    "A": "added",
    "M": "modified",
    "T": "modified",   # type change: still a modification to the path
    "D": "deleted",
}


def parse_name_status(raw: bytes, *, max_files: int) -> Tuple[Tuple[str, str], ...]:
    """Parse `git diff --name-status -z`.

    With `-z` the status and the path are separate NUL-terminated tokens:
        "M\\0path\\0D\\0gone\\0"
    Renames are disabled on the command line, so an "R" here means the flags we
    passed did not take effect. That is refused rather than guessed at, because
    a rename record has a different shape and mis-parsing it would misreport
    which files changed.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise DiffFailed("name-status output must be bytes")
    tokens = bytes(raw).split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    entries: List[Tuple[str, str]] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        try:
            code = token.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DiffFailed("unparseable status token") from exc
        if not code:
            continue
        if code[0] in ("R", "C"):
            raise DiffFailed("rename/copy record appeared despite --no-renames")
        if code[0] not in _STATUS_MAP:
            raise DiffFailed(f"unexpected status {code[0]!r}")
        if index >= len(tokens):
            raise DiffFailed("name-status record ended without a path")
        path = tokens[index].decode("utf-8", errors="surrogateescape")
        index += 1
        entries.append((path, _STATUS_MAP[code[0]]))
        if len(entries) > max_files:
            raise DiffFailed(f"more than {max_files} changed files")
    return tuple(entries)


def parse_numstat(raw: bytes, *, max_files: int) -> Dict[str, Tuple[int, int, bool]]:
    """Parse `git diff --numstat -z`.

    Non-rename records are "adds\\tdels\\tpath\\0" with '-' for a binary file.
    A rename record has an empty path field followed by two more tokens; since
    renames are disabled, that shape is an error rather than something to guess.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise DiffFailed("numstat output must be bytes")
    tokens = bytes(raw).split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    counts: Dict[str, Tuple[int, int, bool]] = {}
    for token in tokens:
        if not token:
            continue
        parts = token.split(b"\t")
        if len(parts) != 3:
            raise DiffFailed("unexpected numstat record shape")
        adds_raw, dels_raw, path_raw = parts
        if path_raw == b"":
            raise DiffFailed("rename/copy record appeared despite --no-renames")
        binary = adds_raw == b"-" and dels_raw == b"-"
        if binary:
            adds, dels = 0, 0
        else:
            try:
                adds = int(adds_raw)
                dels = int(dels_raw)
            except ValueError as exc:
                raise DiffFailed("unparseable numstat counts") from exc
        counts[path_raw.decode("utf-8", errors="surrogateescape")] = (adds, dels, binary)
        if len(counts) > max_files:
            raise DiffFailed(f"more than {max_files} changed files")
    return counts


# ── process execution ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: bytes
    truncated: bool


class SubprocessRunner:
    """Runs git with a hard output cap.

    stderr goes to a temporary FILE rather than a pipe. With a pipe, a git that
    writes a lot to stderr while we are only reading stdout can deadlock — and a
    deadlock inside a security control is a denial of service.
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
                raise DiffFailed("git binary not found on the gateway host") from exc
            except OSError as exc:
                raise DiffFailed(f"cannot start git: {type(exc).__name__}") from exc

            chunks: List[bytes] = []
            total = 0
            truncated = False
            try:
                assert proc.stdout is not None
                while True:
                    block = proc.stdout.read(65536)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        keep = max(0, max_bytes - (total - len(block)))
                        chunks.append(block[:keep])
                        truncated = True
                        proc.kill()
                        break
                    chunks.append(block)
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise DiffFailed("git timed out")
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()

            # A KILLED RUN IS NEVER A CLEAN ONE (F-119).
            # proc.kill() is asynchronous with respect to the shell: when the
            # command exits before the signal is reaped, proc.wait() returns 0 and
            # the ONLY remaining evidence that output was cut off is `truncated`.
            # Reporting 0 there made a truncated read indistinguishable from a
            # clean one, which this module explicitly forbids - an operator would
            # read it as "the task changed nothing".
            # -1 is not a POSIX status, so it can never be confused with one;
            # _require_ok() checks `truncated` FIRST and names the limit.
            code = proc.returncode if proc.returncode is not None else -1
            if truncated:
                code = -1
            return Completed(
                returncode=code,
                stdout=b"".join(chunks),
                truncated=truncated,
            )


# ── the engine ────────────────────────────────────────────────────────────


class DiffEngine:
    """Collects a diff between a pristine base commit and a workspace.

    The runner is injected so every security property — which argv is built,
    which environment is passed, that no request happens on bad input — can be
    asserted in tests without git installed.
    """

    def __init__(
        self,
        *,
        runner: Optional[Any] = None,
        limits: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self._runner = runner if runner is not None else SubprocessRunner()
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
        max_bytes: int,
    ) -> Completed:
        return self._runner.run(
            argv,
            env,
            cwd,
            max_bytes=max_bytes,
            timeout=float(self._limits["timeout_s"]),
        )

    @staticmethod
    def _require_ok(
        result: Completed, what: str, *, allow_truncated: bool = False
    ) -> bytes:
        """A non-zero exit is a refusal, never a partial result.

        Reporting "no changes" when git failed would be the worst possible
        outcome: an operator would read it as "the task changed nothing".

        TRUNCATION IS A DELIBERATE KILL, NOT A GIT FAILURE (F-119). The runner
        enforces max_bytes by calling proc.kill(), which is SIGKILL, so the
        process reports returncode -9. Checked FIRST, because the ordering was
        backwards: the old code raised on -9 here and the `if ... truncated`
        guards that follow every _require_ok call could therefore never fire,
        making "output exceeded the limit" unreachable. Run 774 measured the
        consequence as `git diff --patch failed with status -9`, which names a
        signal and not the cause.

        A truncated result is NOT partial evidence: git was killed mid-write, so
        the buffer may end inside a line. Callers that can report truncation
        (the patch) handle it themselves; callers for which a partial answer is
        useless (the metadata) must fail loudly, which they now can.
        """
        if result.truncated and not allow_truncated:
            raise DiffFailed(
                f"git {what} exceeded its output limit and was killed; the "
                "result is partial, not evidence"
            )
        if result.returncode != 0:
            # A TRUNCATED PATCH IS A RESULT, NOT A FAILURE (F-119b). When the
            # caller opts into truncation the runner has already reported the
            # cut-off output and set returncode to the -1 sentinel; raising here
            # made the patch-exceeded-the-byte-limit reason UNREACHABLE, so a
            # deliberately capped read was reported as a hard git failure.
            if result.truncated and allow_truncated:
                return result.stdout
            raise DiffFailed(f"git {what} failed with status {result.returncode}")
        return result.stdout

    # -- public ------------------------------------------------------
    def collect(
        self,
        *,
        repo_id: str,
        work_tree: str,
        base_commit: str,
        git_dir: Optional[str] = None,
    ) -> DiffResult:
        """Diff the work tree against `base_commit` and return a report.

        Raises DiffError for anything unexpected. An empty DiffResult means the
        work tree genuinely matches the base commit.
        """
        check_repo_id(repo_id)
        commit = check_commit(base_commit)
        resolved_git_dir = git_dir if git_dir is not None else repo_cache_dir(repo_id)
        real_wt, real_gd = check_layout(work_tree, resolved_git_dir)

        # Scratch space outside the work tree: the index must never be written
        # where the task can reach it, and HOME must not resolve to a file the
        # task controls.
        scratch = tempfile.mkdtemp(prefix="pi-diff-")
        try:
            index_file = os.path.join(scratch, "index")
            env = clean_env(real_gd, real_wt, index_file, scratch)

            # SEED THE INDEX BEFORE DIFFING, OR THE DIFF IS A LIE (F-120).
            # GIT_INDEX_FILE points at a FRESH, empty index. `git diff <commit>`
            # compares the commit against the INDEX, not against the work tree,
            # so with an empty index every file in the commit reads as DELETED.
            # Measured on run 781: a one-line append reported 94 files, 0
            # additions, 39991 deletions, 94 untracked - reproduced locally as
            # `D a.txt` / `D docs/e2e-marker.txt` for an unchanged file and an
            # append. Seeding with read-tree makes the same call report
            # `M docs/e2e-marker.txt` and numstat `1 0`.
            #
            # read-tree writes the index ONLY: no checkout, no filter, no file
            # touched in the work tree, and it goes through hardened_argv so it
            # is on the subcommand allowlist like everything else.
            seed_raw = self._run(
                hardened_argv("read-tree", "--end-of-options", commit),
                env, real_wt,
                max_bytes=int(self._limits["max_metadata_bytes"]),
            )
            self._require_ok(seed_raw, "read-tree")

            status_raw = self._run(
                hardened_argv(
                    "diff", "--name-status", "-z", "--end-of-options", commit, "--"
                ),
                env, real_wt,
                max_bytes=int(self._limits["max_metadata_bytes"]),
            )
            status_out = self._require_ok(status_raw, "diff --name-status")
            if status_raw.truncated:
                raise DiffFailed("name-status output exceeded the limit")
            entries = parse_name_status(status_out, max_files=int(self._limits["max_files"]))

            numstat_raw = self._run(
                hardened_argv(
                    "diff", "--numstat", "-z", "--end-of-options", commit, "--"
                ),
                env, real_wt,
                max_bytes=int(self._limits["max_metadata_bytes"]),
            )
            numstat_out = self._require_ok(numstat_raw, "diff --numstat")
            if numstat_raw.truncated:
                raise DiffFailed("numstat output exceeded the limit")
            counts = parse_numstat(numstat_out, max_files=int(self._limits["max_files"]))

            files: List[FileChange] = []
            for path, status in entries:
                adds, dels, binary = counts.get(path, (None, None, False))
                files.append(
                    FileChange(
                        path=sanitize_text(path),
                        status=status,
                        additions=adds,
                        deletions=dels,
                        binary=binary,
                    )
                )

            patch_raw = self._run(
                hardened_argv(
                    "diff", "--patch", "--unified=3", "--no-color", "--no-relative",
                    "--end-of-options", commit, "--",
                ),
                env, real_wt,
                max_bytes=int(self._limits["max_patch_bytes"]),
            )
            # The patch MAY be truncated: it is reported, never hidden.
            patch_out = self._require_ok(patch_raw, "diff --patch", allow_truncated=True)
            patch = sanitize_text(patch_out.decode("utf-8", errors="replace"))
            reason = "patch exceeded the byte limit" if patch_raw.truncated else None

            untracked = self._collect_untracked(env, real_wt)

            return DiffResult(
                base_commit=commit,
                files=tuple(files),
                untracked=untracked,
                patch=patch,
                patch_truncated=patch_raw.truncated,
                truncated_reason=reason,
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def _collect_untracked(
        self, env: Mapping[str, str], work_tree: str
    ) -> Tuple[UntrackedFile, ...]:
        """List untracked paths without ever invoking a filter.

        `git ls-files --others` does not run clean filters; `git add` would, and
        `filter.<driver>.clean` from the attacker's attributes would then
        execute. That is why untracked files are listed and measured here rather
        than added to an index and diffed.
        """
        result = self._run(
            hardened_argv("ls-files", "--others", "--exclude-standard", "-z", "--end-of-options"),
            env, work_tree,
            max_bytes=int(self._limits["max_metadata_bytes"]),
        )
        raw = self._require_ok(result, "ls-files --others")
        if result.truncated:
            raise DiffFailed("untracked listing exceeded the limit")

        tokens = raw.split(b"\0")
        if tokens and tokens[-1] == b"":
            tokens.pop()

        limit = int(self._limits["max_untracked"])
        if len(tokens) > limit:
            raise DiffFailed(f"more than {limit} untracked files")

        found: List[UntrackedFile] = []
        for token in tokens:
            if not token:
                continue
            rel = token.decode("utf-8", errors="surrogateescape")
            # Belt and braces: a path from git is used only to stat a file, and
            # only if it cannot escape the work tree.
            if rel.startswith("/") or ".." in rel.split("/"):
                continue
            absolute = os.path.join(work_tree, rel)
            try:
                size = os.path.getsize(absolute)
            except OSError:
                size = -1
            found.append(UntrackedFile(path=sanitize_text(rel), size=size))
        return tuple(found)
