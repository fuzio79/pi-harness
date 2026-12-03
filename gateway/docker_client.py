"""
The gateway's only Docker surface. SECURITY-CRITICAL — needs review.

WHAT THIS FILE GUARANTEES
-------------------------
1. There is no public method that accepts a dict of Docker kwargs. Every method
   takes a `TaskSpec` (server-built) or a container id matching
   `^[0-9a-f]{64}\\Z`. That is H4 made structural: there is no parameter an
   attacker could aim at.
2. `create()` calls `template.build_create_request()` then
   `template.assert_invariants()` ITSELF — not only in preflight. A caller that
   skips preflight still gets the check.
3. Only a fixed set of endpoints exists, as module constants. There is no
   `request(path)` escape hatch, so the socket-proxy's allowlist cannot be
   widened from here.

   AMENDED 2026-11-03: `EP_ATTACH` was added, and it is a different KIND of
   endpoint from the rest — a hijacked, full-duplex socket rather than a
   request/response JSON call. The set is still fixed and still has no escape
   hatch, but this one member is far more powerful than the others, so it carries
   its own guard: `attach()` refuses any container id that `list_tasks()` or
   `create()` did not return. Reviewers should treat `EP_ATTACH` as the
   highest-privilege line in this file.
4. `remove()` refuses any container id that `list_tasks()` did not return. A
   caller cannot hand it a foreign id.
5. No raw Docker error body is forwarded to the caller. Docker error bodies can
   contain image references, environment values and host paths.

CORRECTION — `$` IS NOT AN END-OF-STRING ANCHOR (commit 34146e35, failed run 439)
---------------------------------------------------------------------------------
The first version used `re.compile(r"^[0-9a-f]{64}$")`. In Python, `$` matches at
the end of the string **or just before a trailing newline**. So

    "a" * 64 + "\\n"

matched, passed `_check_id`, and produced the request path

    /containers/aaaa…aaaa\\n/start

A newline in a URL path, sent to Docker. CI caught it: `InvalidContainerId not
raised`, and the recorded request showed the newline. The transport would very
likely have refused it, so this was not an exploit — but it is exactly the class
of "input reached an argument" that this project exists to prevent, and the fix
is one character: `\\Z`, which matches only at absolute end of string.

This same `$` mistake appeared in FIVE other patterns:

    template.WORKSPACE_RE     store._UUID4_RE      allowlist._SLUG_RE
    template.TASK_ID_RE       allowlist._BRANCH_RE

`WORKSPACE_RE` mattered most: its matches become Docker bind mount sources.

CORRECTION OF RECORD — a claim in this docstring that was FALSE
---------------------------------------------------------------
This paragraph previously said the fix was

    "fixed in those files in a separate commit so the change is visible on its own"

**No such commit existed.** The claim was written and pushed without the change
being made — the sixth instance of the pattern that `STATUS.md` §9 records, and
the one HANDOFF.md §0.2 named. It is corrected here, in the commit that actually
closes the anchors, rather than quietly deleted. Measured before that commit,
Python 3.12.16, patterns copied verbatim from the files:

    WORKSPACE_RE clean=True trailing-newline=True
    TASK_ID_RE   clean=True trailing-newline=True
    UUID4_RE     clean=True trailing-newline=True

i.e. every one of the three still accepted a trailing newline at the moment this
paragraph claimed otherwise.

All five now use the explicit end-of-string anchor instead of the dollar sign,
and each is pinned by a test that asserts the REGEX directly — not the function
that wraps it. That distinction is the point: `store.is_valid_task_id()` already
returned False for a trailing newline before the fix, because a `uuid.UUID()`
round-trip happened to raise. A test at that level passed while the regex
underneath was broken.

CORRECTION — THE `volumes` POLARITY "FINDING" WAS MINE, AND IT WAS WRONG
-----------------------------------------------------------------------
I previously left a note here saying docker-py documents `volumes` as
container-path -> {bind: host-path}, i.e. the reverse of what `template.py`
produces, and asked a reviewer to confirm before trusting this module.

THAT NOTE WAS WRONG. docker-py agrees with the template.

Verified by reading the actual source of docker-py 7.2.0, not by memory:

  `docker/utils/utils.py`, `convert_volume_binds`, emits

      f'{k}:{bind}:{mode}'

  where `k` is the dict KEY and `bind` is `v['bind']`. Docker parses
  `host:container:mode` left to right. So the key is the HOST path. Exactly what
  `template.py` does (`{spec.workspace: {"bind": "/workspace", ...}}`).

  `docker/models/containers.py`, `_create_container_args`, confirms the intent
  again: for a dict it passes `[v.get('bind') for v in volumes.values()]` as the
  create-level `Volumes` (container paths), after having handed the same dict to
  `host_config['binds']`. One dict, two derived views: keys are host, `bind`
  values are container.

  docker-py's own docstring for `create_container` says the same in prose:
  "Provide a list of paths to use as mountpoints inside the container with the
  ``volumes`` parameter, and declare mappings from paths on the host in the
  ``host_config`` section", with the example `binds={'/home/user1/':
  {'bind': '/mnt/vol2', 'mode': 'rw'}}`.

I also ran the template's exact payload through real docker-py 7.2.0 and got:

    Binds -> ['/var/lib/pi-harness/workspaces/<uuid>/src:/workspace:rw']

i.e. host on the left, container on the right, read-write. Intended.

WHY THIS MODULE STILL DOES NOT PASS `volumes` THROUGH
-----------------------------------------------------
Not because docker-py is ambiguous — it is not — but because emitting
`HostConfig.Binds` ourselves keeps every field visible in one place, needs no
dependency whose behaviour must be trusted, and gives each mapping exactly one
test. `to_binds()` produces the same string docker-py would.

So the original decision stands; only the JUSTIFICATION changes. Had I left the
false note, a reviewer would have spent time "confirming" something that is
already settled, or worse, "fixed" `template.py` to reverse the dict — which
would mount the container path onto the host path and produce a container with
an empty workspace and no error.

WHY RAW ENGINE API RATHER THAN docker-py
----------------------------------------
docker-py would also work (and its semantics are the same as ours). Emitting the
Engine API JSON directly means every field is visible, each has one test, and
there is no dependency whose behaviour must be trusted. The cost is an explicit
translation function, which is below.

THREAT NOTE
-----------
Attacker controls: repo content, the task string, Pi's output. They do not reach
this module's parameters. What they can do: run arbitrary commands *inside* a
container this module created, within the template's limits. What they cannot do:
reach the Docker socket (not mounted), reach a real provider key (not present),
choose the image, choose a mount, add a capability, or pick a network.

Honest limit, restated from the plan: a socket-proxy filters ENDPOINTS, not
BODIES. A compromised gateway process could POST `/containers/create` itself with
`Privileged: true`. The real control is that the create body is built from
constants in `template.py`, and that this module is the only place that builds
one. Rootless dockerd would make even a gateway compromise survivable; it is not
available (confirmed input), so that residual is documented rather than fixed.
"""

from __future__ import annotations

import http.client
import json
import re
import select
import socket
import struct
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

import template

# ── endpoints: the complete list. There is no generic request(). ──────────

EP_CONTAINERS = "/containers/json"
EP_CREATE = "/containers/create"
EP_START = "/containers/{id}/start"
EP_REMOVE = "/containers/{id}"
EP_WAIT = "/containers/{id}/wait"
EP_IMAGE_INSPECT = "/images/{name}/json"

#: `\Z`, never `$`. `$` accepts a trailing newline, which would let a newline
#: into a request path. See the correction note in the module docstring.
_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}\Z")

_MEM_SUFFIX = {
    "b": 1,
    "k": 1024,
    "m": 1024 ** 2,
    "g": 1024 ** 3,
}


# ── diagnosis: what the refusal ACTUALLY was ──────────────────────────────
#
# WHY THIS EXISTS. `DockerRefused` is raised by FOUR different calls - create,
# start, wait and attach - and `app.py` records `type(exc).__name__` alone. So a
# transcript reading "DockerRefused" cannot distinguish a socket-proxy 403 from a
# daemon 404 from a name collision. That cost a dispatch: the run reached the
# task-container step for the first time and the reason was invisible BY DESIGN.
#
# WHAT IS PRINTED, AND WHAT IS DELIBERATELY NOT. The RESPONSE only. The REQUEST is
# never rendered anywhere: its body carries the per-task token in `Env`, and a
# diagnostic is the one place that would then live forever. The response is the
# half that names the fault.
#
# THE MESSAGE IS UNCHANGED. `DockerRefused.args` still carries the status and the
# method/path and nothing else, because `exit_reason` is built from the type name
# and three existing tests assert no body text can reach it. The diagnostic is a
# SEPARATE attribute, so a caller must CHOOSE to print it.

#: Ceiling on how much of an error RESPONSE is kept. A body can echo an image
#: reference or a host path; 512 bytes names a fault and stops a 100 KB HTML error
#: page from flooding the log.
DIAG_BODY_MAX_BYTES = 512

#: Names whose VALUE must never survive into a diagnostic. Defence in depth: the
#: request is never printed at all and a Docker response is not EXPECTED to carry
#: a credential - but "not expected" is not a control, and this costs no regex.
_REDACT_NAMES = (
    "OPENCODE_API_KEY",
    "provider_key",
    "admin_key",
    "api_key",
    "x-api-key",
    "authorization",
    "token",
    "password",
    "secret",
)

#: Characters skipped between a name and its separator, and characters that end a
#: value. Built with chr() rather than escapes so this file stays greppable and no
#: quoting layer can silently change it.
_SKIP = " " + chr(9) + chr(34) + chr(39)
_STOP = " " + chr(9) + chr(34) + chr(39) + "," + ";" + "}" + chr(10) + chr(13)


def _redact(text: str) -> str:
    """Strip credential-shaped values from a diagnostic string.

    Handles the `KEY=value`, `KEY: value`, quoted and `Bearer xxx` shapes.
    Deliberately blunt: over-redacting a diagnostic costs one dispatch,
    under-redacting costs a credential, so this errs toward redaction.
    """
    out = text
    # THE BEARER PASS RUNS FIRST, and the order is load-bearing. `Authorization:
    # Bearer <token>` would otherwise be caught by the `authorization` name rule,
    # which consumes the single word `Bearer` as the value and leaves the token
    # itself in place - a redaction that LOOKS applied and removed nothing. Found
    # by a guard that pointed the right way, not by reading.
    # BOTH SCHEMES, not just Bearer: a `Basic` value is base64 user:pass and
    # leaked exactly as badly. The first version handled only `bearer ` and a
    # deliberate probe showed `authorization=Basic canary-...` surviving, so the
    # scheme list is data rather than a second copy-pasted loop.
    for scheme in ("bearer ", "basic "):
        i = 0
        while True:
            j = out.lower().find(scheme, i)
            if j < 0:
                break
            start = j + len(scheme)
            k = start
            while k < len(out) and out[k] not in _STOP:
                k += 1
            out = out[:start] + "<redacted>" + out[k:]
            i = j + len(scheme)

    for name in _REDACT_NAMES:
        i = 0
        while True:
            j = out.lower().find(name.lower(), i)
            if j < 0:
                break
            k = j + len(name)
            while k < len(out) and out[k] in _SKIP:
                k += 1
            if k < len(out) and out[k] in "=:":
                k += 1
                while k < len(out) and out[k] in _SKIP:
                    k += 1
                start = k
                while k < len(out) and out[k] not in _STOP:
                    k += 1
                out = out[:start] + "<redacted>" + out[k:]
            i = j + len(name)
    return out


def _diagnostic(status: int, raw: Optional[bytes]) -> str:
    """A bounded, redacted rendering of a Docker error RESPONSE.

    Returns a SINGLE LINE: a newline in a body would let it forge extra log lines,
    which is the run-549 class of message that contradicts its own evidence.
    """
    if not raw:
        return "status=%d body=<empty>" % status
    truncated = len(raw) > DIAG_BODY_MAX_BYTES
    text = raw[:DIAG_BODY_MAX_BYTES].decode("utf-8", "replace")
    text = _redact(text)
    # `%r` RENDERS THE BODY, AND THAT IS LOAD-BEARING: it escapes a newline in a
    # Docker message into the two characters backslash-n, so a body can never forge
    # extra log lines. A `%s` here would let it, which is why the single-line
    # property is asserted by MUTATING the renderer rather than by a replace() that
    # repr had already made redundant - that replace was a check that could not fail.
    suffix = " (truncated)" if truncated else ""
    return "status=%d body=%r%s" % (status, text, suffix)


class DockerError(Exception):
    """Base class. Callers must treat every subclass as fatal."""


class DockerUnavailable(DockerError):
    """The socket-proxy could not be reached, or refused the connection."""


class DockerRefused(DockerError):
    """Docker answered with an error status.

    The message carries the STATUS and our own short reason, never the response
    body: a Docker error body can echo image references, env values and host
    paths.

    `diagnostic` is the bounded, redacted RESPONSE, for a caller that chooses to
    log it. It is an attribute rather than part of the message on purpose: the
    message reaches `exit_reason`, and `exit_reason` must never carry body text.
    Empty by default so a caller (or a test fake) that never set it cannot raise
    AttributeError while handling a refusal.
    """

    diagnostic = ""


class InvalidContainerId(DockerError):
    """Not a 64-hex container id. Refused before any request is made."""


class ForeignContainer(DockerError):
    """`remove()` was given an id that is not one of our task containers."""


# ── translation: template request -> Engine API body ──────────────────────


def parse_mem_bytes(value: Any) -> int:
    """Parse a Docker memory string ('2g', '512m', '1024') into bytes.

    Docker itself accepts suffixes; the Engine API wants an integer. A value we
    cannot parse is a REFUSAL, not zero — a container with no memory limit can
    take the host down.
    """
    if isinstance(value, bool):
        # bool is an int subclass; True would silently become 1 byte.
        raise DockerError("memory limit must be a string or int")
    if isinstance(value, int):
        if value <= 0:
            raise DockerError("memory limit must be positive")
        return value
    if not isinstance(value, str):
        raise DockerError("memory limit must be a string or int")
    text = value.strip().lower()
    if not text:
        raise DockerError("memory limit must not be empty")
    suffix = text[-1]
    if suffix in _MEM_SUFFIX and not suffix.isdigit():
        number, multiplier = text[:-1], _MEM_SUFFIX[suffix]
    else:
        number, multiplier = text, 1
    try:
        amount = float(number)
    except ValueError as exc:
        raise DockerError(f"unparseable memory limit {value!r}") from exc
    total = int(amount * multiplier)
    if total <= 0:
        raise DockerError("memory limit must be positive")
    return total


def to_binds(volumes: Mapping[str, Any]) -> List[str]:
    """Convert the template's `volumes` mapping to explicit bind strings.

    THE READING: the dict KEY is the HOST path and `bind` is the CONTAINER path.

    This is not a guess and it is not this project's private convention — it is
    docker-py's too. `convert_volume_binds` emits `f'{k}:{bind}:{mode}'`, and
    `assert_invariants` validates the keys against WORKSPACE_RE, a host-path
    pattern. Both agree. See the module docstring's correction note.

    Output form is `host:container:mode`, which Docker parses left-to-right with
    no ambiguity about which side is which.
    """
    binds: List[str] = []
    for host_path, spec in volumes.items():
        if not isinstance(spec, Mapping):
            raise DockerError("volume spec must be a mapping")
        container_path = spec.get("bind")
        mode = spec.get("mode", "rw")
        if not isinstance(container_path, str) or not container_path.startswith("/"):
            raise DockerError("volume bind must be an absolute container path")
        if mode not in ("ro", "rw"):
            raise DockerError(f"volume mode must be ro or rw, got {mode!r}")
        # Both sides validated: the host side against the workspace pattern, the
        # container side as absolute. A colon in either would forge the bind
        # string, so it is refused rather than escaped.
        if ":" in host_path or ":" in container_path:
            raise DockerError("bind paths must not contain ':'")
        # Belt and braces, and DELIBERATELY STILL HERE now that WORKSPACE_RE is
        # `\Z`-anchored. The comment that used to sit here claimed WORKSPACE_RE
        # was `\Z`-anchored "after the follow-up fix" while it was still `$` —
        # a false claim in the one function where it was load-bearing.
        #
        # The explicit check stays because it does not depend on the regex being
        # right. The two are independent: the regex pins the shape, this pins the
        # characters, and a future edit to either cannot silently remove both.
        # `test_the_explicit_newline_check_is_independent_of_the_regex` proves
        # independence directly: it replaces WORKSPACE_RE with a permissive
        # pattern and asserts this check STILL refuses a newline. A test that
        # merely passed a newline path would not isolate anything, because the
        # tightened regex rejects it too — both guards raise the same class.
        if "\n" in host_path or "\r" in host_path:
            raise DockerError("bind paths must not contain newlines")
        if not template.WORKSPACE_RE.match(host_path):
            raise DockerError(
                f"host mount must match {template.WORKSPACE_ROOT}/<id>/src"
            )
        binds.append(f"{host_path}:{container_path}:{mode}")
    if not binds:
        raise DockerError("a task container must mount a workspace")
    return binds


def to_engine_request(request: Mapping[str, Any]) -> Dict[str, Any]:
    """Translate a validated template request into an Engine API create body.

    Every field below has one source. If you are reviewing this and see a value
    that could originate from the model rather than from `template.py`, that is
    the bug this file exists to prevent.
    """
    env = request.get("environment") or {}
    body: Dict[str, Any] = {
        "Image": request["image"],
        "Cmd": list(request.get("command") or []),
        "WorkingDir": request.get("working_dir", "/workspace"),
        "User": request.get("user", ""),
        # ── stdio: the RPC channel (F-111) ──────────────────────────────
        # Pi runs with `--mode rpc` and reads JSON commands from STDIN, which
        # the gateway writes over the attach socket. Attach can only deliver
        # them if the CONTAINER was created with stdin open; the attach query
        # string (`stdin=1`) is necessary but NOT sufficient. Docker's default
        # is false, so this omission left stdin on /dev/null: Pi saw EOF,
        # printed nothing and exited, and run 739 looked like a Pi fault.
        #
        # StdinOnce is TRUE (D-71, supersedes D-46's False). MEASURED, with a
        # container created exactly like this one and driven over the real
        # daemon:
        #
        #   StdinOnce=false: close the attach socket -> still ('running')
        #   StdinOnce=true : close the attach socket -> ('exited', 'Exited (0)')
        #
        # Closing the attach socket does NOT deliver stdin EOF unless Docker is
        # told the FIRST stdin client is the ONLY one. That is what StdinOnce
        # means, and with it FALSE the task container NEVER EXITED - so no exit
        # code ever existed and /containers/{id}/wait blocked forever (F-142,
        # F-144).
        #
        # The old objection was "closing after the FIRST command would cut the
        # session off". That conflates COMMANDS with CLIENTS: StdinOnce counts
        # stdin CAPABILITIES, not the JSON records written through one. A single
        # attach holds the channel for the whole session and sends every
        # command; measured, a container needing several reads stayed up until
        # that attach closed.
        #
        # THE INVARIANT THIS ADDS: NOBODY may attach with stdin=0 while the run
        # is live. Any such attach is treated as the one stdin client, so closing
        # a short-lived MONITOR would deliver EOF mid-run and truncate it
        # (measured). The exit status therefore keeps being read from the LIST
        # route, never by opening a second stdin-capable attach.
        #
        # Tty stays false: a TTY would merge stdout and stderr and CRLF-mangle
        # the JSON records pi_rpc parses.
        "OpenStdin": bool(request.get("stdin_open", False)),
        "AttachStdin": bool(request.get("attach_stdin", False)),
        "StdinOnce": True,
        "Tty": False,
        # Engine API wants a list of "K=V", not a mapping.
        "Env": [f"{key}={value}" for key, value in env.items()],
        "Labels": dict(request.get("labels") or {}),
        "HostConfig": {
            "Binds": to_binds(request.get("volumes") or {}),
            "ReadonlyRootfs": bool(request.get("read_only", False)),
            "Tmpfs": dict(request.get("tmpfs") or {}),
            "CapDrop": list(request.get("cap_drop") or []),
            "SecurityOpt": list(request.get("security_opt") or []),
            "Privileged": bool(request.get("privileged", False)),
            "Memory": parse_mem_bytes(request.get("mem_limit")),
            "NanoCpus": int(request.get("nano_cpus") or 0),
            "PidsLimit": int(request.get("pids_limit") or 0),
            "NetworkMode": request.get("network", ""),
            "AutoRemove": bool(request.get("auto_remove", False)),
        },
    }
    return body


def container_name(task_id: str) -> str:
    """Deterministic name, used only for readability in `docker ps`.

    Validated so a caller cannot smuggle a name (and therefore a shell word or a
    path) through it. The label is the authoritative identifier, not the name.
    """
    if not template.TASK_ID_RE.match(task_id):
        raise DockerError("task_id must be a lowercase UUID4")
    return f"pi-task-{task_id}"


# ── transport ─────────────────────────────────────────────────────────────


class UnixSocketTransport:
    """HTTP over a unix socket, which is what docker-socket-proxy exposes.

    Kept tiny and injectable so `TaskDocker` is testable with no Docker, no
    socket, and no privileges.
    """

    def __init__(self, socket_path: str, *, timeout: float = 30.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def request(self, method: str, path: str, body: Optional[bytes]) -> Tuple[int, bytes]:
        conn = http.client.HTTPConnection("localhost", timeout=self.timeout)
        # http.client has no native unix-socket support; override the connect.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
            conn.sock = sock
            headers = {"Content-Type": "application/json"} if body is not None else {}
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
            raise DockerUnavailable(
                f"cannot reach the Docker socket at {self.socket_path}"
            ) from exc
        except OSError as exc:
            raise DockerUnavailable(f"Docker transport error: {type(exc).__name__}") from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass
            conn.close()


#: `Exited (9) 2 minutes ago` -> 9. MEASURED against the real daemon: this is
#: the ONLY place a list response carries an exit code (State is just 'exited').
#: Anchored at the start and strict about the report, so `Up 3 seconds`,
#: `Created`, `Restarting (1) ...` and anything else yield None rather than a
#: number that happens to be in the string.
_EXITED_STATUS_RE = re.compile(r"^Exited \((-?[0-9]{1,3})\)(?: |\Z)")


def parse_exited_status(value: Any) -> Optional[int]:
    """The exit code from a `Status` string, or None when it is not one.

    NO GUESSING. A missing 0 would be indistinguishable from a clean exit, and
    the exit code is the only thing separating "Pi finished" from "Pi crashed
    after settling" - so an unrecognised string is `None`, and the caller is
    told why rather than handed a default.
    """
    if not isinstance(value, str):
        return None
    match = _EXITED_STATUS_RE.match(value)
    if match is None:
        return None
    try:
        return int(match.group(1))
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class ContainerExitStatus:
    """What a container's exit looks like from the ALREADY-ALLOWLISTED list route.

    THREE STATES, and `running=None` is the one that must not be collapsed:

      running=True              the container has not exited yet
      running=False, code=N     it exited, and N is what it exited with
      running=False, code=None  it exited or could not be read, and the reason
                                is in `detail` - NEVER read this as success

    `detail` is a fixed string chosen HERE; it never carries daemon text, so
    nothing from Docker can reach a log or a verdict through it.
    """

    state: str
    running: Optional[bool]
    exit_code: Optional[int]
    detail: str = ""

    @property
    def observed(self) -> bool:
        """Is the exit code actually known? The ONLY safe way to ask."""
        return self.running is False and self.exit_code is not None


@dataclass(frozen=True)
class ContainerRef:
    """One of OUR task containers. Built only from a labelled list response."""

    container_id: str
    task_id: str
    image: str
    name: str
    status: str
    labels: Mapping[str, str]


class TaskDocker:
    """The gateway's only Docker surface.

    Construct with a transport; `UnixSocketTransport` is the real one. Tests pass
    a stub, which is why nothing in this file needs Docker to be exercised.
    """

    def __init__(self, transport: Any) -> None:
        self._transport = transport
        #: Ids seen from `list_tasks()` or returned by `create()`. `remove()` and
        #: `attach()` refuse anything else.
        self._known: set = set()

    # -- low level -------------------------------------------------------
    def _call(self, method: str, path: str, body: Optional[bytes] = None) -> Any:
        """Issue one request and decode JSON.

        The only place a request is made. Every caller passes a path built from
        the EP_* constants and a validated id, never raw input.
        """
        status, raw = self._transport.request(method, path, body)
        if status >= 400:
            # The MESSAGE stays status-and-path only: `exit_reason` is built from
            # the type name and three tests assert no body text can reach it. The
            # bounded, redacted RESPONSE is carried on a separate attribute that a
            # caller must choose to print. See the diagnosis block above.
            refused = DockerRefused(
                f"Docker returned status {status} for {method} {path}"
            )
            refused.diagnostic = _diagnostic(status, raw)
            raise refused
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise DockerRefused("Docker returned unparseable JSON") from exc

    @staticmethod
    def _check_id(container_id: object) -> str:
        if not isinstance(container_id, str) or not _CONTAINER_ID_RE.match(container_id):
            raise InvalidContainerId("container id must be 64 lowercase hex characters")
        return container_id

    # -- create ----------------------------------------------------------
    def create(self, spec: template.TaskSpec) -> str:
        """Create a container from `spec`. Returns its id. Does not start it.

        `build_create_request` and `assert_invariants` both run HERE, so this
        cannot be defeated by a caller that skipped preflight.
        """
        if not isinstance(spec, template.TaskSpec):
            raise DockerError("create() takes a TaskSpec, not a mapping")

        request = template.build_create_request(spec)
        template.assert_invariants(request)

        body = to_engine_request(request)
        name = container_name(spec.task_id)
        query = urllib.parse.urlencode({"name": name})
        result = self._call("POST", f"{EP_CREATE}?{query}", json.dumps(body).encode())

        container_id = (result or {}).get("Id")
        if not isinstance(container_id, str) or not _CONTAINER_ID_RE.match(container_id):
            # Docker returned something we cannot use. Fail rather than return a
            # half-valid id that later calls would reject anyway.
            raise DockerRefused("Docker did not return a usable container id")
        self._known.add(container_id)
        return container_id

    # -- lifecycle -------------------------------------------------------
    def start(self, container_id: str) -> None:
        cid = self._check_id(container_id)
        self._call("POST", EP_START.format(id=cid))

    def wait(self, container_id: str, timeout: float = 300.0) -> int:
        """Block until the container exits; return its exit code.

        `timeout` is Docker's own wait timeout, in seconds. Callers still own
        their own deadline; this bounds the HTTP call, not the task.
        """
        cid = self._check_id(container_id)
        payload = json.dumps({"timeout": timeout}).encode()
        result = self._call("POST", EP_WAIT.format(id=cid), payload)
        code = (result or {}).get("StatusCode")
        if not isinstance(code, int) or isinstance(code, bool):
            # A wait with no exit code means we cannot say how it ended.
            raise DockerRefused("wait returned no exit status")
        return code

    def remove(self, container_id: str) -> None:
        """Remove a container, but only one we listed or created.

        Refusing a foreign id is belt and braces against a caller passing an id
        it read from somewhere other than this client.
        """
        cid = self._check_id(container_id)
        if cid not in self._known:
            raise ForeignContainer("refusing to remove a container this client did not list")
        query = urllib.parse.urlencode({"force": "true"})
        self._call("DELETE", f"{EP_REMOVE.format(id=cid)}?{query}")
        self._known.discard(cid)

    # -- attach ----------------------------------------------------------
    def attach(self, container_id: str, *, socket_path: str) -> "AttachTransport":
        """Open a duplex byte transport to one of OUR containers.

        THE GUARD IS `self._known`, exactly as in `remove()`. Attach is the most
        powerful thing this client can do - full read AND write to a container's
        stdio - so it refuses any id it did not itself create or list. A caller
        cannot aim it at the docker-exec estate by supplying an id it obtained
        some other way.

        `socket_path` is a parameter rather than an attribute so the proxy socket
        is a deployment choice, not something this class guesses. It is NOT
        validated here because it comes from configuration, not from a request;
        the value that could be attacker-influenced (`container_id`) is validated
        below and by the transport.
        """
        cid = self._check_id(container_id)
        if cid not in self._known:
            raise ForeignContainer(
                "refusing to attach to a container this client did not list"
            )
        if not isinstance(socket_path, str) or not socket_path:
            raise DockerError("socket_path is required to attach")
        return AttachTransport(socket_path, cid)

    # -- queries ---------------------------------------------------------
    def list_tasks(self) -> List[ContainerRef]:
        """OUR task containers, and nothing else.

        Filters by the `pi-harness.role=task` label at the Docker level, then
        RE-CHECKS on our side: any container carrying a `managed` label is
        dropped even if Docker returned it. `managed=true` belongs to the
        existing docker-exec estate (F-01/F-02/F-03); acting on one would be
        catastrophic, so the check does not depend on the filter being correct.
        """
        filters = json.dumps({"label": [f"{template.LABEL_ROLE}={template.ROLE_TASK}"]})
        query = urllib.parse.urlencode({"all": "true", "filters": filters})
        rows = self._call("GET", f"{EP_CONTAINERS}?{query}") or []

        refs: List[ContainerRef] = []
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            labels = row.get("Labels") or {}
            if not isinstance(labels, Mapping):
                continue
            # Hard refusal: never surface a container from the managed estate.
            if "managed" in labels:
                continue
            task_id = labels.get(template.LABEL_TASK)
            container_id = row.get("Id")
            if not isinstance(task_id, str) or not template.TASK_ID_RE.match(task_id):
                continue
            if not isinstance(container_id, str) or not _CONTAINER_ID_RE.match(container_id):
                continue
            names = row.get("Names") or []
            refs.append(
                ContainerRef(
                    container_id=container_id,
                    task_id=task_id,
                    image=str(row.get("Image", "")),
                    name=str(names[0]) if names else "",
                    status=str(row.get("Status", "")),
                    labels=dict(labels),
                )
            )

        self._known.update(ref.container_id for ref in refs)
        return refs

    def list_all_containers(self) -> List[Any]:
        """The RAW container list, UNFILTERED - for the read-only audit.

        WHY THIS EXISTS SEPARATELY FROM `list_tasks`. `list_tasks` filters by
        `pi-harness.role=task` at the daemon and then drops anything carrying
        a `managed` label. Both are correct for the SWEEP, and both are blind
        spots for an AUDIT: a container that lost its role label, or one that
        carries `managed`, is invisible to the sweep and would never be
        collected. An audit built on the same filtered view would report a
        clean estate while orphans sat beside it - the F-155 shape, where a
        label described a route that could not observe what it labelled.

        READ ONLY. Same allowlisted route (`GET /containers/json`), same
        `all=true`, no filters. It deletes nothing and never decides a removal.
        """
        query = urllib.parse.urlencode({"all": "true"})
        rows = self._call("GET", f"{EP_CONTAINERS}?{query}") or []
        if not isinstance(rows, (list, tuple)):
            return []
        return [row for row in rows if isinstance(row, Mapping)]

    def exit_status(self, container_id: str) -> "ContainerExitStatus":
        """How did THIS container end? Read from the route ALREADY allowlisted.

        WHY NOT `/containers/{id}/wait`. Because a wait whose exit code is not
        yet available BLOCKS, and a blocking wait on this stack is bounded by the
        PYTHON transport rather than by Docker: measured, a body `timeout` of 3
        or 5 seconds did not return at 3 or 5 seconds (F-142). So `wait` is only
        usable AFTER the exit has happened, and something has to establish that
        without waiting for it. This method is that something.

        WHY NOT `/containers/{id}/json`. It is NOT on the socket-proxy allowlist
        (`proxy/main.go:126-134`). `GET /containers/json` IS - `list_tasks()`
        already uses it - so this needs NO new privilege and NO new endpoint.
        Checking the allowlist before proposing an endpoint is F-142's lesson.

        THE EXIT CODE IS NOT A STRUCTURED FIELD HERE. Measured against the real
        daemon, the only trace of it in a list row is the human string `Status`:

            State='exited'   Status='Exited (9) 2 minutes ago'
            State='running'  Status='Up Less than a second'

        so it is PARSED from that one documented shape, strictly: an
        `Exited (<code>)` prefix that fails to parse yields `None` with a reason,
        never a guessed 0 and never a silent 0.

        `exit_code is None` therefore does NOT mean success. It means NOT
        OBSERVED, and every caller must treat it as such (D-45: never silent).
        """
        cid = self._check_id(container_id)
        filters = json.dumps({"id": [cid]})
        query = urllib.parse.urlencode({"all": "true", "filters": filters})
        rows = self._call("GET", f"{EP_CONTAINERS}?{query}") or []
        if not isinstance(rows, (list, tuple)):
            return ContainerExitStatus(
                state="", running=None, exit_code=None,
                detail="container list was not a list",
            )
        # The filter is a PREFIX match as well as an exact one, so re-check the
        # full Id rather than trusting the daemon's filtering.
        row = None
        for candidate in rows:
            if not isinstance(candidate, Mapping):
                continue
            if candidate.get("Id") == cid:
                row = candidate
                break
        if row is None:
            return ContainerExitStatus(
                state="", running=None, exit_code=None,
                detail="our container was absent from the list response",
            )
        state = row.get("State")
        state = state.strip() if isinstance(state, str) else ""
        if state == "running":
            return ContainerExitStatus(
                state=state, running=True, exit_code=None,
                detail="container is still running",
            )
        if state != "exited":
            return ContainerExitStatus(
                state=state, running=False, exit_code=None,
                detail="state is not 'exited'",
            )
        code = parse_exited_status(row.get("Status"))
        if code is None:
            return ContainerExitStatus(
                state=state, running=False, exit_code=None,
                detail="state is 'exited' but Status was unparseable",
            )
        return ContainerExitStatus(
            state=state, running=False, exit_code=code, detail="exited",
        )

    def image_present(self, image: str) -> bool:
        """Does this image reference exist locally?

        Used by preflight. A missing image must refuse tasks rather than fail at
        create time, where the error would surface after a task was accepted.
        """
        if not image or not isinstance(image, str):
            raise DockerError("image reference is required")
        quoted = urllib.parse.quote(image, safe="")
        try:
            self._call("GET", EP_IMAGE_INSPECT.format(name=quoted))
        except DockerRefused:
            return False
        return True

    def ping(self) -> bool:
        """Is the socket-proxy reachable and answering?

        Deliberately uses the container-list endpoint, because it is the cheapest
        call that proves both "socket works" and "the proxy allows us through".
        """
        try:
            self._call("GET", f"{EP_CONTAINERS}?{urllib.parse.urlencode({'all': 'false'})}")
        except DockerUnavailable:
            return False
        except DockerRefused:
            return False
        return True


# ── attach: the one streaming surface ─────────────────────────────────────
#
# WHY THIS IS HERE AND WHAT IT COSTS
# ----------------------------------
# `pi_rpc.PiRpcSession` needs a byte transport:
#
#     write(data: bytes) -> None
#     read() -> bytes            # b"" means EOF
#
# Nothing else in this module can provide one: every other endpoint returns a
# complete JSON body, and `UnixSocketTransport.request()` ends in
# `response.read()`, which reads to EOF. A live event stream is not a response
# body, so attach is the only way to talk to a container's stdin/stdout.
#
# THE CONTROLS THAT REMAIN, and why each is needed:
#   * `attach()` accepts only a container id this client itself created or
#     listed (`self._known`). Same guard as `remove()`. A caller cannot attach
#     to the docker-exec estate by guessing an id.
#   * the id is validated by `_CONTAINER_ID_RE` (`\Z`-anchored) before it reaches
#     the request line.
#   * the connection is to the socket-proxy's unix socket, not the Docker socket.
#   * nothing is written to the stream by this class: it is a transport, and the
#     only writer is `pi_rpc` sending its own `prompt` command.

#: The attach endpoint. Separate constant so the proxy's allowlist has one name
#: to permit and a reviewer has one line to check.
EP_ATTACH = "/containers/{id}/attach"

#: Attach frame streams. VERIFIED against docker/docker-py
#: `docker/utils/socket.py`: `STDOUT = 1`, `STDERR = 2`, and
#: `next_frame_header` does `struct.unpack('>BxxxL', data)` on 8 bytes.
STREAM_STDOUT = 1
STREAM_STDERR = 2
FRAME_HEADER_SIZE = 8

#: Ceiling on one attach frame. Docker chunks its own output well below
#: this; the cap exists so a corrupt header cannot ask us to buffer 4 GiB.
MAX_FRAME_BYTES = 16 * 1024 * 1024

#: NO API VERSION PREFIX IS SENT, AND THAT IS DELIBERATE (F-107).
#:
#: This used to be ENGINE_API_VERSION = "v1.41", prepended to the attach request
#: line ONLY. Every OTHER endpoint this client calls is unversioned, because the
#: EP_* constants are used verbatim by _call. So attach alone sent
#:
#:     POST /v1.41/containers/<id>/attach
#:
#: while the socket-proxy allowlist is anchored at ^/containers/ and does NO
#: version stripping. Measured against the REAL Go permitted() - a probe test
#: compiled into proxy/, not a Python reimplementation (D-39):
#:
#:     permitted(POST /containers/<64hex>/attach)        = true
#:     permitted(POST /v1.41/containers/<64hex>/attach)  = false
#:
#: So the proxy answered 403 and every task would have died at attach, one layer
#: after the network fix.
#:
#: WHY DROP THE PREFIX RATHER THAN WIDEN THE ALLOWLIST. D-08 makes the narrow
#: endpoint surface the control. Teaching the proxy to accept a version prefix
#: loosens that surface for EVERY endpoint, permanently, to accommodate one
#: client calling differently from the other six. The client should match the
#: proxy, not the reverse. Docker negotiates an unversioned path, and the other
#: six calls prove it on every single task.
#:
#: If a version is ever genuinely needed it must be added to ALL endpoints and to
#: the allowlist TOGETHER, in one reviewed change - never to attach alone.
API_VERSION_PREFIX = ""


def encode_frame(stream: int, data: bytes) -> bytes:
    """Encode one attach frame: 1 byte stream, 3 pad, 4 byte big-endian length.

    Only needed for TESTS and for symmetry with the decoder. Docker frames what
    it SENDS to us; bytes we write go to the container's stdin unframed.
    """
    if stream not in (STREAM_STDOUT, STREAM_STDERR):
        raise DockerError(f"unknown attach stream {stream!r}")
    if not isinstance(data, (bytes, bytearray)):
        raise DockerError("frame payload must be bytes")
    return struct.pack(">BxxxL", stream, len(data)) + bytes(data)


class FrameDecoder:
    """Incremental decoder for the attach multiplexing format.

    WHY INCREMENTAL: TCP and unix sockets do not preserve write boundaries. One
    `recv` can return half a header, a whole frame, or three frames and half of a
    fourth. A decoder that assumed one read == one frame would corrupt the
    stream the first time a payload straddled a boundary.

    THE FORMAT, from docker/docker-py `docker/utils/socket.py`:

        header = struct.unpack('>BxxxL', 8 bytes)   # (stream, length)
        payload = exactly `length` bytes
        stream is 1 (stdout) or 2 (stderr)

    `tty=True` disables framing entirely; that case has no header to parse and
    this class REFUSES it rather than guessing, because parsing raw TTY bytes as
    frames would silently mangle the event stream.
    """

    def __init__(self, *, tty: bool = False) -> None:
        if tty:
            raise DockerError(
                "TTY framing is not supported: the attach stream would be "
                "unframed and indistinguishable from frame data"
            )
        self._buf = bytearray()
        self._need = FRAME_HEADER_SIZE
        self._stream: Optional[int] = None

    def feed(self, chunk: bytes) -> List[Tuple[int, bytes]]:
        """Consume bytes, return every COMPLETE frame now available."""
        if not chunk:
            return []
        self._buf.extend(chunk)
        frames: List[Tuple[int, bytes]] = []
        while True:
            if len(self._buf) < self._need:
                return frames
            if self._stream is None:
                raw = bytes(self._buf[:FRAME_HEADER_SIZE])
                del self._buf[:FRAME_HEADER_SIZE]
                stream, length = struct.unpack(">BxxxL", raw)
                if stream not in (STREAM_STDOUT, STREAM_STDERR):
                    raise DockerError(f"attach frame has unknown stream {stream!r}")
                if length > MAX_FRAME_BYTES:
                    raise DockerError(
                        f"attach frame length {length} exceeds {MAX_FRAME_BYTES}"
                    )
                self._stream = stream
                self._need = length
                if length == 0:
                    # A zero-length frame is legal and carries nothing.
                    frames.append((stream, b""))
                    self._stream = None
                    self._need = FRAME_HEADER_SIZE
            else:
                payload = bytes(self._buf[: self._need])
                del self._buf[: self._need]
                frames.append((self._stream, payload))
                self._stream = None
                self._need = FRAME_HEADER_SIZE

    def pending(self) -> int:
        """Bytes buffered but not yet returned as a complete frame."""
        return len(self._buf)


def attach_request_path(container_id: str, *, api_version: str = API_VERSION_PREFIX) -> str:
    """
    The exact path the attach request line carries.

    ONE DEFINITION, TWO CALLERS: AttachTransport.open() builds its request line
    from this, and ci/test_proxy_allowlist_agreement.py feeds this exact string
    to the REAL Go permitted().

    That single-source property is load-bearing. The first version of that guard
    built the path from EP_ATTACH, which never carried the version prefix - so
    reinstating a prefix left the guard GREEN. The prefix lived in the request
    line, and the guard was not looking at the request line.
    """
    prefix = "" if not api_version else "/" + api_version
    return prefix + EP_ATTACH.format(id=container_id)

class AttachTransport:
    """A byte transport over a hijacked attach socket.

    Satisfies `pi_rpc.PiRpcSession`'s contract exactly:

        write(data) -> None
        read()  -> bytes     # b"" means EOF

    THE HANDSHAKE. Docker's attach is an HTTP request that is answered with
    `101 UPGRADED` (or with `Connection: Upgrade` accepted) and then becomes a
    raw duplex byte stream. Steps, in order, and each one is load-bearing:

      1. connect to the socket-proxy's unix socket
      2. write the request line with `stdin=1&stdout=1&stderr=1&stream=1`.
         `stdin=1` is REQUIRED or the container's stdin is closed and every
         prompt write is lost silently.
      3. write `Connection: Upgrade` and `Upgrade: tcp`. Without these the daemon
         answers with a normal body instead of handing over the socket.
      4. read the response HEADERS ONLY, byte by byte, until the blank line.
         Reading a whole response would block forever, because on success the
         body never ends. The header block can contain `101` OR `200`; Docker
         has shipped both, so the status is parsed but the outcome is decided by
         whether the headers terminated cleanly.
      5. from then on, the socket is raw: nothing already consumed is re-sent.

    WHY THE STATUS LINE IS PARSED BUT NOT TRUSTED FOR THE DECISION: a `101` is
    the normal signal, and a `200` with `Connection: Upgrade` is also accepted by
    the daemon in some versions. Anything else (401, 404, 500) is a refusal and
    raises, because attaching to a container that refused would produce a stream
    that silently ends.

    `read()` BLOCKS until bytes arrive. That is required: `pi_rpc` polls a
    cancellation flag between reads, so an instantaneous empty return would spin,
    and a `read()` that returned a non-empty sentinel for "nothing yet" would
    corrupt the JSON framing.
    """

    def __init__(
        self,
        socket_path: str,
        container_id: str,
        *,
        timeout: Optional[float] = 30.0,
        api_version: str = API_VERSION_PREFIX,
    ) -> None:
        self._socket_path = socket_path
        self._container_id = container_id
        self._timeout = timeout
        self._api_version = api_version
        self._sock: Optional[socket.socket] = None
        self._decoder = FrameDecoder()
        self._pending_stdout = bytearray()
        self._stderr = bytearray()
        #: Exit code, if a caller learns it out of band (`TaskDocker.wait`).
        #: `pi_rpc` reads this attribute when deciding the outcome.
        self.exit_code: Optional[int] = None
        self._eof = False

    # -- lifecycle -------------------------------------------------------
    def open(self) -> "AttachTransport":
        """Connect, upgrade, and leave the socket positioned at the payload."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self._timeout)
        try:
            sock.connect(self._socket_path)
            # THE PATH COMES FROM ONE FUNCTION, so the cross-language guard can
            # assert the REAL string the proxy will see.
            request = (
                f"POST {attach_request_path(self._container_id, api_version=self._api_version)}"
                f"?stdin=1&stdout=1&stderr=1&stream=1 HTTP/1.1\r\n"
                "Host: docker\r\n"
                "Content-Type: application/json\r\n"
                "Connection: Upgrade\r\n"
                "Upgrade: tcp\r\n"
                "\r\n"
            ).encode("ascii")
            sock.sendall(request)
            self._consume_upgrade_response(sock)
        except DockerUnavailable:
            sock.close()
            raise
        except OSError as exc:
            sock.close()
            raise DockerUnavailable(
                f"cannot attach to the Docker socket: {type(exc).__name__}"
            ) from exc
        self._sock = sock
        return self

    @staticmethod
    def _consume_upgrade_response(sock: socket.socket) -> None:
        """Read headers until the blank line. Body is NOT read.

        Byte-at-a-time on purpose: a buffered read would swallow the first bytes
        of the payload and they would be lost, because there is no way to push
        them back into a hijacked socket.
        """
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            try:
                chunk = sock.recv(1)
            except socket.timeout as exc:
                raise DockerUnavailable("attach handshake timed out") from exc
            except OSError as exc:
                raise DockerUnavailable(
                    f"attach handshake failed: {type(exc).__name__}"
                ) from exc
            if not chunk:
                raise DockerUnavailable("attach handshake ended before headers completed")
            buf.extend(chunk)
            if len(buf) > 64 * 1024:
                raise DockerRefused("attach response headers are implausibly large")

        head = bytes(buf).split(b"\r\n\r\n", 1)[0]
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = status_line.split(" ")
        if len(parts) < 2 or not parts[1].isdigit():
            raise DockerRefused("attach response has no parseable status")
        code = int(parts[1])
        if code not in (101, 200):
            # Status only: a Docker error BODY can echo paths and env values.
            raise DockerRefused(f"attach refused with status {code}")

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self) -> "AttachTransport":
        return self.open()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- the transport contract ------------------------------------------
    def write(self, data: bytes) -> None:
        """Send bytes to the container's stdin. UNFRAMED.

        Docker frames what it sends to us; what we send is written straight to
        stdin. Adding a header here would inject 8 junk bytes into Pi's command
        stream, which is the kind of bug that reads as a JSON parse failure ten
        lines away.
        """
        if self._sock is None:
            raise DockerError("attach transport is not open")
        if not isinstance(data, (bytes, bytearray)):
            raise DockerError("transport writes bytes")
        try:
            self._sock.sendall(bytes(data))
        except OSError as exc:
            raise DockerUnavailable(
                f"attach write failed: {type(exc).__name__}"
            ) from exc

    def read(self) -> bytes:
        """Block until at least one byte of STDOUT payload is available.

        Returns b"" only at EOF. STDERR frames are diverted into `stderr_text`
        rather than returned: `pi_rpc` feeds its transport's stdout to the JSON
        parser, and a stderr line mixed into that stream would be a parse error.
        """
        if self._sock is None:
            raise DockerError("attach transport is not open")
        while True:
            if self._pending_stdout:
                out = bytes(self._pending_stdout)
                self._pending_stdout.clear()
                return out
            if self._eof:
                return b""
            try:
                ready, _, _ = select.select([self._sock], [], [], 1.0)
            except (OSError, ValueError) as exc:
                raise DockerUnavailable(
                    f"attach select failed: {type(exc).__name__}"
                ) from exc
            if not ready:
                # No bytes within the poll window. Loop: `pi_rpc` checks its own
                # cancellation and deadline between reads, so returning would be
                # harmless, but blocking one more window keeps the JSON framing
                # whole when a large record arrives slowly.
                continue
            try:
                chunk = self._sock.recv(65536)
            except OSError as exc:
                raise DockerUnavailable(
                    f"attach read failed: {type(exc).__name__}"
                ) from exc
            if not chunk:
                self._eof = True
                return b""
            for stream, payload in self._decoder.feed(chunk):
                if stream == STREAM_STDOUT:
                    self._pending_stdout.extend(payload)
                else:
                    self._stderr.extend(payload)

    # -- orderly shutdown (F-113) ----------------------------------------
    def wait_for_exit(self, timeout: float) -> Optional[int]:
        """Ask Docker for the exit code after stdin EOF, and record it.

        WHY THIS EXISTS. `exit_code` is otherwise only ever set by
        `TaskDocker.wait()`, which the run path never calls - that is why the
        F-111 diagnostic printed `exit_code=None`, a value that could not be
        told apart from "the transport closed first". After F-113 the run ends
        the documented way (stdin closed, Pi exits 0), so the code becomes
        OBSERVABLE instead of inferred.

        It goes through the SAME socket proxy as every other engine call, via
        `_wait_for_exit_call()`, so no new endpoint is reached and no new
        privilege is needed. `/containers/{id}/wait` is already on the proxy
        allowlist because `TaskDocker.wait` uses it.

        A failure here is NOT a task failure: it is logged to stderr and the
        exit code stays None. Reporting a Docker hiccup as the task verdict is
        the class of bug D-45 exists to stop.
        """
        try:
            code = self._wait_for_exit_call(timeout)
        except Exception as exc:  # noqa: BLE001 - never fatal
            self._stderr.extend(
                ("wait for exit failed: " + type(exc).__name__ + "\n").encode()
            )
            return None
        if isinstance(code, int) and not isinstance(code, bool):
            self.exit_code = code
        return self.exit_code

    def _wait_for_exit_call(self, timeout: float) -> Optional[int]:
        """POST /containers/{id}/wait over the SAME socket proxy, return StatusCode.

        The attach socket is closed by the time this runs, so this opens its own
        connection through `UnixSocketTransport` - the one place HTTP over a
        unix socket is implemented. A second copy of that logic here would be a
        second source of truth for the thing F-107b was about.

        The path is built from EP_WAIT and our own validated container id, which
        is what `TaskDocker.wait` already sends, so `/containers/{id}/wait` is
        already on the proxy allowlist and no new endpoint is reached.
        """
        payload = json.dumps({"timeout": int(timeout)}).encode("utf-8")
        transport = UnixSocketTransport(
            self._socket_path,
            timeout=float(timeout) + 5.0,  # HTTP call must outlast Docker wait
        )
        status, raw = transport.request(
            "POST", EP_WAIT.format(id=self._container_id), payload
        )
        if status >= 400:
            raise DockerRefused(f"wait returned status {status}")
        result = json.loads(raw.decode("utf-8") or "{}") if raw else {}
        code = (result or {}).get("StatusCode")
        return code if isinstance(code, int) and not isinstance(code, bool) else None

    # -- observability ---------------------------------------------------
    def stderr_text(self) -> str:
        """Everything read from the stderr stream so far.

        `pi_rpc` keeps its own bounded tail; this is unbounded and is the source
        a `sessions` adapter trims before handing over.
        """
        return self._stderr.decode("utf-8", "replace")
