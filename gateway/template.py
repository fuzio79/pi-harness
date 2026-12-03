"""
The container-create template. SECURITY-CRITICAL — needs review by a human or a
different model; the author shares a model family with the runtime model.

WHAT THIS FILE GUARANTEES
-------------------------
Every Docker field is a module constant. The functions below accept only
server-generated values:

    task_id      UUID4 minted by the gateway
    workspace    absolute host path built by the gateway under WORKSPACE_ROOT
    mode         the enum "inspect" | "edit"
    token        a per-task proxy token minted by the gateway

There is deliberately **no code path** by which model-controlled text (the task
string, a repo id, Pi's output) can reach a Docker argument, a mount, a label, a
capability, a network, or a path. That is why callers cannot pass a "kwargs"
dict: the parameter list is closed.

WHAT IT DOES NOT GUARANTEE
--------------------------
This is not a sandbox against a kernel or container-escape bug. It is a
defence-in-depth bundle around an agent that has a shell tool. The layers are:
non-root user, all capabilities dropped, no-new-privileges, read-only root FS,
tmpfs scratch, resource limits, an internal-only network, no Docker socket, no
`managed` label, and no real provider credential.

See DECISIONS.md D-07 (template), D-04 (inspect = two layers), D-19 (proxy
provider), D-05 (adversarial-repo hardening).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Mapping

# ── constants: none of these come from input ───────────────────────────────

Mode = Literal["inspect", "edit"]

# Label keys this project owns. NEITHER is `managed`: the existing docker-exec
# service acts on `managed=true`, so a task container must never carry it.
LABEL_TASK = "pi-harness.task-id"
LABEL_ROLE = "pi-harness.role"
ROLE_TASK = "task"

#: The only tools Pi may use, per mode. `grep`/`find`/`ls` are off by default in
#: Pi, so they are listed explicitly.
TOOLS_BY_MODE: Dict[str, str] = {
    "inspect": "read,grep,find,ls",
    "edit": "read,bash,edit,write,grep,find,ls",
}

#: Resource ceilings. Conservative on purpose: a coding task does not need more,
#: and a runaway agent must hit a wall rather than the host.
#:
#: pids_limit is 512 rather than 256 because Node itself is comfortable at 256
#: but a task that shells out to a build/test step spawns a process tree, and
#: hitting the limit produces a confusing "resource temporarily unavailable"
#: rather than a clear failure. 512 is still far below a fork-bomb's needs.
DEFAULTS = {
    "mem_limit": "2g",
    "nano_cpus": 2_000_000_000,   # 2 vCPU
    "pids_limit": 512,
    "tmpfs_size": "256m",
}

#: Non-root UID/GID baked into the task image. Asserted, not assumed.
TASK_UID = 1000
TASK_GID = 1000

#: Host root that every workspace must live under. The gateway builds paths from
#: this constant plus a task id; the regex below rejects anything else.
WORKSPACE_ROOT = "/var/lib/pi-harness/workspaces"

#: The DEFAULT task network name. It is a default, NOT the truth: the deployed
#: network name is supplied by configuration (PI_HARNESS_TASK_NETWORK), because
#: compose may scope it per project - the e2e job derives `pi-harness-e2e-<sha>_tasks`
#: from compose.yaml. Hardcoding it here is what made run 683 fail with
#: `failed to set up container networking: network pi-harness_tasks not found`.
DEFAULT_TASK_NETWORK = "pi-harness_tasks"

#: The ONE model id this harness may send upstream. F-139.
#:
#: WHY THIS IS A CONSTANT AND NOT A LITERAL. The id was written out in four
#: places (this default, `app.py` task metadata, `task/models.json` and
#: `task/settings.json`) and NOTHING asserted they agreed. The provider rejected
#: every task with `400 unsupported_model` while all four agreed on a spelling it
#: does not serve, so the defect was invisible to every guard and to the task log.
#:
#: MEASURED, not assumed: `GET {PI_LLM_UPSTREAM_BASE}/v1/models` on
#: https://api.commandcode.ai/provider lists 97 ids. Seven contain "deepseek";
#: only ONE is DeepSeek v4.1 Flash:
#:
#:     deepseek/deepseek-v4-flash              v4,   not v4.1
#:     deepseek/deepseek-v4-flash-fast         v4,   not v4.1
#:     deepseek/deepseek-v4-flash-vision-exp   v4,   not v4.1
#:     deepseek/deepseek-v4-pro                pro,  not flash
#:     deepseek/deepseek-v4.1-flash            <- THIS ONE
#:     deepseek/deepseek-v4.1-flash-fast       a speed tier of it
#:     deepseek/deepseek-v4.1-flash-ultrafast  a speed tier of it
#:
#: The provider is NAMESPACED (`deepseek/...`). The un-namespaced spelling the
#: repo used is a 400, not a fallback.
MODEL_ID = "deepseek/deepseek-v4.1-flash"

#: What a model id may contain. This value reaches a Docker ARGUMENT (Pi's own
#: `--model`), so it is validated even though it is a constant: a typo must be a
#: refusal at import, not a task that dies 49 seconds later behind a bare 502.
#: Permits the provider's `vendor/name` namespacing and the `:tag` suffix form.
MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}(:[A-Za-z0-9._-]{1,32})?\Z")

#: What a network name may contain. This value reaches a Docker ARGUMENT
#: (`HostConfig.NetworkMode`), so it is validated even though it comes from
#: configuration rather than from the model - a bad value must be a refusal at
#: startup, not a surprising container at create time. Docker's own rules: a name
#: is a non-empty run of word characters, dots, and hyphens.
#:
#: Anchored with \Z, never `$`: `$` accepts a trailing newline, which is the
#: run-439 defect class in this file's own history.
NETWORK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")

#: Workspace paths are constructed by the gateway, then validated here. The
#: pattern is anchored and forbids `..`, which makes a traversal attempt a hard
#: error rather than a silent escape.
#:
#: `\Z`, NEVER `$`. In Python, `$` matches at end of string **or just before a
#: trailing newline**. Before the fix, these two patterns accepted
#:
#:     /var/lib/pi-harness/workspaces/11111111-2222-4333-8444-555555555555/src\n
#:     <- trailing newline accepted by a dollar anchor, refused now
#:
#: and that string then became a Docker bind source in
#: `docker_client.to_binds()`. `\Z` matches only at absolute end of string.
#:
#: Measured on Python 3.12.16 before the fix:
#:
#:     WORKSPACE_RE clean=True trailing-newline=True
#:     TASK_ID_RE   clean=True trailing-newline=True
#:
#: The same defect class as failed run 439 in `docker_client._CONTAINER_ID_RE`.
#: Pinned by `test_docker_client.RegexAnchorTests`.
WORKSPACE_RE = re.compile(r"^/var/lib/pi-harness/workspaces/[A-Za-z0-9-]{1,64}/src\Z")
TASK_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


@dataclass(frozen=True)
class TaskSpec:
    """Everything the template needs, all of it server-generated."""

    task_id: str
    image: str                 # by tag or digest, from config
    workspace: str             # host path, validated below
    mode: Mode
    proxy_token: str           # short-lived, task-scoped; never a provider key
    #: Supplied from CONFIG at the call site. The default exists so a hand-built
    #: TaskSpec in a test still works, NOT so production can rely on it.
    network: str = DEFAULT_TASK_NETWORK
    proxy_url: str = "http://pi-llm-proxy:8096/v1"
    model: str = MODEL_ID


class TemplateError(ValueError):
    """Raised when a precondition fails. Callers must treat this as fatal."""


def _validate(spec: TaskSpec) -> None:
    """Fail closed. Any failure here means no container is created."""
    if not TASK_ID_RE.match(spec.task_id):
        raise TemplateError("task_id must be a lowercase UUID4")
    if not WORKSPACE_RE.match(spec.workspace):
        raise TemplateError(
            f"workspace must match {WORKSPACE_ROOT}/<id>/src (checked before any Docker call)"
        )
    if not mode_ok(spec.mode):
        raise TemplateError(f"mode must be one of {sorted(TOOLS_BY_MODE)}")
    if not spec.proxy_token or len(spec.proxy_token) < 16:
        raise TemplateError("proxy_token must be present and non-trivial")
    if not isinstance(spec.network, str) or not NETWORK_NAME_RE.match(spec.network):
        # Reaches HostConfig.NetworkMode. A name with a slash, a space or a newline
        # is a refusal here rather than a container that fails to start later.
        raise TemplateError("network must be a valid Docker network name")
    if not spec.image:
        raise TemplateError("image reference is required")
    if ":latest" in spec.image or spec.image.endswith("/latest"):
        raise TemplateError("refusing a :latest image reference")
    if not isinstance(spec.model, str) or not MODEL_ID_RE.match(spec.model):
        # Reaches Pi's `--model` argv. A refusal here is a config typo caught at
        # create time; without it the typo becomes a provider 400 that the proxy
        # suppresses, i.e. a bare "502 upstream rejected the request" (F-139).
        raise TemplateError("model id must be a valid provider model id")


def mode_ok(mode: str) -> bool:
    return mode in TOOLS_BY_MODE


def pi_command(spec: TaskSpec) -> List[str]:
    """The argv Pi runs with. Constant except for the mode-derived tool list.

    Hardening flags are passed EXPLICITLY rather than relying on defaults we have
    not verified (FACTS A-1). If a future Pi changes a default, this stays safe.

    NOTE: the image entrypoint stages the baked provider config into the writable
    agent dir before this command runs. Without that step Pi would start with no
    providers, because the root FS is read-only (see task/entrypoint.sh).
    """
    return [
        "pi",
        "--mode", "rpc",
        # Point Pi at OUR provider entry, whose baseUrl is the proxy (D-19).
        # The built-in `opencode-go` cannot be redirected, which is why we do not
        # use it: it would force the real provider key into this container.
        "--provider", "pi-proxy",
        "--model", spec.model,
        # Repo content must not become instructions (D-05).
        "--no-context-files",
        "--no-approve",
        # Nothing from the image or the repo may add tools we did not choose.
        "--no-extensions",
        "--no-mcp",
        "--no-skills",
        "--no-prompt-templates",
        "--no-themes",
        # Tool allowlist per mode. Pi's own restriction is NOT a sandbox; the
        # read-only workspace mount in inspect mode is the independent second
        # layer (D-04).
        "--tools", TOOLS_BY_MODE[spec.mode],
        # No session files: the root FS is read-only and HOME is a tmpfs, so a
        # persistent session would fail unpredictably. Each container serves
        # exactly one task.
        "--no-session",
    ]


def build_create_request(spec: TaskSpec) -> Dict[str, Any]:
    """Return a docker-py `containers.create(**kwargs)` payload.

    Every value is either a constant or derived from a validated server-generated
    field. Reviewers: if you see a value here that could originate from the model,
    that is a bug — see the module docstring.
    """
    _validate(spec)

    read_only_workspace = spec.mode == "inspect"

    environment = {
        # The ONLY credential in this container: a per-task token for our proxy.
        # Pi reads OPENCODE_API_KEY for the opencode-family provider; see
        # models.json in the task image (apiKey: "$OPENCODE_API_KEY").
        "OPENCODE_API_KEY": spec.proxy_token,
        # Keep startup work off the network. UNVERIFIED whether this leaves
        # inference traffic alone (FACTS A-5) — isolation comes from the network
        # design, not from this flag. Tested in Phase C before being relied on.
        "PI_OFFLINE": "1",
        "PI_TELEMETRY": "0",
        # HOME and the agent config dir must be writable; the root FS is not.
        # task/entrypoint.sh stages the baked provider config into this dir.
        "HOME": "/tmp/home",
        "PI_CODING_AGENT_DIR": "/tmp/home/.pi/agent",
    }

    return {
        "image": spec.image,
        "command": pi_command(spec),
        "name": f"pi-task-{spec.task_id}",
        "working_dir": "/workspace",
        # ── stdio ────────────────────────────────────────────────────────
        # Pi runs with --mode rpc: it reads JSON commands from STDIN. The
        # gateway writes those commands over an attach socket, but attach can
        # only DELIVER them if the container was created with its stdin open.
        #
        # THIS IS F-111. Without it Docker leaves stdin on /dev/null, so Pi saw
        # immediate EOF, emitted nothing on stdout and exited in ~50ms. The
        # gateway then attached successfully (the attach is accepted) and read
        # zero bytes, which looks exactly like a Pi fault: run 739 measured
        # event_count=0 disposition=None with a healthy entrypoint line.
        # Every middle layer was green while the prompt was never delivered.
        "stdin_open": True,
        "attach_stdin": True,
        # ── identity ──────────────────────────────────────────────────────
        "user": f"{TASK_UID}:{TASK_GID}",
        "environment": environment,
        "labels": {LABEL_TASK: spec.task_id, LABEL_ROLE: ROLE_TASK},
        # ── filesystem ────────────────────────────────────────────────────
        "volumes": {
            spec.workspace: {
                "bind": "/workspace",
                "mode": "ro" if read_only_workspace else "rw",
            }
        },
        "read_only": True,
        "tmpfs": {
            "/tmp": f"rw,noexec,nosuid,size={DEFAULTS['tmpfs_size']}",
            "/var/tmp": f"rw,noexec,nosuid,size={DEFAULTS['tmpfs_size']}",
        },
        # ── privilege ─────────────────────────────────────────────────────
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "privileged": False,
        # ── resources ─────────────────────────────────────────────────────
        "mem_limit": DEFAULTS["mem_limit"],
        "nano_cpus": DEFAULTS["nano_cpus"],
        "pids_limit": DEFAULTS["pids_limit"],
        # ── network ───────────────────────────────────────────────────────
        # An internal network whose only reachable peer is the proxy. No route
        # to the internet, to the host, or to the application network.
        "network": spec.network,
        # ── lifecycle ─────────────────────────────────────────────────────
        # Removed when it exits; the reconciler also sweeps by label in case a
        # crash leaves one behind.
        "auto_remove": True,
    }


# ── invariants: asserted at startup and in tests, not trusted ──────────────

REQUIRED_INVARIANTS = {
    "privileged": False,
    "read_only": True,
    "cap_drop": ["ALL"],
    "security_opt": ["no-new-privileges:true"],
}

#: Env var names that must never appear in a task container. A real provider key
#: or a Git credential reaching here is the exact failure this project exists to
#: prevent.
FORBIDDEN_ENV = (
    "OPENROUTER_API_KEY",
    "GROK_API_KEY",
    "GIT_TOKEN",
    "GITEA_TOKEN",
    "DOCKER_EXEC_API_KEY",
)

#: Pi flags that must always be present. Removing one weakens the agent's
#: exposure to untrusted repo content.
REQUIRED_FLAGS = (
    "--no-context-files",
    "--no-approve",
    "--no-extensions",
    "--no-mcp",
    "--no-skills",
    "--no-prompt-templates",
    "--no-themes",
    "--no-session",
)


def assert_invariants(request: Mapping[str, Any]) -> None:
    """Raise if a built request violates an invariant.

    This exists because a future edit could quietly weaken the template. It is
    cheap, it runs in preflight and in the test suite, and it fails loudly.
    """
    # The RPC channel is stdin. A container created without it is unreachable
    # no matter how correct every other field is, and the failure is silent
    # (F-111, run 739) - so it is an invariant, not a default.
    if request.get("stdin_open") is not True:
        raise TemplateError("invariant: stdin must be open; Pi's RPC reads commands from it")
    if request.get("attach_stdin") is not True:
        raise TemplateError("invariant: attach_stdin must be set or attach cannot write")

    for key, expected in REQUIRED_INVARIANTS.items():
        actual = request.get(key)
        if actual != expected:
            raise TemplateError(f"invariant {key}: expected {expected!r}, got {actual!r}")

    user = str(request.get("user", ""))
    if not user or user.split(":")[0] in ("0", "root"):
        raise TemplateError("invariant: container must not run as root")

    labels = request.get("labels") or {}
    if "managed" in labels:
        raise TemplateError("invariant: task containers must never carry a 'managed' label")
    if labels.get(LABEL_ROLE) != ROLE_TASK:
        raise TemplateError("invariant: role label missing")

    volumes = request.get("volumes") or {}
    for host_path in volumes:
        if "docker.sock" in host_path:
            raise TemplateError("invariant: the Docker socket must never be mounted")
        if not WORKSPACE_RE.match(host_path):
            raise TemplateError(f"invariant: unexpected host mount {host_path!r}")

    env = request.get("environment") or {}
    for forbidden in FORBIDDEN_ENV:
        if forbidden in env:
            raise TemplateError(f"invariant: {forbidden} must never reach a task container")
    if "OPENCODE_API_KEY" not in env:
        raise TemplateError("invariant: the per-task proxy token must be injected")

    # Resource limits must be present. An unlimited container can take the host
    # down, which would take every other service with it.
    for limit in ("mem_limit", "nano_cpus", "pids_limit"):
        if not request.get(limit):
            raise TemplateError(f"invariant: resource limit {limit} is missing")

    cmd = " ".join(request.get("command") or [])
    for flag in REQUIRED_FLAGS:
        if flag not in cmd:
            raise TemplateError(f"invariant: hardening flag {flag} missing")
    if "--provider pi-proxy" not in cmd:
        raise TemplateError("invariant: must use the pi-proxy provider, not a built-in one")
