"""
Production wiring: real collaborators, real entrypoint. SECURITY-CRITICAL.

WHAT THIS FILE IS FOR
---------------------
`app.py` builds routes and a TaskService but takes every collaborator by
injection, so it is provable with fakes and CANNOT START ON ITS OWN. This module
is the other half: it constructs the real objects, reads configuration from the
environment, and exposes an ASGI `app` for uvicorn.

Keeping them separate is what lets tests/test_app.py exercise ordering and
cleanup with no Docker, while this file - which needs a live socket-proxy, a git
binary and a task image - stays thin. Everything here is WIRING; logic found
here belongs in another file.

WHAT IT DOES NOT DO
-------------------
It does not start tasks at import. Building the app must not create containers,
contact Docker, or run git: an import-time side effect turns a config mistake
into a crash loop that is hard to attribute. Docker is first touched when a
request arrives.

It does not decide any security property. The template, the allowlist, the auth
comparison and the workspace path live in their own modules and are CALLED.

REQUIRED CONFIGURATION, AND WHY IT FAILS CLOSED
-----------------------------------------------
    PI_HARNESS_API_KEY        >= 16 chars, or every request gets 503
    PI_HARNESS_IMAGE          immutable task image reference, no :latest
    PI_HARNESS_DOCKER_SOCKET  the socket-PROXY socket, never /var/run/docker.sock
    PI_HARNESS_GIT_TOKEN      optional: only needed for a private repo

A missing key is refused by auth.verify at request time (503), not by a default.
docker_socket has NO default, because defaulting it to the real Docker socket
would quietly hand the gateway the whole daemon - exactly what D-08 prevents.

See DECISIONS.md D-07 (fixed template), D-08 (socket-proxy), D-14 (cold start),
D-15 (bind address).
"""

from __future__ import annotations

import dataclasses
import os
import sys
import time
from typing import Any, Dict, Optional

import app as appmod
import diff as diffmod
import docker_client
import llmproxy_registrar as registrarmod
import preflight as preflightmod
import sessions as sessionsmod
import store
import template
import workspaces as workspacesmod


class RuntimeConfigError(Exception):
    """Configuration is unusable. Refuse to start rather than guess."""


#: Names only. Nothing here is ever logged or returned to a caller.
ENV_API_KEY = "PI_HARNESS_API_KEY"
ENV_IMAGE = "PI_HARNESS_IMAGE"
ENV_DOCKER_SOCKET = "PI_HARNESS_DOCKER_SOCKET"
ENV_GIT_TOKEN = "PI_HARNESS_GIT_TOKEN"
ENV_DB_PATH = "PI_HARNESS_DB_PATH"
ENV_WORKSPACE_ROOT = "PI_HARNESS_WORKSPACE_ROOT"
#: Read by GatewayConfig.from_env; named here so runtime.py can reference it
#: without duplicating the string.
ENV_DEADLINE_S = "PI_HARNESS_TASK_DEADLINE_S"
ENV_BIND_IP = "PI_HARNESS_BIND_IP"
#: PATH to the LLM proxy ADMIN key file. Deliberately NOT a member of the
#: pi-harness-llmkeys volume: that volume also holds the real provider key,
#: and mounting it here would hand the gateway a credential H3 forbids.
ENV_PROXY_ADMIN_KEY_FILE = "PI_LLM_PROXY_ADMIN_KEY_FILE"

#: Task metadata location. Inside a container this is a volume; the default is
#: only sensible for a developer running it by hand.
DEFAULT_DB_PATH = "/var/lib/pi-harness/tasks.db"


def require(env: Dict[str, str], name: str) -> str:
    """Fetch a required setting, refusing a blank value.

    The message names the VARIABLE, never a value: a config error message is a
    log line, and a log line must not carry a credential (hard rule 2).
    """
    value = env.get(name, "")
    if not isinstance(value, str) or not value.strip():
        raise RuntimeConfigError(f"{name} is not set")
    return value.strip()


def build_task_service(
    *,
    env: Optional[Dict[str, str]] = None,
    docker: Any = None,
    preflight: Any = None,
    differ: Any = None,
    sessions: Any = None,
    workspaces: Any = None,
    store_: Any = None,
    registrar: Any = None,
) -> appmod.TaskService:
    """Construct a real TaskService, with every collaborator overridable.

    The overrides exist so this function can be tested WITHOUT Docker: pass a
    fake and the same wiring is exercised. Without them the only way to test the
    wiring would be to have a live daemon, which means it would not be tested.
    """
    source = env if env is not None else dict(os.environ)

    api_key = require(source, ENV_API_KEY)
    image = require(source, ENV_IMAGE)
    socket_path = require(source, ENV_DOCKER_SOCKET)

    # A :latest task image would let the running agent change silently under us.
    # template._validate refuses it too; refusing EARLY names the variable
    # instead of surfacing it at container-create time.
    if ":latest" in image or image.endswith("/latest"):
        raise RuntimeConfigError(
            f"{ENV_IMAGE} must be an immutable reference, not :latest"
        )

    # Build the config through `GatewayConfig.from_env` and then override only
    # the values this function validated. Rebuilding the dataclass by hand (the
    # original form) silently DROPPED `PI_HARNESS_TASK_DEADLINE_S` and pinned
    # `workspace_root` to the template default, so a deployment could set those
    # variables and see them ignored - a config divergence between the modules
    # that read configuration and the one that is actually run.
    #
    # `api_key` and `image` are taken from `require()` above rather than from the
    # dataclass, so the validated (stripped, non-blank) values are the ones used.
    config = appmod.GatewayConfig.from_env(source)

    # The workspace root is NOT free configuration. `template.WORKSPACE_RE` is a
    # hardcoded pattern for `<WORKSPACE_ROOT>/<task-id>/src`, and `_validate()`
    # runs only inside `template.build_create_request()` - i.e. AFTER the
    # workspace has been cloned. A non-default root therefore passes config and
    # passes preflight, then dies at container-create with a TemplateError whose
    # message says the path "must match" a root the operator explicitly set.
    #
    # Refusing here instead names the variable, fails BEFORE any clone, and keeps
    # the regex hardcoded rather than compiled from configuration (a pattern
    # built from a setting is a much worse thing to get wrong than a constant).
    if config.workspace_root != template.WORKSPACE_ROOT:
        raise RuntimeConfigError(
            f"{ENV_WORKSPACE_ROOT} must be {template.WORKSPACE_ROOT!r}: the "
            "workspace path validator in template.py is a fixed pattern, so a "
            "different root would be accepted here and rejected at container "
            "create"
        )

    # dataclasses.replace, NOT a hand-rebuilt constructor. The original form
    # listed four fields and silently DROPPED every field added afterwards - the
    # exact "config divergence" its own comment above blames. It dropped
    # PI_HARNESS_TASK_DEADLINE_S once already; adding proxy_url and
    # proxy_admin_key_file would have been dropped the same way, and the symptom
    # is a registrar with a blank key, which fails at the first task rather than
    # at startup.
    config = dataclasses.replace(config, api_key=api_key, image=image)

    task_docker = docker
    if task_docker is None:
        task_docker = docker_client.TaskDocker(
            docker_client.UnixSocketTransport(socket_path)
        )

    task_store = store_
    if task_store is None:
        task_store = store.TaskStore(source.get(ENV_DB_PATH, DEFAULT_DB_PATH))

    real_preflight = preflight
    if real_preflight is None:
        real_preflight = preflightmod.Preflight(docker=task_docker)

    real_sessions = sessions
    if real_sessions is None:
        real_sessions = sessionsmod.PiSessions(
            socket_path=socket_path, deadline_s=config.deadline_s
        )

    # THE REGISTRAR IS REQUIRED, NOT OPTIONAL, AND IT FAILS AT STARTUP.
    #
    # Before this existed, _mint_proxy_token returned a random value that the
    # proxy had never heard of, so every task 401'd on its first inference and
    # the gateway reported it as a Pi failure. Making the key mandatory here
    # converts that into a refusal to start, which names the VARIABLE.
    #
    # It is overridable so the wiring stays testable without a proxy.
    real_registrar = registrar
    if real_registrar is None:
        if not config.proxy_admin_key_file:
            raise RuntimeConfigError(
                f"{ENV_PROXY_ADMIN_KEY_FILE} is not set: without the proxy admin "
                "key a minted task token is never registered, and every task "
                "fails its first inference with a 401 that looks like a Pi bug"
            )
        admin_key = registrarmod.read_admin_key_file(
            config.proxy_admin_key_file, ENV_PROXY_ADMIN_KEY_FILE
        )
        real_registrar = registrarmod.LlmProxyRegistrar(
            base_url=config.proxy_url, admin_key=admin_key
        )

    service = appmod.TaskService(
        store_=task_store,
        docker=task_docker,
        preflight=real_preflight,
        differ=differ if differ is not None else diffmod.DiffEngine(),
        sessions=real_sessions,
        workspaces=workspaces
        if workspaces is not None
        else workspacesmod.WorkspaceManager(),
        config=config,
        registrar=real_registrar,
    )
    # THE ORPHAN SWEEP RUNS HERE, ON THE REAL CONSTRUCTION PATH (F-114c).
    # Not in main(): a test that builds the app exercises this same call, and a
    # backstop only the CLI reaches is a backstop most paths skip.
    sweep_orphans_at_startup(service)
    # D: MEASURE the sweep, do not trust it. Read-only, after the sweep has
    # run, so the numbers describe the state a sweep left behind.
    audit_sweep_reach(service)
    return service


def build_app(*, env: Optional[Dict[str, str]] = None, **overrides: Any) -> Any:
    """The ASGI app uvicorn serves. Nothing here runs at import.

    The config comes FROM the service rather than being rebuilt, so there is one
    GatewayConfig per process and a mismatch between what the routes enforce and
    what the service uses is not expressible.
    """
    source = env if env is not None else dict(os.environ)
    service = build_task_service(env=source, **overrides)
    return appmod.create_app(
        service=service,
        config=service.config,
        docker=service.docker_for_health(),
    )


def report_denied_workspaces(report: Any, stream: Any = None) -> str:
    """Emit the OPERATOR line for workspaces this process could not remove.

    A SEPARATE FUNCTION so it can be EXERCISED. A static text assertion cannot
    tell a message that is WRITTEN from a message that is PRINTED: a mutant that
    turned the enclosing `if` into `if False:` left every string in place and
    survived. Extracting it makes the emission testable.

    Returns the text, empty when nothing was denied, so a caller can assert on it
    without capturing stderr.
    """
    denied = list(getattr(report, "workspace_denied", []) or [])
    if not denied:
        return ""
    reasons = sorted({reason for _tid, reason in denied})
    text = (
        "pi-harness-gateway: " + str(len(denied))
        + " workspace(s) NOT removed: " + ", ".join(reasons)
        + ". They are owned by another uid (commonly root, from before the"
        " task image ran as 1000). The gateway runs as uid 1000 and cannot"
        " remove them; this needs an OPERATOR command on the host, not a"
        " code fix."
    )
    if stream is None:
        stream = sys.stderr
    print(text, file=stream, flush=True)
    return text


def sweep_orphans_at_startup(service: Any) -> Any:
    """Run the orphan sweep ONCE, blocking, before the gateway serves. F-114c.

    WHY HERE. Reconciler was complete, tested and NEVER CONSTRUCTED - no caller
    anywhere in the tree - so a task container that outlived its dispatch stayed
    forever. Run 781 found one Up 8 hours.

    IT IS NON-FATAL AND IT SAYS SO. A sweep that cannot run (no daemon, a Docker
    refusal, a clock anomaly) must not stop the gateway: refusing to serve would
    turn a resource leak into an outage, and this is only a leak. The failure is
    written to stderr and the gateway continues.

    NOTHING IS DELETED unless the collector says so. The reconciler keeps every
    container whose task row is live; this decides only WHEN it runs.
    """
    import reconcile as reconcilmod

    collector = reconcilmod.Reconciler(
        store_=service._store,
        docker=service._docker,
        workspaces=service._workspaces,
        workspace_root=service.config.workspace_root,
    )
    now = time.time()
    started_at = getattr(service, "startup_epoch", now)
    try:
        report = collector.sweep_at_startup(now=now, started_at=started_at)
    except Exception as exc:  # noqa: BLE001
        # TYPE ONLY: a Docker body can carry a host path, and this is stderr.
        print(
            "pi-harness-gateway: startup sweep SKIPPED: " + type(exc).__name__,
            file=sys.stderr, flush=True,
        )
        return None
    failures = len(report.container_failures) + len(report.workspace_failures)
    print(
        "pi-harness-gateway: startup sweep: removed_containers="
        + str(len(report.removed_containers))
        + " removed_workspaces=" + str(len(report.removed_workspaces))
        + " kept_in_flight=" + str(len(report.kept_in_flight))
        + " stale_rows=" + str(len(report.stale_rows))
        + " failures=" + str(failures)
        + " workspaces_denied=" + str(len(report.workspace_denied))
        + " denied_task_ids="
        + ",".join(tid for tid, _r in report.workspace_denied),
        file=sys.stderr, flush=True,
    )
    report_denied_workspaces(report)
    return report

def audit_sweep_reach(service: Any) -> Any:
    """Report what the orphan sweep can and CANNOT reach. Read-only. D.

    WHY THIS EXISTS. The sweep is correct and its filters are correct, but two
    of those filters are BLIND SPOTS: `list_tasks` drops a container that lost
    its role label, and drops any container carrying `managed`. Nothing
    measured how often that mattered. This logs three counts so the answer is
    evidence rather than an assumption:

      reachable_orphans    the sweep WOULD remove these
      unreachable_orphans  task-image containers the sweep CANNOT see
      in_flight            correctly left alone

    IT DELETES NOTHING, AND IT IS NON-FATAL. A read-only audit that can fail a
    start would turn a monitoring nicety into an outage, so every error is
    reported as a string and the gateway continues. A collection error is
    itself a FINDING and is logged as one, not swallowed.
    """
    import reconcile as reconcilmod

    try:
        auditor = reconcilmod.SweepAuditor(
            store_=service._store,
            docker=service._docker,
            task_image=service.config.image,
        )
        report = auditor.audit()
    except Exception as exc:  # noqa: BLE001
        print(
            "pi-harness-gateway: sweep audit SKIPPED: " + type(exc).__name__,
            file=sys.stderr, flush=True,
        )
        return None
    print(
        "pi-harness-gateway: sweep audit: reachable_orphans="
        + str(len(report.reachable_orphans))
        + " unreachable_orphans=" + str(len(report.unreachable_orphans))
        + " (managed=" + str(len(report.unreachable_managed))
        + " unlabelled=" + str(len(report.unreachable_unlabelled)) + ")"
        + " in_flight=" + str(len(report.in_flight))
        + " failures=" + str(len(report.failures))
        + (" error=" + report.error if report.error else ""),
        file=sys.stderr, flush=True,
    )
    return report

def main() -> None:  # pragma: no cover - needs a live daemon
    """Entrypoint for `python -m runtime`. Binds per D-15, never 0.0.0.0."""
    import uvicorn

    bind_ip = os.environ.get(ENV_BIND_IP, "127.0.0.1")
    uvicorn.run(build_app(), host=bind_ip, port=8095, log_level="info")


if __name__ == "__main__":  # pragma: no cover
    main()
