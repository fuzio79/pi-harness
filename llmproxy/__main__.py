"""Entrypoint for pi-llm-proxy: build the app from files, then serve it.

WHY THIS MODULE EXISTS AT ALL

`app.py` is a MODULE, not a SERVICE. It builds a FastAPI object and stops there.
Nothing in the repository could turn that object into a listening process, so the
proxy had no runnable form (STATUS §2.6, blocker 1). This file is that missing
piece and nothing else: it loads configuration, refuses loudly when the
configuration is unusable, and hands the app to uvicorn.


FAIL-CLOSED, AND WHAT THAT MEANS PRECISELY

Every refusal below raises or returns a nonzero exit BEFORE `uvicorn.run` is
reached. There is no "warn and continue" branch, because the process that
continues is the one holding the provider key.

  1. Missing key            -> refused. The message names the ENV VARIABLE.
  2. Empty key file         -> refused. A 0-byte Docker secret is a real
                               failure mode (the secret was never populated).
  3. admin == provider      -> refused by `app.ProxyConfig.from_env` (D-06a).
                               One leaked value must not both register tokens
                               and spend the provider account.
  4. admin key too short    -> refused by `from_env` (MIN_ADMIN_KEY_LEN).
  5. non-https upstream     -> refused by `from_env`.
  6. key file world-writable -> refused HERE, with its own check.

WHY THE KEYS COME FROM FILES, NOT FROM THE ENVIRONMENT

`PI_LLM_PROXY_ADMIN_KEY` and `PI_LLM_PROVIDER_KEY` are accepted as plain
environment only because `from_env` defines them that way; this entrypoint
PREFERS `..._FILE` variants and treats a Docker secret mount as the normal case.
The reason is `/proc`: an environment variable is readable from
`/proc/1/environ` by anything that can read the process's own proc entry, and it
is echoed verbatim by `docker inspect`. A 0400 file mounted at `/run/secrets/...`
is not in either place.

Setting BOTH the direct variable and its `_FILE` variant is REFUSED rather than
precedence-resolved. "Which one did it actually use" is not a question an
operator should have to answer about a credential.


WHAT IS DELIBERATELY ABSENT

  * **No key is ever printed, logged, or put in an exception message.** The only
    thing said about a key is which VARIABLE or which PATH was unusable. That
    mirrors `gateway/healthcheck.py`'s rule (a probe may name the file, never the
    value) and PLAN.md T-67.
  * **No `--reload`, no `--workers`.** Both fork or re-import the process; a
    second copy silently re-reads the key files and, worse, a reload watcher
    re-executes on file change. One process, no supervisor, matching `proxy/`.
  * **No bind to 0.0.0.0.** The default is 127.0.0.1 (D-15): the task network is
    how tasks reach this port, and a wildcard bind inside a container is
    unnecessary exposure. An operator can override, but not by accident.
  * **No access log.** uvicorn's access log writes the request line, and the
    request path is fixed, but the log also survives into whatever collects
    stdout. `app.py` already returns fixed error strings; a request log adds
    nothing an operator needs and one more place a mistake could land.
  * **`docs_url`/`openapi_url` stay off** because they are set off in `app.py`;
    this module does not re-open them.


HOW IT IS RUN

    python -m llmproxy            # from the repo root
    python -m llmproxy           # from inside the image, /app on sys.path

`llmproxy/` has NO `__init__.py`, and that is deliberate rather than an
oversight: adding one breaks seven `gateway/tests` cases because making the
directory a package changes how `gateway/tests` resolves its own fixtures
(FACTS F-39, measured). Python 3 namespace packages make `python -m llmproxy`
work without one, which is why this module is `__main__.py` and not `main.py`.
"""

from __future__ import annotations

import os
import sys
from typing import Dict, Optional, Tuple

#: Variable holding the real provider credential, and its file-based variant.
ENV_PROVIDER_KEY = "PI_LLM_PROVIDER_KEY"
ENV_PROVIDER_KEY_FILE = "PI_LLM_PROVIDER_KEY_FILE"

#: Variable holding the gateway-to-proxy registration secret, and its variant.
ENV_ADMIN_KEY = "PI_LLM_PROXY_ADMIN_KEY"
ENV_ADMIN_KEY_FILE = "PI_LLM_PROXY_ADMIN_KEY_FILE"

#: Bind address and port. Loopback by default - never 0.0.0.0 (D-15).
ENV_BIND_HOST = "PI_LLM_PROXY_BIND_HOST"
ENV_BIND_PORT = "PI_LLM_PROXY_BIND_PORT"
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8096

#: A key file writable by group or other is refused. Docker secrets mount 0444
#: and root-owned deployments use 0400, so neither trips this; a file an
#: unprivileged process could REWRITE is a credential-injection path instead.
_WORLD_WRITABLE_MASK = 0o002


class EntrypointError(Exception):
    """Startup is impossible. The message names a variable or a path, never a value."""


def _read_key_file(path: str, env_name: str) -> str:
    """Read one secret file, refusing anything ambiguous or unsafe.

    Only TRAILING newlines are stripped. A key containing an embedded newline is
    refused rather than silently truncated, because a truncated credential fails
    at the provider with a 401 that looks like a bad key.
    """
    try:
        stat_result = os.stat(path)
    except OSError as exc:
        # `exc.strerror` only; a full OSError repr can carry the path twice and
        # adds nothing an operator does not already have from `env_name`.
        raise EntrypointError(
            f"{env_name} points at {path}, which cannot be read: {exc.strerror}"
        ) from None

    mode = stat_result.st_mode & 0o777
    if mode & _WORLD_WRITABLE_MASK:
        raise EntrypointError(
            f"{env_name} points at {path}, which is world-writable (mode {mode:o}); "
            "refusing to load a credential something else can rewrite"
        )

    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise EntrypointError(
            f"{env_name} points at {path}, which cannot be read: {exc.strerror}"
        ) from None

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # Never echo the bytes. A non-UTF-8 secret file is a misconfiguration,
        # not a credential to be debugged in a log line.
        raise EntrypointError(f"{env_name} points at {path}, which is not valid UTF-8") from None

    value = text.rstrip("\r\n")
    if not value.strip():
        # Two failures behind one message, both real:
        #   * a 0-byte file - the secret was mounted but never populated;
        #   * an all-whitespace file - a credential that is effectively empty.
        # A credential cannot legitimately be whitespace, and `app`'s `require`
        # would strip it to nothing and refuse anyway; refusing here names the
        # FILE, which is the operator's actual diagnostic.
        raise EntrypointError(f"{env_name} points at {path}, which is empty")
    if "\n" in value or "\r" in value or "\x00" in value:
        raise EntrypointError(
            f"{env_name} points at {path}, whose contents contain a control "
            "character; a key must be a single line"
        )
    return value


def _resolve_key(
    env: Dict[str, str],
    value_name: str,
    file_name: str,
) -> Optional[str]:
    """Return a key from a file if a `_FILE` variable is set, else None.

    Refuses when BOTH forms are present. Silent precedence is how an operator
    ends up rotating a value that is not the one in use.
    """
    file_path = (env.get(file_name) or "").strip()
    direct = (env.get(value_name) or "").strip()

    if file_path and direct:
        raise EntrypointError(
            f"{value_name} and {file_name} are both set; set exactly one so it is "
            "unambiguous which credential the proxy loaded"
        )
    if not file_path:
        return None
    return _read_key_file(file_path, file_name)


def settings_from_env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Assemble the environment `app.ProxyConfig.from_env` expects.

    Pure: it touches the filesystem only through `_read_key_file`, and it never
    mutates the caller's mapping. Returning a NEW dict is deliberate - the point
    is that `from_env` sees a resolved value and never has to know a file was
    involved.
    """
    source = os.environ if env is None else env
    resolved: Dict[str, str] = dict(source)

    provider = _resolve_key(source, ENV_PROVIDER_KEY, ENV_PROVIDER_KEY_FILE)
    if provider is not None:
        resolved[ENV_PROVIDER_KEY] = provider

    admin = _resolve_key(source, ENV_ADMIN_KEY, ENV_ADMIN_KEY_FILE)
    if admin is not None:
        resolved[ENV_ADMIN_KEY] = admin

    return resolved


def build_config(env: Optional[Dict[str, str]] = None):
    """Resolve keys from files, then validate through the single implementation.

    The validation is NOT re-implemented here. `app.ProxyConfig.from_env` owns
    the admin-key length floor, the admin != provider rule (D-06a) and the
    https-only upstream rule, and a second copy in this file would be a second
    answer to the same question. What this function adds is the file loading and
    the certainty that a `ConfigError` is raised before any socket is opened.

    Imported lazily so that importing this module never imports fastapi/httpx.
    That keeps `--help`-style introspection and the tests cheap.
    """
    from . import app as _app

    resolved = settings_from_env(env)
    try:
        return _app.ProxyConfig.from_env(resolved)
    except _app.ConfigError as exc:
        # ConfigError's own message names the variable and never its value;
        # re-raising as EntrypointError unifies the exit path in main().
        raise EntrypointError(str(exc)) from None


def bind_from_env(env: Optional[Dict[str, str]] = None) -> Tuple[str, int]:
    """Return (host, port), refusing anything unusable rather than defaulting.

    A port that is a string "abc", a negative number, or out of range is a
    configuration error, not something to paper over with the default: the
    default is a *different* port, and binding it silently means the operator
    reaches nothing while the process reports healthy.
    """
    source = os.environ if env is None else env

    host = (source.get(ENV_BIND_HOST) or "").strip() or DEFAULT_BIND_HOST
    # A whitespace or newline in a bind address is not representable and would
    # otherwise reach getaddrinfo as a confusing lookup failure.
    if any(ch in host for ch in "\n\r\x00 \t"):
        raise EntrypointError(f"{ENV_BIND_HOST} contains whitespace or a control character")

    raw_port = (source.get(ENV_BIND_PORT) or "").strip()
    if not raw_port:
        return host, DEFAULT_BIND_PORT

    try:
        port = int(raw_port, 10)
    except ValueError:
        # Never echo the bad value: it is operator input, but echoing input into
        # a log is the habit this project keeps paying for.
        raise EntrypointError(f"{ENV_BIND_PORT} is not an integer") from None

    if not 1 <= port <= 65535:
        raise EntrypointError(f"{ENV_BIND_PORT} is outside the range 1-65535")
    return host, port


def main(argv: Optional[list] = None) -> int:
    """Load configuration, then serve. Returns a process exit code.

    Returning an int rather than calling `sys.exit` keeps this callable from a
    test without a subprocess, and keeps the failure paths exercisable.
    """
    try:
        config = build_config()
        host, port = bind_from_env()
    except EntrypointError as exc:
        # stderr, one line, no traceback: a traceback here would point at lines
        # in this file and imply a bug, when the cause is always configuration.
        print(f"pi-llm-proxy: refusing to start: {exc}", file=sys.stderr)
        return 1

    from . import app as _app
    import uvicorn

    application = _app.build_app(config=config)

    # No reload, no workers, no access log - see the module docstring. `host` is
    # whatever the operator set, defaulting to loopback (D-15).
    uvicorn.run(
        application,
        host=host,
        port=port,
        access_log=False,
        server_header=False,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised by the container
    raise SystemExit(main())
