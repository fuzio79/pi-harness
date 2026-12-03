"""Register per-task proxy tokens with the LLM proxy. SECURITY-CRITICAL.

WHY THIS MODULE EXISTS
----------------------
app.py mints a per-task token and injects it into the task container as
OPENCODE_API_KEY. The process that VALIDATES that token keeps its own store and
learns nothing about it unless somebody tells it. Until this module existed
nobody did: _mint_proxy_token returned a random value, the task presented it,
and tokens.verify answered 401 to every request. STATUS.md recorded the design
as gateway-pushes-on-mint and the push was never written. That is two sources
of truth, this project most expensive bug class.

WHAT IT GUARANTEES
------------------
1. The credential it holds is the proxy ADMIN key, read from a FILE (D-19): a
   0444 file passes, a world-WRITABLE one is refused.
2. The token it sends is never logged, never returned, and never placed in an
   exception message. A failure names a STATUS CODE or a variable, never a value.
3. It FAILS CLOSED. A non-201 answer raises, so the caller must not start a
   task whose token the proxy will reject. A task that starts and then 401s
   burns a container and reports a Pi failure for what is really a wiring fault.

WHAT IT DOES NOT GUARANTEE
--------------------------
It cannot prove the proxy stored the token for the RIGHT task. It can only
observe that the proxy answered 201 to a body naming this task_id and this
token. The proxy owns the store; this module is a courier.

WHY THE ADMIN KEY IS NOT THE PROVIDER KEY
-----------------------------------------
compose.yaml keeps provider_key and admin_key in ONE volume, pi-harness-llmkeys,
mounted only into pi-llm-proxy. Mounting that volume into the gateway to reach
the admin key would also hand the gateway the REAL PROVIDER KEY, which H3
forbids. The admin key therefore has to arrive by its own path. See
DECISIONS.md D-34 for the delivery split.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Mapping, Optional, Tuple

#: Generous for a JSON POST between two containers on one bridge network, and
#: short enough that a wedged proxy cannot hold a task slot open.
DEFAULT_TIMEOUT_S = 10.0

#: The request is two short strings. Anything larger means the caller passed
#: something it should not have, so it is refused before it leaves the process.
MAX_BODY_BYTES = 4096

#: Mirrors llmproxy/__main__.py _WORLD_WRITABLE_MASK. Only the WORLD-WRITE bit
#: is refused: 0444 is the normal docker cp result and must pass (D-19).
WORLD_WRITABLE_MASK = 0o002


class RegistrarError(Exception):
    """The token was not registered. Callers must treat this as fatal."""


def read_admin_key_file(path: str, env_name: str) -> str:
    """Read the proxy admin key from a file, refusing anything unsafe.

    Only TRAILING newlines are stripped. A key containing an EMBEDDED newline is
    refused rather than truncated, because a truncated credential fails at the
    proxy with a 401 that looks like a wrong key.
    """
    if not isinstance(path, str) or not path:
        raise RegistrarError(env_name + " is empty")
    try:
        st = os.stat(path)
    except OSError as exc:
        raise RegistrarError(
            env_name + " points at a file that cannot be read: " + str(exc.strerror)
        ) from None

    mode = st.st_mode & 0o777
    if mode & WORLD_WRITABLE_MASK:
        raise RegistrarError(
            env_name
            + " points at a world-writable file (mode "
            + format(mode, "o")
            + "); refusing a credential something else can rewrite"
        )

    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise RegistrarError(
            env_name + " points at a file that cannot be read: " + str(exc.strerror)
        ) from None

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise RegistrarError(
            env_name + " points at a file that is not valid UTF-8"
        ) from None

    if "\n" in text.rstrip("\r\n") or "\r" in text.rstrip("\r\n"):
        raise RegistrarError(
            env_name + " contains an embedded newline; refusing to truncate a credential"
        )

    value = text.rstrip("\r\n")
    if not value.strip():
        raise RegistrarError(
            env_name + " points at an empty or whitespace-only file"
        )
    return value

def build_register_body(token: str, task_id: str) -> bytes:
    """The exact JSON body POST /v1/tokens expects.

    Separated from the transport so a test can assert the SHAPE without a
    socket. Field names come from llmproxy/app.py register_token: "token" and
    "task_id", both required, both must be non-empty strings.
    """
    if not isinstance(token, str) or not token:
        raise RegistrarError("token must be a non-empty string")
    if not isinstance(task_id, str) or not task_id:
        raise RegistrarError("task_id must be a non-empty string")
    body = json.dumps({"token": token, "task_id": task_id}).encode("utf-8")
    if len(body) > MAX_BODY_BYTES:
        raise RegistrarError("registration body is unexpectedly large")
    return body


class LlmProxyRegistrar:
    """POSTs a minted token to the proxy. Injected, so tests use a fake."""

    def __init__(
        self,
        *,
        base_url: str,
        admin_key: str,
        timeout: float = DEFAULT_TIMEOUT_S,
        opener=None,
    ) -> None:
        if not isinstance(base_url, str) or not base_url:
            raise RegistrarError("base_url is required")
        if not isinstance(admin_key, str) or not admin_key:
            # Never echo it. Naming the parameter is the operator diagnostic.
            raise RegistrarError("an admin key is required to register tokens")
        self._base_url = base_url.rstrip("/")
        self._admin_key = admin_key
        self._timeout = timeout
        self._opener = opener if opener is not None else urllib.request.urlopen

    def __repr__(self) -> str:
        # A repr is a log line. No key, ever.
        return "LlmProxyRegistrar(base_url=" + self._base_url + ", admin_key=<redacted>)"

    def register(self, token: str, task_id: str) -> int:
        """Register `token` for `task_id`. Returns the proxy status (201).

        Raises RegistrarError on anything that is not 201, including a body the
        proxy refused. The message carries a STATUS CODE or a refusal REASON from
        a fixed set - never the token, never the admin key, never a raw body.
        """
        body = build_register_body(token, task_id)
        request = urllib.request.Request(
            self._base_url + "/v1/tokens",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                # The proxy compares this in constant time and never echoes it.
                "x-admin-key": self._admin_key,
            },
        )
        try:
            with self._opener(request, timeout=self._timeout) as response:
                status_code = int(getattr(response, "status", 0) or 0)
        except urllib.error.HTTPError as exc:
            # A refusal. The CODE is the diagnostic; the body is discarded
            # because it is produced by another process and echoed unread.
            raise RegistrarError(
                "the proxy refused the token (HTTP " + str(exc.code) + ")"
            ) from None
        except (urllib.error.URLError, OSError) as exc:
            raise RegistrarError(
                "the proxy could not be reached: " + type(exc).__name__
            ) from None

        if status_code != 201:
            raise RegistrarError(
                "the proxy did not confirm registration (HTTP "
                + str(status_code)
                + ")"
            )
        return status_code
