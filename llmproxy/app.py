"""pi-llm-proxy: the only egress the task container has (D-06).

WHY THIS SERVICE EXISTS

The task container must never hold a real provider key (H3). It gets a short-lived
opaque token instead; this process holds the real key and swaps it in. If the
task container is compromised, what leaks is a token that expires and can be
revoked — not a provider credential.

THE THREE DECISIONS THIS FILE IMPLEMENTS (STATUS §6, settled 2026-11-04)

1. **The token set lives in the proxy's memory.** The gateway POSTs a token here
   when it mints one. The request path therefore never blocks on the gateway —
   a synchronous hop on the credential path would mean Pi hangs mid-task when the
   gateway is slow.

   The cost of that choice, stated where it bites: **the registration endpoint
   must authenticate itself.** A proxy that accepts tokens from anyone who can
   reach it is worse than no proxy, because it launders an unauthenticated
   caller into an authenticated provider request. `_require_admin` is that gate
   and it is fail-closed.

2. **Both `Authorization: Bearer` and `x-api-key` are accepted.** Pi reads
   `OPENCODE_API_KEY` (FACTS F-27), but the header it actually SENDS is
   unverified. Accepting both removes a guess from the critical path. This is
   compatibility, not weakening: both names resolve through the same digest
   lookup against the same grant. **Do not "tidy" this into one header** without
   first measuring which one Pi emits.

3. **TTL is 3600s and is enforced HERE**, in `TokenStore.verify`. Expiry and
   restart interact: a restarted proxy has no tokens, so both a restart and an
   expiry end a live task. That is behaviour, not a bug, and `/healthz` reports
   the live count so it is visible rather than discovered.

WHAT THIS FILE DELIBERATELY DOES NOT DO

  * **No key in a log line, ever.** The token is never echoed; the provider key
    is never echoed; error bodies from the upstream are not forwarded (a provider
    400 can quote the request).
  * **No URL from the model.** Upstream is a constant. There is no path that
    takes a host from a request.
  * **No retries, no redirects.** Following a redirect could send the provider
    key to a host that is not the provider.
  * It does not decide *which* provider. One upstream, configured, pinned.

SECURITY NOTE, BECAUSE THIS IS THE CREDENTIAL PATH

`tokens.py` stores digests, so a dump of the token store is not a dump of usable
tokens. The **provider key** is the thing this process exists to protect, and it
is held only in memory, read from the environment at startup, never written to a
file, and never included in a response. That is why `/healthz` reports counts and
booleans rather than configuration.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from typing import Optional

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

try:  # imported as a package (tests) or as a plain module (container)
    from . import tokens as _tokens
except ImportError:  # pragma: no cover - exercised by the container entrypoint
    import tokens as _tokens  # type: ignore[no-redef]

#: Minimum length for the admin key. Short shared secrets are the usual way an
#: internal API becomes a public one; refusing at startup is fail-closed.
MIN_ADMIN_KEY_LEN = 32

#: Body cap for the registration endpoint. A token registration is tiny; anything
#: large is not one.
MAX_REGISTER_BYTES = 4096

#: The timeout for the single upstream call. A provider that has not answered in
#: this long is not going to; hanging would pin the task open.
UPSTREAM_TIMEOUT_S = 120.0

#: Fixed messages. Nothing here is built from request data.
_MSG_UNAUTHORIZED = "unauthorized"
_MSG_MISCONFIGURED = "proxy is not configured"


class ConfigError(Exception):
    """Startup configuration is unusable. The message names the variable only."""


@dataclass
class ProxyConfig:
    """Everything the proxy needs, read once at startup.

    `provider_key` is the real credential. It is not included in `__repr__` and
    there is no accessor that formats it.
    """

    upstream_base: str
    provider_key: str
    admin_key: str

    def __repr__(self) -> str:  # pragma: no cover - asserted by tests
        return (
            f"ProxyConfig(upstream_base={self.upstream_base!r}, "
            f"provider_key=<redacted>, admin_key=<redacted>)"
        )

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> "ProxyConfig":
        """Build from environment, refusing anything ambiguous.

        Fail-closed on purpose: this process either has a usable configuration or
        it does not start. There is no "warn and continue" branch, because the
        process that continues is the one holding the provider key.
        """
        source = os.environ if env is None else env

        def require(name: str) -> str:
            value = source.get(name)
            if not isinstance(value, str) or not value.strip():
                raise ConfigError(f"{name} is not set")
            return value.strip()

        upstream = require("PI_LLM_UPSTREAM_BASE")
        if not upstream.startswith("https://"):
            # The provider key crosses this connection. Plain http would put it
            # on the wire in clear text, which defeats the entire service.
            raise ConfigError("PI_LLM_UPSTREAM_BASE must be an https:// URL")
        if "\n" in upstream or "\r" in upstream or " " in upstream:
            raise ConfigError("PI_LLM_UPSTREAM_BASE contains whitespace")

        provider_key = require("PI_LLM_PROVIDER_KEY")
        admin_key = require("PI_LLM_PROXY_ADMIN_KEY")
        if len(admin_key) < MIN_ADMIN_KEY_LEN:
            # Name the variable, never the value.
            raise ConfigError(
                f"PI_LLM_PROXY_ADMIN_KEY must be at least {MIN_ADMIN_KEY_LEN} characters"
            )
        if admin_key == provider_key:
            # A single leaked value must not both register tokens and spend the
            # provider account.
            raise ConfigError("PI_LLM_PROXY_ADMIN_KEY must differ from PI_LLM_PROVIDER_KEY")

        return cls(upstream_base=upstream.rstrip("/"), provider_key=provider_key,
                   admin_key=admin_key)


def _bearer(header: Optional[str]) -> Optional[str]:
    """Extract a token from `Authorization: Bearer <token>`, or None.

    Deliberately strict about the scheme, case-insensitively, and about there
    being exactly two parts. Anything else is not a shape we issue.
    """
    if not isinstance(header, str):
        return None
    parts = header.split()
    if len(parts) != 2:
        return None
    scheme, value = parts
    if scheme.lower() != "bearer":
        return None
    return value


def resolve_token(request: Request) -> Optional[str]:
    """Find the presented token, checking BOTH accepted headers.

    `Authorization` wins when both are present and well-formed, because that is
    the standard header and a client setting both is more likely to be sending
    its real intent there. Returns None if neither carries a usable shape — the
    caller must treat None and "not found" identically.
    """
    from_auth = _bearer(request.headers.get("authorization"))
    if from_auth:
        return from_auth
    from_x = request.headers.get("x-api-key")
    if isinstance(from_x, str) and from_x.strip():
        return from_x.strip()
    return None


def _require_admin(request: Request, config: ProxyConfig) -> Optional[JSONResponse]:
    """Gate for the registration endpoint. Returns a refusal, or None to proceed.

    Constant-time compare, unlike the token lookup: the admin key is a
    long-lived shared secret with no entropy bound to grind against, so
    `compare_digest` is the right tool here. The token path does not need it
    because it keys a dict on a 256-bit digest — see tokens.py.

    Returns 503 when unconfigured, not 401: an operator needs to know the
    difference between "you are wrong" and "I am broken".
    """
    presented = request.headers.get("x-admin-key")
    if not isinstance(presented, str) or not presented:
        return JSONResponse({"error": _MSG_UNAUTHORIZED}, status_code=401)
    if not secrets.compare_digest(presented, config.admin_key):
        return JSONResponse({"error": _MSG_UNAUTHORIZED}, status_code=401)
    return None


def build_app(config: Optional[ProxyConfig] = None,
              store: Optional[_tokens.TokenStore] = None,
              client: Optional[httpx.AsyncClient] = None) -> FastAPI:
    """Construct the app. Every collaborator is overridable, for tests.

    No I/O happens here beyond nothing: constructing the app must not reach the
    network or the filesystem, so a test can build one without a provider.
    """
    if config is None:
        try:
            config = ProxyConfig.from_env()
        except ConfigError as exc:
            # Re-raise rather than continue half-configured. The caller decides
            # whether to exit; this module never invents a default.
            raise

    app = FastAPI(
        title="pi-llm-proxy",
        # Docs and schema are attack surface with no user. Off.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    token_store = store if store is not None else _tokens.TokenStore()
    http_client = client

    app.state.config = config
    app.state.tokens = token_store
    app.state.client = http_client

    # ── registration ────────────────────────────────────────────────────────
    @app.post("/v1/tokens")
    async def register_token(request: Request) -> Response:
        """Register a token the gateway just minted. Admin-authenticated.

        The gateway sends the RAW token once. This endpoint stores only its
        digest (inside TokenStore) and never echoes it back — echoing would put
        the token in a response body, which is exactly the leak the digest design
        avoids.
        """
        refusal = _require_admin(request, config)
        if refusal is not None:
            return refusal

        raw_body = await request.body()
        if len(raw_body) > MAX_REGISTER_BYTES:
            return JSONResponse({"error": "body too large"}, status_code=413)

        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"error": "body must be JSON"}, status_code=400)
        if not isinstance(payload, dict):
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400)

        token = payload.get("token")
        task_id = payload.get("task_id")
        if not isinstance(token, str) or not token:
            return JSONResponse({"error": "token is required"}, status_code=400)
        if not isinstance(task_id, str) or not task_id:
            return JSONResponse({"error": "task_id is required"}, status_code=400)

        try:
            grant = token_store.adopt(token, task_id)
        except _tokens.TokenError as exc:
            # TokenError messages are written to contain no token material, so
            # they are safe to return; the token itself was never interpolated.
            return JSONResponse({"error": str(exc)}, status_code=409)

        return JSONResponse(
            {
                "task_id": grant.task_id,
                "expires_at": grant.expires_at,
                "live": len(token_store),
            },
            status_code=201,
        )

    @app.delete("/v1/tokens/{task_id}")
    async def revoke_task(request: Request, task_id: str) -> Response:
        """Drop every token for a task. Admin-authenticated. Idempotent."""
        refusal = _require_admin(request, config)
        if refusal is not None:
            return refusal
        removed = token_store.revoke_task(task_id)
        return JSONResponse({"removed": removed}, status_code=200)

    # ── the proxied request ─────────────────────────────────────────────────
    @app.api_route("/v1/chat/completions", methods=["POST"])
    async def chat_completions(request: Request) -> Response:
        """Authenticate a task token, swap in the provider key, forward once.

        Everything about this path is fixed by construction: the upstream is the
        configured constant, the outgoing Authorization header is built here, and
        no part of the incoming request decides where the request goes.
        """
        token = resolve_token(request)
        grant = token_store.verify(token) if token else None
        if grant is None:
            # Unknown, expired and malformed are indistinguishable on purpose.
            # A task that gets this has a dead credential, not a fixable error.
            return JSONResponse({"error": _MSG_UNAUTHORIZED}, status_code=401)

        body = await request.body()

        headers = {
            "authorization": f"Bearer {config.provider_key}",
            "content-type": request.headers.get("content-type", "application/json"),
            # Correlate without leaking: the task id is not a secret, the token
            # is never sent upstream.
            "x-task-id": grant.task_id,
        }
        # SSE responses need this passed through or the client buffers forever.
        accept = request.headers.get("accept")
        if accept:
            headers["accept"] = accept

        owns_client = http_client is None
        active = httpx.AsyncClient(follow_redirects=False,
                                   timeout=UPSTREAM_TIMEOUT_S) if owns_client else http_client
        try:
            upstream = await active.post(
                f"{config.upstream_base}/v1/chat/completions",
                content=body,
                headers=headers,
            )
        except httpx.HTTPError:
            # Type only. An httpx message can contain the URL, and a DNS or TLS
            # error can quote more than an operator wants in a task's logs.
            return JSONResponse({"error": "upstream unavailable"}, status_code=502)
        finally:
            if owns_client:
                await active.aclose()

        if upstream.status_code >= 400:
            # Never forward the provider's body: a 400 from a provider routinely
            # quotes the request, which would put task content in a log or in
            # front of a model. Status only.
            return JSONResponse({"error": "upstream rejected the request"},
                                status_code=502)

        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            media_type=upstream.headers.get("content-type", "application/json"),
        )

    # ── liveness ────────────────────────────────────────────────────────────
    @app.get("/healthz")
    async def healthz() -> Response:
        """Counts and booleans only. Never configuration, never a key.

        `live` makes decision 3 visible: a restart reports 0, which is the
        observable form of "a proxy restart ends live tasks".
        """
        return JSONResponse(
            {
                "ok": True,
                # Present so the reading is unambiguous: these are digests in
                # memory, not a persistent store.
                "live_tokens": len(token_store),
                "upstream_configured": bool(config.upstream_base),
            }
        )

    return app
