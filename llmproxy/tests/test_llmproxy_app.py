"""Tests for llmproxy/app.py — no network, no real provider, no real key.

FILENAME IS LOAD-BEARING. DO NOT RENAME IT BACK TO test_app.py.

`gateway/tests/test_app.py` already exists. With no `__init__.py` in either
directory, pytest imports test modules by BASENAME, so two files named
`test_app.py` collide:

  import file mismatch:
  imported module 'test_app' has this __file__ attribute:
    /src/gateway/tests/test_app.py
  which is not the same as the test file we want to collect:
    /src/llmproxy/tests/test_app.py

That is an Interrupted collection error for the WHOLE run, not a failure of one
file — it took out the entire suite the first time these two existed together.

MEASURED, not guessed (openwebui-companion, Python 3.12.16):

  * `test_app.py` in both directories, no __init__.py  -> collection ERROR
  * adding llmproxy/tests/__init__.py                  -> collects, but 7 gateway
    tests then fail, because the package import changes how gateway/tests
    resolves its own fixtures. So __init__ is NOT the fix.
  * renaming this file                                 -> 92 passed, full suite
    727 passed (the 7 remaining gateway failures are a pre-existing
    starlette 0.38.6 / httpx 0.27.0 skew in that container, reproduced on a
    pristine clone, and unrelated to llmproxy).

WHAT THIS FILE IS FOR

`tokens.py` is executed (92 cases here). `app.py` was not: it appeared in CI only
as *compiled* and *import-guarded*. Every security-critical decision in the proxy
was therefore reasoned-about and unproven. This file executes them:

  * the admin gate on token registration, including its refusals;
  * the configuration refusals (https-only upstream, admin key length, admin key
    must differ from the provider key);
  * both accepted auth headers, and which one wins;
  * the upstream error body never being forwarded;
  * `/healthz` reporting counts, never key material.

HOW app.py IS LOADED, AND WHY IT MATTERS

`app.py` does `from . import tokens as _tokens` and falls back to
`import tokens`. Loading it by path means `__package__` is empty, so the relative
import raises ImportError and the fallback runs. The fallback only works if a
module named `tokens` is already in `sys.modules`, so this file registers the
already-loaded `llmproxy/tokens.py` under that name BEFORE importing app.py.

VERIFIED by execution, both directions (openwebui-companion): from a neutral cwd
with nothing registered, loading app.py fails `ModuleNotFoundError: No module
named 'tokens'`; with the pre-registration it resolves. So the coupling below is
load-bearing, not decorative.

WHAT IS FAKED

`httpx.AsyncClient` only. `build_app(client=...)` takes the client, so no socket
is opened and the provider key is never sent anywhere. `FakeUpstream` records the
headers it was handed, which is how the tests prove the provider key is
substituted for the task token rather than passed through.
"""

import importlib.util
import pathlib
import sys

import pytest

_HERE = pathlib.Path(__file__).resolve().parent
_TOKENS_PATH = _HERE.parent / "tokens.py"
_APP_PATH = _HERE.parent / "app.py"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# tokens.py first, and ALSO under the bare name "tokens" so app.py's fallback
# import resolves. This is load-bearing — see the module docstring.
tokens = _load("llmproxy_tokens", _TOKENS_PATH)
sys.modules["tokens"] = tokens

app_mod = _load("llmproxy_app", _APP_PATH)

ProxyConfig = app_mod.ProxyConfig
ConfigError = app_mod.ConfigError
build_app = app_mod.build_app
resolve_token = app_mod.resolve_token

from fastapi.testclient import TestClient  # noqa: E402  (after app import, by design)

# A token that satisfies adopt()'s 32-character floor.
GOOD_TOKEN = "A" * 43
PROVIDER_KEY = "provider-key-do-not-leak-0123456789"
ADMIN_KEY = "a" * 32


class FakeResponse:
    def __init__(self, status_code=200, content=b"{}", content_type="application/json"):
        self.status_code = status_code
        self.content = content
        self.headers = {"content-type": content_type}


class FakeUpstream:
    """Records what it was asked, returns a fixed response. Never dials out."""

    def __init__(self, response=None, raises=None):
        self.response = response or FakeResponse()
        self.raises = raises
        self.calls = []

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.raises is not None:
            raise self.raises
        return self.response


def _config(**overrides):
    fields = {
        "upstream_base": "https://api.example.test",
        "provider_key": PROVIDER_KEY,
        "admin_key": ADMIN_KEY,
    }
    fields.update(overrides)
    return ProxyConfig(**fields)


def _client(store=None, upstream=None, config=None):
    store = store if store is not None else tokens.TokenStore()
    upstream = upstream if upstream is not None else FakeUpstream()
    app = build_app(config=config or _config(), store=store, client=upstream)
    return TestClient(app), store, upstream


# ── configuration ───────────────────────────────────────────────────────────


class TestConfigRefusals:
    def test_a_missing_variable_is_refused_by_name(self):
        with pytest.raises(ConfigError) as exc:
            ProxyConfig.from_env({})
        assert "PI_LLM_UPSTREAM_BASE" in str(exc.value)

    def test_a_blank_value_counts_as_missing(self):
        with pytest.raises(ConfigError):
            ProxyConfig.from_env({"PI_LLM_UPSTREAM_BASE": "   "})

    def test_a_non_https_upstream_is_refused(self):
        # The provider key crosses this connection. Plain http would put it on
        # the wire in clear text and defeat the whole service.
        with pytest.raises(ConfigError) as exc:
            ProxyConfig.from_env(
                {
                    "PI_LLM_UPSTREAM_BASE": "http://api.example.test",
                    "PI_LLM_PROVIDER_KEY": PROVIDER_KEY,
                    "PI_LLM_PROXY_ADMIN_KEY": ADMIN_KEY,
                }
            )
        assert "https" in str(exc.value)

    def test_whitespace_in_the_upstream_is_refused(self):
        with pytest.raises(ConfigError):
            ProxyConfig.from_env(
                {
                    "PI_LLM_UPSTREAM_BASE": "https://api.example.test /x",
                    "PI_LLM_PROVIDER_KEY": PROVIDER_KEY,
                    "PI_LLM_PROXY_ADMIN_KEY": ADMIN_KEY,
                }
            )

    def test_a_short_admin_key_is_refused_and_names_the_limit(self):
        with pytest.raises(ConfigError) as exc:
            ProxyConfig.from_env(
                {
                    "PI_LLM_UPSTREAM_BASE": "https://api.example.test",
                    "PI_LLM_PROVIDER_KEY": PROVIDER_KEY,
                    "PI_LLM_PROXY_ADMIN_KEY": "short",
                }
            )
        assert "PI_LLM_PROXY_ADMIN_KEY" in str(exc.value)
        # The refusal must not contain the value it is refusing.
        assert "short" not in str(exc.value)

    def test_the_admin_key_must_differ_from_the_provider_key(self):
        # One leaked value must not both register tokens and spend the account.
        same = "z" * 40
        with pytest.raises(ConfigError):
            ProxyConfig.from_env(
                {
                    "PI_LLM_UPSTREAM_BASE": "https://api.example.test",
                    "PI_LLM_PROVIDER_KEY": same,
                    "PI_LLM_PROXY_ADMIN_KEY": same,
                }
            )

    def test_a_valid_environment_builds_and_strips_the_trailing_slash(self):
        config = ProxyConfig.from_env(
            {
                "PI_LLM_UPSTREAM_BASE": "https://api.example.test/",
                "PI_LLM_PROVIDER_KEY": PROVIDER_KEY,
                "PI_LLM_PROXY_ADMIN_KEY": ADMIN_KEY,
            }
        )
        assert config.upstream_base == "https://api.example.test"

    def test_config_repr_redacts_both_keys(self):
        text = repr(_config())
        assert PROVIDER_KEY not in text
        assert ADMIN_KEY not in text
        assert "redacted" in text


# ── the admin gate ──────────────────────────────────────────────────────────


class TestRegistrationGate:
    def test_no_admin_key_is_401(self):
        client, store, _ = _client()
        resp = client.post("/v1/tokens", json={"token": GOOD_TOKEN, "task_id": "t1"})
        assert resp.status_code == 401
        assert len(store) == 0

    def test_a_wrong_admin_key_is_401(self):
        client, store, _ = _client()
        resp = client.post(
            "/v1/tokens",
            json={"token": GOOD_TOKEN, "task_id": "t1"},
            headers={"x-admin-key": "b" * 32},
        )
        assert resp.status_code == 401
        assert len(store) == 0

    def test_the_refusal_is_a_fixed_string_and_echoes_nothing(self):
        client, _, _ = _client()
        resp = client.post(
            "/v1/tokens",
            json={"token": GOOD_TOKEN, "task_id": "t1"},
            headers={"x-admin-key": "CANARY-WRONG-KEY-CANARY"},
        )
        assert resp.status_code == 401
        assert "CANARY" not in resp.text
        assert GOOD_TOKEN not in resp.text

    def test_a_registered_token_is_adopted_and_the_token_is_not_echoed(self):
        client, store, _ = _client()
        resp = client.post(
            "/v1/tokens",
            json={"token": GOOD_TOKEN, "task_id": "t1"},
            headers={"x-admin-key": ADMIN_KEY},
        )
        assert resp.status_code == 201
        assert len(store) == 1
        # The raw token must never come back in a response body: that is the
        # leak the digest store exists to prevent.
        assert GOOD_TOKEN not in resp.text
        assert resp.json()["task_id"] == "t1"

    def test_a_duplicate_registration_is_409(self):
        client, _, _ = _client()
        headers = {"x-admin-key": ADMIN_KEY}
        body = {"token": GOOD_TOKEN, "task_id": "t1"}
        assert client.post("/v1/tokens", json=body, headers=headers).status_code == 201
        assert client.post("/v1/tokens", json=body, headers=headers).status_code == 409

    def test_a_short_token_is_409_and_the_reason_names_the_limit(self):
        client, store, _ = _client()
        resp = client.post(
            "/v1/tokens",
            json={"token": "changeme", "task_id": "t1"},
            headers={"x-admin-key": ADMIN_KEY},
        )
        assert resp.status_code == 409
        assert len(store) == 0
        assert "32" in resp.text
        assert "changeme" not in resp.text

    def test_a_missing_task_id_is_400(self):
        client, _, _ = _client()
        resp = client.post(
            "/v1/tokens",
            json={"token": GOOD_TOKEN},
            headers={"x-admin-key": ADMIN_KEY},
        )
        assert resp.status_code == 400

    def test_a_non_json_body_is_400(self):
        client, _, _ = _client()
        resp = client.post(
            "/v1/tokens",
            content=b"not json",
            headers={"x-admin-key": ADMIN_KEY, "content-type": "application/json"},
        )
        assert resp.status_code == 400

    def test_an_oversized_body_is_413(self):
        client, _, _ = _client()
        resp = client.post(
            "/v1/tokens",
            content=b"x" * (app_mod.MAX_REGISTER_BYTES + 1),
            headers={"x-admin-key": ADMIN_KEY, "content-type": "application/json"},
        )
        assert resp.status_code == 413

    def test_revocation_is_admin_gated_and_idempotent(self):
        client, store, _ = _client()
        headers = {"x-admin-key": ADMIN_KEY}
        client.post("/v1/tokens", json={"token": GOOD_TOKEN, "task_id": "t1"},
                    headers=headers)
        assert client.delete("/v1/tokens/t1").status_code == 401
        assert client.delete("/v1/tokens/t1", headers=headers).json()["removed"] == 1
        assert client.delete("/v1/tokens/t1", headers=headers).json()["removed"] == 0


# ── header resolution ───────────────────────────────────────────────────────


class _Req:
    """Just enough of a Request for resolve_token, which reads headers only."""

    def __init__(self, headers):
        self.headers = headers


class TestHeaderResolution:
    def test_bearer_is_accepted(self):
        assert resolve_token(_Req({"authorization": "Bearer abc"})) == "abc"

    def test_the_bearer_scheme_is_case_insensitive(self):
        assert resolve_token(_Req({"authorization": "bearer abc"})) == "abc"

    def test_x_api_key_is_accepted(self):
        assert resolve_token(_Req({"x-api-key": "abc"})) == "abc"

    def test_authorization_wins_when_both_are_present(self):
        got = resolve_token(_Req({"authorization": "Bearer abc", "x-api-key": "xyz"}))
        assert got == "abc"

    def test_a_malformed_authorization_falls_through_to_x_api_key(self):
        # Not a token shape, so x-api-key is still considered. This is why the
        # two headers are not simply "first one wins".
        got = resolve_token(_Req({"authorization": "Basic abc", "x-api-key": "xyz"}))
        assert got == "xyz"

    def test_a_bearer_with_three_parts_is_not_a_token(self):
        assert resolve_token(_Req({"authorization": "Bearer a b"})) is None

    def test_no_headers_is_none(self):
        assert resolve_token(_Req({})) is None


# ── the proxied request ─────────────────────────────────────────────────────


class TestProxyPath:
    def _registered(self, client, store):
        store.adopt(GOOD_TOKEN, "t1")

    def test_an_unknown_token_is_401(self):
        client, store, upstream = _client()
        resp = client.post("/v1/chat/completions", json={"model": "m"},
                           headers={"authorization": "Bearer " + "B" * 43})
        assert resp.status_code == 401
        assert upstream.calls == []

    def test_no_token_is_401(self):
        client, _, upstream = _client()
        assert client.post("/v1/chat/completions", json={}).status_code == 401
        assert upstream.calls == []

    def test_a_registered_token_reaches_the_upstream_with_the_provider_key(self):
        client, store, upstream = _client()
        self._registered(client, store)
        resp = client.post("/v1/chat/completions", json={"model": "m"},
                           headers={"authorization": "Bearer " + GOOD_TOKEN})
        assert resp.status_code == 200
        assert len(upstream.calls) == 1
        url, kwargs = upstream.calls[0]
        # The upstream is the configured constant, not anything from the request.
        assert url == "https://api.example.test/v1/chat/completions"
        # The provider key is substituted IN; the task token is never sent on.
        assert kwargs["headers"]["authorization"] == f"Bearer {PROVIDER_KEY}"
        assert GOOD_TOKEN not in str(kwargs)

    def test_the_task_id_is_forwarded_but_not_the_token(self):
        client, store, upstream = _client()
        self._registered(client, store)
        client.post("/v1/chat/completions", json={},
                    headers={"x-api-key": GOOD_TOKEN})
        _, kwargs = upstream.calls[0]
        assert kwargs["headers"]["x-task-id"] == "t1"

    def test_x_api_key_authenticates_the_proxy_request(self):
        client, store, upstream = _client()
        self._registered(client, store)
        resp = client.post("/v1/chat/completions", json={},
                           headers={"x-api-key": GOOD_TOKEN})
        assert resp.status_code == 200
        assert len(upstream.calls) == 1

    def test_the_upstream_error_body_is_not_forwarded(self):
        # A provider 400 routinely quotes the request. Forwarding it would put
        # task content in front of a model or into a log.
        leaky = FakeResponse(400, content=b'{"error":"bad prompt: CANARY"}')
        client, store, _ = _client(upstream=FakeUpstream(response=leaky))
        self._registered(client, store)
        resp = client.post("/v1/chat/completions", json={},
                           headers={"authorization": "Bearer " + GOOD_TOKEN})
        assert resp.status_code == 502
        assert "CANARY" not in resp.text

    def test_a_transport_error_is_502_without_leaking_the_message(self):
        import httpx

        boom = FakeUpstream(raises=httpx.ConnectError("CANARY-HOST-NAME"))
        client, store, _ = _client(upstream=boom)
        self._registered(client, store)
        resp = client.post("/v1/chat/completions", json={},
                           headers={"authorization": "Bearer " + GOOD_TOKEN})
        assert resp.status_code == 502
        assert "CANARY" not in resp.text

    def test_the_success_body_is_passed_through(self):
        upstream = FakeUpstream(response=FakeResponse(200, content=b'{"ok":true}'))
        client, store, _ = _client(upstream=upstream)
        self._registered(client, store)
        resp = client.post("/v1/chat/completions", json={},
                           headers={"authorization": "Bearer " + GOOD_TOKEN})
        assert resp.content == b'{"ok":true}'

    def test_an_expired_token_is_401(self):
        clock = [1000.0]
        store = tokens.TokenStore(clock=lambda: clock[0], ttl_s=10)
        client, _, upstream = _client(store=store)
        store.adopt(GOOD_TOKEN, "t1")
        clock[0] += 11
        resp = client.post("/v1/chat/completions", json={},
                           headers={"authorization": "Bearer " + GOOD_TOKEN})
        assert resp.status_code == 401
        assert upstream.calls == []


# ── surface ─────────────────────────────────────────────────────────────────


class TestSurface:
    def test_healthz_reports_counts_and_no_key_material(self):
        client, store, _ = _client()
        store.adopt(GOOD_TOKEN, "t1")
        resp = client.get("/healthz")
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["live_tokens"] == 1
        # Nothing that could be a credential or a host.
        assert PROVIDER_KEY not in resp.text
        assert ADMIN_KEY not in resp.text
        assert GOOD_TOKEN not in resp.text
        assert "api.example.test" not in resp.text

    def test_docs_and_openapi_are_disabled(self):
        client, _, _ = _client()
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404

    def test_the_exposed_routes_are_the_three_expected(self):
        # THREE, not four. An earlier draft of this name said "four" while the
        # assertion listed three; the name was the lie, not the assertion.
        paths = {r.path for r in build_app(
            config=_config(), store=tokens.TokenStore(), client=FakeUpstream()
        ).routes if getattr(r, "path", "").startswith("/v1")}
        assert paths == {"/v1/tokens", "/v1/tokens/{task_id}", "/v1/chat/completions"}
