"""Tests for llmproxy/__main__.py - the fail-closed entrypoint.

FILENAME IS LOAD-BEARING. It is `test_llmproxy_entrypoint.py`, not
`test_main.py`, for the same measured reason `test_llmproxy_app.py` is not
`test_app.py`: with no `__init__.py` anywhere, pytest imports test modules by
BASENAME, and a duplicate name is an Interrupted collection error for the WHOLE
run rather than a failure of one file (FACTS F-39).

WHY THESE TESTS EXIST

`app.py` refuses a bad configuration, but nothing proved that the thing which
RUNS it actually calls that refusal and actually exits nonzero. A service that
logs a warning and starts anyway on a missing admin key is the failure this file
is built to make impossible to reintroduce silently.

WHAT IS ASSERTED, AND HOW EACH ONE COULD FAIL

The design rule for this repository is that an assertion must be able to fail
for the right reason. So each test below drives a real code path rather than
matching a string that happens to be printed:

  * The refusals are asserted by the EXCEPTION TYPE and by the fact that
    `main()` returns 1 - not merely that some text was emitted.
  * `main()` is driven with a stubbed `uvicorn.run`, so "did it reach the
    socket" is observable. If a refusal stopped raising, the fake would record
    a call and the test fails.
  * The no-echo property is asserted against the CANARY VALUE, so a future
    `raise EntrypointError(f"bad key {value}")` fails here immediately.

NO NETWORK, NO REAL PROVIDER, NO REAL KEY. Every credential in this file is an
obvious canary, and every file is created inside pytest's `tmp_path`.

HOW THE MODULE IS IMPORTED

`llmproxy/` has no `__init__.py` (F-39: adding one breaks seven gateway tests),
so it is a namespace package. That makes `import llmproxy.__main__` work as long
as the REPOSITORY ROOT is on `sys.path`. Pytest does not put it there - it puts
the test file's own directory there - so the root is added explicitly below,
computed from this file's location rather than assumed from the cwd.
"""

import importlib
import pathlib
import sys

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

entry = importlib.import_module("llmproxy.__main__")

EntrypointError = entry.EntrypointError

# THE REAL BUILDER, CAPTURED AT IMPORT TIME.
#
# `TestMain` replaces `entry.build_config` to drive main() down a chosen
# path. The first version of these tests wrote the replacement as a lambda
# that called `entry.build_config(...)` - which, after the patch, is the
# lambda itself. Every one of those cases died with RecursionError, which is
# exactly the kind of self-inflicted failure that a green-looking test hides.
# Binding the original here means the replacement can never resolve back to
# itself, whatever order the patches run in.
_REAL_BUILD_CONFIG = entry.build_config


# ── canaries ────────────────────────────────────────────────────────────────
# Deliberately obvious and deliberately distinct, so a message that accidentally
# interpolates a value is caught by identity rather than by pattern-matching a
# real-looking secret shape.
CANARY_PROVIDER = "canary-provider-key-not-a-real-credential"
CANARY_ADMIN = "canary-admin-key-not-a-real-credential"
CANARY_UPSTREAM = "https://provider.invalid/v1"


def _write_key(tmp_path, name, value, mode=0o400):
    path = tmp_path / name
    path.write_text(value, encoding="utf-8")
    path.chmod(mode)
    return str(path)


def _good_env(tmp_path):
    """A configuration that must be accepted, built from files not variables."""
    return {
        "PI_LLM_UPSTREAM_BASE": CANARY_UPSTREAM,
        entry.ENV_PROVIDER_KEY_FILE: _write_key(tmp_path, "provider", CANARY_PROVIDER),
        entry.ENV_ADMIN_KEY_FILE: _write_key(tmp_path, "admin", CANARY_ADMIN),
    }


class TestKeyFiles:
    """The file-loading path, including every way a file can be wrong."""

    def test_a_readable_file_is_returned_verbatim(self, tmp_path):
        path = _write_key(tmp_path, "k", CANARY_PROVIDER)
        assert entry._read_key_file(path, "X_FILE") == CANARY_PROVIDER

    def test_trailing_newlines_are_stripped_because_editors_add_them(self, tmp_path):
        path = _write_key(tmp_path, "k", CANARY_PROVIDER + "\n")
        assert entry._read_key_file(path, "X_FILE") == CANARY_PROVIDER

    def test_an_embedded_newline_is_refused_rather_than_truncated(self, tmp_path):
        # Truncation would produce a credential that is silently wrong, which
        # surfaces at the provider as a 401 that looks like a bad key.
        path = _write_key(tmp_path, "k", "head\ntail")
        with pytest.raises(EntrypointError) as excinfo:
            entry._read_key_file(path, "X_FILE")
        assert "single line" in str(excinfo.value)

    def test_an_empty_file_is_refused(self, tmp_path):
        # The real failure mode: the secret was mounted but never populated. A
        # proxy that starts here 401s every task while reporting healthy.
        path = _write_key(tmp_path, "k", "")
        with pytest.raises(EntrypointError) as excinfo:
            entry._read_key_file(path, "X_FILE")
        assert "empty" in str(excinfo.value)

    def test_a_whitespace_only_file_is_refused(self, tmp_path):
        path = _write_key(tmp_path, "k", "   ")
        with pytest.raises(EntrypointError) as excinfo:
            entry._read_key_file(path, "X_FILE")
        assert "empty" in str(excinfo.value)

    def test_a_missing_file_is_refused_naming_the_path(self, tmp_path):
        missing = str(tmp_path / "absent")
        with pytest.raises(EntrypointError) as excinfo:
            entry._read_key_file(missing, "X_FILE")
        # Names the PATH and the ENV VAR, which is the operator's diagnostic,
        # and contains no credential because none was readable.
        assert "X_FILE" in str(excinfo.value)
        assert missing in str(excinfo.value)

    def test_a_world_writable_file_is_refused(self, tmp_path):
        # A credential any unprivileged process can REWRITE is an injection
        # path, not a secret. 0666 is not a realistic deployment mode, which is
        # exactly why the check exists rather than being assumed impossible.
        path = _write_key(tmp_path, "k", CANARY_PROVIDER, mode=0o666)
        with pytest.raises(EntrypointError) as excinfo:
            entry._read_key_file(path, "X_FILE")
        assert "world-writable" in str(excinfo.value)

    def test_a_group_readable_file_is_allowed_because_docker_secrets_are(self, tmp_path):
        # Docker secrets mount 0444 and root-owned deployments use 0400. Only
        # the WRITE bit for "other" is refused, so neither trips it.
        for mode in (0o400, 0o440, 0o444):
            path = _write_key(tmp_path, "k%s" % mode, CANARY_PROVIDER, mode=mode)
            assert entry._read_key_file(path, "X_FILE") == CANARY_PROVIDER

    def test_non_utf8_content_is_refused_without_echoing_the_bytes(self, tmp_path):
        path = tmp_path / "k"
        path.write_bytes(b"\xff\xfe\x00\x01 not utf-8")
        path.chmod(0o400)
        with pytest.raises(EntrypointError) as excinfo:
            entry._read_key_file(str(path), "X_FILE")
        assert "UTF-8" in str(excinfo.value)
        assert "\xff" not in str(excinfo.value)


class TestKeyResolution:
    """File-versus-variable resolution, and the ambiguity refusal."""

    def test_a_file_wins_over_absence_of_the_variable(self, tmp_path):
        path = _write_key(tmp_path, "k", CANARY_PROVIDER)
        got = entry._resolve_key({entry.ENV_PROVIDER_KEY_FILE: path}, entry.ENV_PROVIDER_KEY, entry.ENV_PROVIDER_KEY_FILE)
        assert got == CANARY_PROVIDER

    def test_no_file_variable_means_no_resolution(self):
        # None means "leave whatever the environment already said alone".
        assert entry._resolve_key({}, entry.ENV_PROVIDER_KEY, entry.ENV_PROVIDER_KEY_FILE) is None

    def test_both_forms_present_is_refused(self, tmp_path):
        # Silent precedence is how an operator rotates a value that is not the
        # one in use. Refusing makes the choice explicit.
        path = _write_key(tmp_path, "k", CANARY_PROVIDER)
        env = {
            entry.ENV_PROVIDER_KEY: CANARY_PROVIDER,
            entry.ENV_PROVIDER_KEY_FILE: path,
        }
        with pytest.raises(EntrypointError) as excinfo:
            entry._resolve_key(env, entry.ENV_PROVIDER_KEY, entry.ENV_PROVIDER_KEY_FILE)
        assert "exactly one" in str(excinfo.value)

    def test_the_ambiguity_message_names_neither_value(self, tmp_path):
        path = _write_key(tmp_path, "k", CANARY_PROVIDER)
        env = {entry.ENV_PROVIDER_KEY: CANARY_PROVIDER, entry.ENV_PROVIDER_KEY_FILE: path}
        with pytest.raises(EntrypointError) as excinfo:
            entry._resolve_key(env, entry.ENV_PROVIDER_KEY, entry.ENV_PROVIDER_KEY_FILE)
        assert CANARY_PROVIDER not in str(excinfo.value)


class TestSettingsFromEnv:
    """The mapping handed to app.ProxyConfig.from_env."""

    def test_files_are_loaded_into_the_expected_keys(self, tmp_path):
        resolved = entry.settings_from_env(_good_env(tmp_path))
        assert resolved[entry.ENV_PROVIDER_KEY] == CANARY_PROVIDER
        assert resolved[entry.ENV_ADMIN_KEY] == CANARY_ADMIN

    def test_the_caller_mapping_is_not_mutated(self, tmp_path):
        # The caller's dict is the operator's environment. Mutating it would
        # make this function the place a credential ended up in os.environ.
        env = _good_env(tmp_path)
        before = dict(env)
        entry.settings_from_env(env)
        assert env == before

    def test_an_unrelated_variable_survives_unchanged(self, tmp_path):
        env = _good_env(tmp_path)
        env["UNRELATED"] = "kept"
        assert entry.settings_from_env(env)["UNRELATED"] == "kept"


class TestBuildConfig:
    """The refusals that decide whether the process may exist at all (D-06a)."""

    def test_a_fully_valid_file_configuration_is_accepted(self, tmp_path):
        config = entry.build_config(_good_env(tmp_path))
        assert config.upstream_base == CANARY_UPSTREAM
        assert config.provider_key == CANARY_PROVIDER

    def test_a_missing_provider_key_is_refused_by_name(self, tmp_path):
        env = _good_env(tmp_path)
        env[entry.ENV_PROVIDER_KEY_FILE] = str(tmp_path / "absent")
        with pytest.raises(EntrypointError) as excinfo:
            entry.build_config(env)
        assert entry.ENV_PROVIDER_KEY_FILE in str(excinfo.value)

    def test_a_missing_admin_key_is_refused_by_name(self, tmp_path):
        env = _good_env(tmp_path)
        del env[entry.ENV_ADMIN_KEY_FILE]
        with pytest.raises(EntrypointError) as excinfo:
            entry.build_config(env)
        assert entry.ENV_ADMIN_KEY in str(excinfo.value)

    def test_admin_equal_to_provider_is_refused(self, tmp_path):
        # D-06a: one leaked value must not both register tokens and spend the
        # provider account. Asserted through THIS entrypoint so the rule cannot
        # be lost by wiring the app up differently.
        env = {
            "PI_LLM_UPSTREAM_BASE": CANARY_UPSTREAM,
            entry.ENV_PROVIDER_KEY_FILE: _write_key(tmp_path, "p", CANARY_PROVIDER),
            entry.ENV_ADMIN_KEY_FILE: _write_key(tmp_path, "a", CANARY_PROVIDER),
        }
        with pytest.raises(EntrypointError) as excinfo:
            entry.build_config(env)
        assert "differ" in str(excinfo.value)

    def test_a_short_admin_key_is_refused(self, tmp_path):
        env = {
            "PI_LLM_UPSTREAM_BASE": CANARY_UPSTREAM,
            entry.ENV_PROVIDER_KEY_FILE: _write_key(tmp_path, "p", CANARY_PROVIDER),
            entry.ENV_ADMIN_KEY_FILE: _write_key(tmp_path, "a", "short"),
        }
        with pytest.raises(EntrypointError) as excinfo:
            entry.build_config(env)
        assert "32" in str(excinfo.value)

    def test_a_short_admin_key_message_does_not_echo_it(self, tmp_path):
        env = {
            "PI_LLM_UPSTREAM_BASE": CANARY_UPSTREAM,
            entry.ENV_PROVIDER_KEY_FILE: _write_key(tmp_path, "p", CANARY_PROVIDER),
            entry.ENV_ADMIN_KEY_FILE: _write_key(tmp_path, "a", "tooshort"),
        }
        with pytest.raises(EntrypointError) as excinfo:
            entry.build_config(env)
        assert "tooshort" not in str(excinfo.value)

    def test_a_plain_http_upstream_is_refused(self, tmp_path):
        env = _good_env(tmp_path)
        env["PI_LLM_UPSTREAM_BASE"] = "http://provider.invalid/v1"
        with pytest.raises(EntrypointError) as excinfo:
            entry.build_config(env)
        assert "https" in str(excinfo.value)

    def test_no_configuration_at_all_is_refused_not_defaulted(self):
        with pytest.raises(EntrypointError):
            entry.build_config({})

    def test_no_refusal_message_contains_a_canary_value(self, tmp_path):
        # One sweep over every refusal path that involves a real value, so a
        # future message that interpolates a key fails here rather than in
        # production logs.
        cases = [
            {"PI_LLM_UPSTREAM_BASE": CANARY_UPSTREAM,
             entry.ENV_PROVIDER_KEY_FILE: _write_key(tmp_path, "p", CANARY_PROVIDER),
             entry.ENV_ADMIN_KEY_FILE: _write_key(tmp_path, "a", CANARY_PROVIDER)},
            {"PI_LLM_UPSTREAM_BASE": CANARY_UPSTREAM,
             entry.ENV_PROVIDER_KEY_FILE: _write_key(tmp_path, "p2", CANARY_PROVIDER),
             entry.ENV_ADMIN_KEY_FILE: _write_key(tmp_path, "a2", "short")},
        ]
        for env in cases:
            with pytest.raises(EntrypointError) as excinfo:
                entry.build_config(env)
            assert CANARY_PROVIDER not in str(excinfo.value)


class TestBindFromEnv:
    """Loopback by default, and a bad port is an error rather than a default."""

    def test_the_default_is_loopback_not_a_wildcard(self):
        # D-15. A wildcard bind inside a container is exposure nobody asked for.
        assert entry.bind_from_env({}) == ("127.0.0.1", entry.DEFAULT_BIND_PORT)

    def test_the_default_port_is_8096(self):
        assert entry.bind_from_env({})[1] == 8096

    def test_an_explicit_host_and_port_are_honoured(self):
        # A DOCUMENTATION address (RFC 5737 TEST-NET-1), not this
        # deployment's real LAN IP. The property under test is that an
        # explicit host is honoured rather than defaulted to loopback; the
        # particular address is irrelevant, and a real one here would leak
        # private topology into the public snapshot for no benefit.
        assert entry.bind_from_env({
            entry.ENV_BIND_HOST: "192.0.2.10",
            entry.ENV_BIND_PORT: "9000",
        }) == ("192.0.2.10", 9000)

    def test_a_non_integer_port_is_refused_rather_than_defaulted(self):
        # Defaulting would bind a DIFFERENT port and report healthy.
        with pytest.raises(EntrypointError) as excinfo:
            entry.bind_from_env({entry.ENV_BIND_PORT: "abc"})
        assert "integer" in str(excinfo.value)

    @pytest.mark.parametrize("port", ["0", "-1", "65536", "99999"])
    def test_an_out_of_range_port_is_refused(self, port):
        with pytest.raises(EntrypointError) as excinfo:
            entry.bind_from_env({entry.ENV_BIND_PORT: port})
        assert "range" in str(excinfo.value)

    def test_a_whitespace_host_is_refused(self):
        with pytest.raises(EntrypointError):
            entry.bind_from_env({entry.ENV_BIND_HOST: "127.0.0.1 extra"})

    def test_a_trailing_newline_is_stripped_because_env_files_add_them(self):
        # MEASURED BEHAVIOUR, asserted rather than left implicit: the host is
        # stripped before validation, exactly as the key files are. A trailing
        # newline in an env var is a compose/.env artefact, not a typo worth
        # refusing a start over.
        assert entry.bind_from_env({entry.ENV_BIND_HOST: "127.0.0.1\n"})[0] == "127.0.0.1"

    def test_an_INTERNAL_newline_in_the_host_is_refused(self):
        # After stripping, an embedded newline survives - and that is the shape
        # that would reach getaddrinfo as a confusing lookup failure.
        with pytest.raises(EntrypointError):
            entry.bind_from_env({entry.ENV_BIND_HOST: "127.0.0.1\n10.0.0.1"})

    def test_both_port_bounds_are_accepted(self):
        assert entry.bind_from_env({entry.ENV_BIND_PORT: "1"})[1] == 1
        assert entry.bind_from_env({entry.ENV_BIND_PORT: "65535"})[1] == 65535


class TestMain:
    """End-to-end through main(), with uvicorn stubbed.

    THE POINT OF THESE: a refusal must exit BEFORE a socket is opened. The stub
    records whether `uvicorn.run` was reached, so "refused" is proven by
    absence of the call rather than by the presence of a message.
    """

    @pytest.fixture
    def fake_uvicorn(self, monkeypatch):
        calls = []

        class _FakeUvicorn:
            @staticmethod
            def run(application, **kwargs):
                calls.append({"app": application, "kwargs": kwargs})

        # main() does `import uvicorn` locally, so the name must exist on the
        # real module object for that import to pick up the stub.
        import uvicorn
        monkeypatch.setattr(uvicorn, "run", _FakeUvicorn.run)
        return calls

    def test_a_missing_configuration_exits_1_without_serving(self, monkeypatch, fake_uvicorn, capsys):
        monkeypatch.setattr(entry, "_resolve_key", lambda *a, **k: None)
        monkeypatch.setenv("PI_LLM_UPSTREAM_BASE", "")  # blank, not https
        rc = entry.main([])
        assert rc == 1
        assert fake_uvicorn == []

    def test_the_refusal_goes_to_stderr_and_not_stdout(self, monkeypatch, fake_uvicorn, capsys):
        def _boom(env=None):
            raise EntrypointError("PI_LLM_UPSTREAM_BASE is not set")

        monkeypatch.setattr(entry, "build_config", _boom)
        rc = entry.main([])
        captured = capsys.readouterr()
        assert rc == 1
        assert "refusing to start" in captured.err
        assert captured.out == ""

    def test_a_bad_port_exits_1_without_serving(self, monkeypatch, fake_uvicorn):
        monkeypatch.setattr(entry, "build_config", lambda env=None: object())
        monkeypatch.setattr(entry, "bind_from_env", entry.bind_from_env)
        monkeypatch.setenv(entry.ENV_BIND_PORT, "not-a-port")
        assert entry.main([]) == 1
        assert fake_uvicorn == []

    def test_a_valid_configuration_serves_once_on_loopback(self, tmp_path, monkeypatch, fake_uvicorn):
        monkeypatch.setattr(entry, "build_config", lambda env=None: _REAL_BUILD_CONFIG(_good_env(tmp_path)))
        for name in (entry.ENV_BIND_HOST, entry.ENV_BIND_PORT):
            monkeypatch.delenv(name, raising=False)
        assert entry.main([]) == 0
        assert len(fake_uvicorn) == 1
        assert fake_uvicorn[0]["kwargs"]["host"] == "127.0.0.1"
        assert fake_uvicorn[0]["kwargs"]["port"] == 8096

    def test_the_served_app_is_the_one_build_app_made(self, tmp_path, monkeypatch, fake_uvicorn):
        # Proves main() wires the real application rather than a placeholder.
        monkeypatch.setattr(entry, "build_config", lambda env=None: _REAL_BUILD_CONFIG(_good_env(tmp_path)))
        entry.main([])
        app_object = fake_uvicorn[0]["app"]
        assert hasattr(app_object, "router")

    def test_reload_and_workers_are_never_enabled(self, tmp_path, monkeypatch, fake_uvicorn):
        # A reload watcher re-executes on file change and a second worker
        # re-reads the key files. Both are refusals, not preferences.
        monkeypatch.setattr(entry, "build_config", lambda env=None: _REAL_BUILD_CONFIG(_good_env(tmp_path)))
        entry.main([])
        kwargs = fake_uvicorn[0]["kwargs"]
        assert "reload" not in kwargs
        assert "workers" not in kwargs

    def test_the_access_log_is_off(self, tmp_path, monkeypatch, fake_uvicorn):
        monkeypatch.setattr(entry, "build_config", lambda env=None: _REAL_BUILD_CONFIG(_good_env(tmp_path)))
        entry.main([])
        assert fake_uvicorn[0]["kwargs"]["access_log"] is False

    def test_reaching_the_socket_requires_a_valid_configuration(self, tmp_path, monkeypatch, fake_uvicorn):
        # The negative control for this whole class: same code path, a config
        # that fails, and the stub must NOT be called.
        monkeypatch.setattr(entry, "build_config", lambda env=None: (_ for _ in ()).throw(EntrypointError("nope")))
        assert entry.main([]) == 1
        assert fake_uvicorn == []
