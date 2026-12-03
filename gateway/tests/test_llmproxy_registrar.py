"""Tests for the proxy token registrar. No network, no Docker, no daemon.

THE TEST THAT MATTERS MOST is test_the_token_never_appears_in_a_refusal. Every
other assertion here could pass while the module leaked a credential into a log
line or an exception, which is the one failure H2 makes non-negotiable.

Classes are PLAIN and Test-prefixed, not unittest.TestCase, so parametrize
applies (the lesson from llmproxy/tests/test_tokens.py: TestCase methods are
silently not parametrised).
"""

import io
import json
import os
import stat
import sys
import tempfile
import urllib.error

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import llmproxy_registrar as reg  # noqa: E402

ADMIN_KEY = "admin-key-for-tests-0123456789abcdef"
TOKEN = "aa" * 32
TASK_ID = "11111111-2222-4333-8444-555555555555"


class FakeResponse:
    """Minimal stand-in for the object urlopen returns."""

    def __init__(self, status=201):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def make_opener(captured, status=201):
    """An opener that records the request and answers `status`."""

    def opener(request, timeout=None):
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse(status)

    return opener


class TestBuildBody:
    def test_the_body_is_json_with_exactly_the_two_required_fields(self):
        parsed = json.loads(reg.build_register_body(TOKEN, TASK_ID))
        assert parsed == {"token": TOKEN, "task_id": TASK_ID}

    def test_the_field_names_match_what_the_proxy_reads(self):
        """The proxy reads payload["token"] and payload["task_id"]. A rename on
        either side is a 400 the task sees as a Pi failure."""
        parsed = json.loads(reg.build_register_body(TOKEN, TASK_ID))
        assert set(parsed) == {"token", "task_id"}

    @pytest.mark.parametrize("token", ["", None, 0])
    def test_an_empty_or_non_string_token_is_refused(self, token):
        with pytest.raises(reg.RegistrarError):
            reg.build_register_body(token, TASK_ID)

    @pytest.mark.parametrize("task_id", ["", None, 0])
    def test_an_empty_or_non_string_task_id_is_refused(self, task_id):
        with pytest.raises(reg.RegistrarError):
            reg.build_register_body(TOKEN, task_id)

    def test_an_oversized_body_is_refused(self):
        """MAX_BODY_BYTES was UNFALSIFIABLE until this test existed.

        Mutation testing found it: the `if len(body) > MAX_BODY_BYTES` guard
        could be replaced with `if False` and all 38 tests still passed, because
        every other fixture is a short token. A guard nobody has watched fail is
        not a guard. A 5000-character token is a legal str and produces a body
        over the cap, which is the only way to reach the branch.
        """
        with pytest.raises(reg.RegistrarError) as caught:
            reg.build_register_body("a" * 5000, TASK_ID)
        assert "large" in str(caught.value)

    def test_a_body_just_under_the_cap_is_accepted(self):
        """The negative control for the test above: the boundary must ACCEPT
        what fits, or the guard would reject correct input."""
        body = reg.build_register_body("a" * 4000, TASK_ID)
        assert len(body) <= reg.MAX_BODY_BYTES


class TestRegister:
    def test_a_201_is_required_and_returned(self):
        captured = {}
        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096",
            admin_key=ADMIN_KEY,
            opener=make_opener(captured, 201),
        )
        assert registrar.register(TOKEN, TASK_ID) == 201

    def test_the_request_goes_to_the_tokens_path_with_the_admin_header(self):
        captured = {}
        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096",
            admin_key=ADMIN_KEY,
            opener=make_opener(captured, 201),
        )
        registrar.register(TOKEN, TASK_ID)
        request = captured["request"]
        assert request.full_url == "http://pi-llm-proxy:8096/v1/tokens"
        assert request.get_method() == "POST"
        assert request.get_header("X-admin-key") == ADMIN_KEY

    def test_a_trailing_slash_on_the_base_url_does_not_double_up(self):
        captured = {}
        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096/",
            admin_key=ADMIN_KEY,
            opener=make_opener(captured, 201),
        )
        registrar.register(TOKEN, TASK_ID)
        assert captured["request"].full_url == "http://pi-llm-proxy:8096/v1/tokens"

    @pytest.mark.parametrize("answer", [200, 201, 204, 400, 401, 409, 500])
    def test_only_201_is_accepted(self, answer):
        """THE NEGATIVE CONTROL FOR THE HAPPY PATH. 200 and 204 are the
        plausible wrong successes: a proxy that changed its success code would
        otherwise look like a working gateway. 409 is "already registered",
        which for a FRESH per-task token means something is wrong."""
        captured = {}
        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096",
            admin_key=ADMIN_KEY,
            opener=make_opener(captured, answer),
        )
        if answer == 201:
            assert registrar.register(TOKEN, TASK_ID) == 201
        else:
            with pytest.raises(reg.RegistrarError):
                registrar.register(TOKEN, TASK_ID)

    def test_an_http_error_is_reported_by_code_not_by_body(self):
        def opener(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"secret-ish")
            )

        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096", admin_key=ADMIN_KEY, opener=opener
        )
        with pytest.raises(reg.RegistrarError) as caught:
            registrar.register(TOKEN, TASK_ID)
        message = str(caught.value)
        assert "401" in message
        assert TOKEN not in message
        assert ADMIN_KEY not in message
        # The body is another process output and is never echoed.
        assert "secret-ish" not in message

    def test_an_unreachable_proxy_names_the_error_type_only(self):
        def opener(request, timeout=None):
            raise urllib.error.URLError("connection refused")

        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096", admin_key=ADMIN_KEY, opener=opener
        )
        with pytest.raises(reg.RegistrarError) as caught:
            registrar.register(TOKEN, TASK_ID)
        assert "URLError" in str(caught.value)

    def test_the_token_never_appears_in_a_refusal(self):
        """THE ASSERTION THIS MODULE EXISTS TO SURVIVE.

        A refusal is a log line waiting to happen. Sweep every failure mode
        this module can raise and require the token to be absent from all of
        them."""
        failures = []

        def raising(exc):
            def opener(request, timeout=None):
                raise exc(request.full_url, 500, "boom", {}, io.BytesIO(b""))

            return opener

        for status_code in (400, 401, 409, 500):
            captured = {}
            registrar = reg.LlmProxyRegistrar(
                base_url="http://pi-llm-proxy:8096",
                admin_key=ADMIN_KEY,
                opener=make_opener(captured, status_code),
            )
            try:
                registrar.register(TOKEN, TASK_ID)
            except reg.RegistrarError as exc:
                failures.append(str(exc))
        for status_code in (400, 401, 500):
            def opener(request, timeout=None, _code=status_code):
                raise urllib.error.HTTPError(
                    request.full_url, _code, "refused", {}, io.BytesIO(b"")
                )

            registrar = reg.LlmProxyRegistrar(
                base_url="http://pi-llm-proxy:8096",
                admin_key=ADMIN_KEY,
                opener=opener,
            )
            try:
                registrar.register(TOKEN, TASK_ID)
            except reg.RegistrarError as exc:
                failures.append(str(exc))

        assert failures, "no failure mode was exercised, so this proves nothing"
        for message in failures:
            assert TOKEN not in message
            assert ADMIN_KEY not in message

    def test_a_blank_admin_key_is_refused_at_construction(self):
        with pytest.raises(reg.RegistrarError):
            reg.LlmProxyRegistrar(base_url="http://x", admin_key="")

    def test_a_blank_base_url_is_refused_at_construction(self):
        with pytest.raises(reg.RegistrarError):
            reg.LlmProxyRegistrar(base_url="", admin_key=ADMIN_KEY)

    def test_the_repr_carries_no_credential(self):
        registrar = reg.LlmProxyRegistrar(
            base_url="http://pi-llm-proxy:8096", admin_key=ADMIN_KEY
        )
        text = repr(registrar)
        assert ADMIN_KEY not in text
        assert "<redacted>" in text


class TestReadAdminKeyFile:
    """D-19: keys arrive as FILES. Only the world-WRITE bit is refused."""

    @staticmethod
    def _write(directory, content, mode, name="key"):
        path = os.path.join(str(directory), name)
        with open(path, "wb") as handle:
            handle.write(content)
        os.chmod(path, mode)
        return path

    def test_a_read_only_file_is_accepted(self, tmp_path):
        path = self._write(tmp_path, b"key-0123456789abcdef\n", 0o444)
        assert reg.read_admin_key_file(path, "ADMIN_KEY_FILE") == "key-0123456789abcdef"

    def test_a_0400_file_is_accepted(self, tmp_path):
        path = self._write(tmp_path, b"key-0123456789abcdef", 0o400)
        assert reg.read_admin_key_file(path, "ADMIN_KEY_FILE") == "key-0123456789abcdef"

    def test_a_0444_file_passes_the_world_write_guard(self, tmp_path):
        """0444 is world-READABLE, which is ACCEPTED on purpose: docker cp
        produces 0444 and D-19 settled that. Only world-WRITE is refused, so a
        guard that rejected 0444 would fail on CORRECT input (run-565/570)."""
        path = self._write(tmp_path, b"key-0123456789abcdef", 0o444)
        mode = os.stat(path).st_mode & 0o777
        assert mode & 0o002 == 0, "the fixture must not be world-writable"
        assert mode & 0o004 == 0o004, "the fixture must be world-readable"
        assert reg.read_admin_key_file(path, "ADMIN_KEY_FILE")

    @pytest.mark.parametrize("mode", [0o666, 0o466, 0o646, 0o602])
    def test_a_world_writable_file_is_refused(self, tmp_path, mode):
        path = self._write(tmp_path, b"key-0123456789abcdef", mode)
        with pytest.raises(reg.RegistrarError) as caught:
            reg.read_admin_key_file(path, "ADMIN_KEY_FILE")
        assert "world-writable" in str(caught.value)

    def test_an_empty_file_is_refused(self, tmp_path):
        path = self._write(tmp_path, b"", 0o444)
        with pytest.raises(reg.RegistrarError):
            reg.read_admin_key_file(path, "ADMIN_KEY_FILE")

    def test_a_whitespace_only_file_is_refused(self, tmp_path):
        """A whitespace-only credential is the same failure as a 0-byte one.
        rstrip of newlines does not strip SPACES, so this needs its own guard."""
        path = self._write(tmp_path, b"   \n", 0o444)
        with pytest.raises(reg.RegistrarError):
            reg.read_admin_key_file(path, "ADMIN_KEY_FILE")

    def test_an_embedded_newline_is_refused_rather_than_truncated(self, tmp_path):
        path = self._write(tmp_path, b"line-one\nline-two\n", 0o444)
        with pytest.raises(reg.RegistrarError) as caught:
            reg.read_admin_key_file(path, "ADMIN_KEY_FILE")
        assert "embedded newline" in str(caught.value)

    def test_a_trailing_newline_is_stripped_not_refused(self, tmp_path):
        """The counterpart to the test above. env-file artefacts and docker cp
        both add trailing newlines; refusing them would fail on CORRECT input.
        Two tests, not one, so both halves are pinned independently."""
        path = self._write(tmp_path, b"key-0123456789abcdef\r\n", 0o444)
        assert reg.read_admin_key_file(path, "ADMIN_KEY_FILE") == "key-0123456789abcdef"

    def test_a_missing_file_is_refused_and_names_the_variable(self):
        with pytest.raises(reg.RegistrarError) as caught:
            reg.read_admin_key_file("/nonexistent/definitely/absent", "ADMIN_KEY_FILE")
        assert "ADMIN_KEY_FILE" in str(caught.value)

    def test_the_refusal_names_the_variable_never_the_value(self, tmp_path):
        path = self._write(tmp_path, b"super-secret-value\n\nextra", 0o444)
        with pytest.raises(reg.RegistrarError) as caught:
            reg.read_admin_key_file(path, "ADMIN_KEY_FILE")
        assert "super-secret-value" not in str(caught.value)

    def test_a_non_utf8_file_is_refused_without_echoing_bytes(self, tmp_path):
        path = self._write(tmp_path, b"\xff\xfe\x00binary", 0o444)
        with pytest.raises(reg.RegistrarError) as caught:
            reg.read_admin_key_file(path, "ADMIN_KEY_FILE")
        assert "UTF-8" in str(caught.value)
