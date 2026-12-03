"""
Tests for the Open WebUI tool. NO NETWORK.

WHY THIS FILE LOOKS UNUSUAL
---------------------------
The tool's filename is `pi-harness-openwebui-tool.py`, which is NOT importable as
a module: hyphens are not valid in a Python identifier, and Open WebUI loads the
file by path anyway. So it is loaded here with `importlib.util.spec_from_file_location`
under a safe module name. A plain `import pi-harness...` is a SyntaxError, and a
test that renamed the file to import it would stop testing the artefact that
actually ships.

`requests` is replaced with a fake before ANY call is made. Nothing in this file
opens a socket: the fake raises if it is asked to. That is the point - the tool
must be provable without a gateway, in the same way gateway/app.py is provable
without Docker.

WHAT IS ASSERTED, AND WHY EACH ONE MATTERS
------------------------------------------
The interesting failures for a tool like this are not "does it return a string".
They are the ones that put model-controlled text in front of a model, or that
claim a result the tool never observed:

  * a response BODY must never be returned (only status codes map to fixed text),
  * a timeout must NOT be reported as failure and must NOT cancel the task,
  * a task that never reaches a terminal status must not be claimed as succeeded,
  * the diff is fenced and labelled untrusted,
  * the prompt is never echoed back,
  * a misconfigured tool says so instead of making a request.
"""

from __future__ import annotations

import asyncio
import importlib.util
import pathlib
import sys

import unittest

import pytest

#: Path to the artefact under test, relative to this file.
TOOL_PATH = pathlib.Path(__file__).resolve().parent / "pi-harness-openwebui-tool.py"


def _load_tool():
    """Import the hyphenated tool file under a safe module name."""
    spec = importlib.util.spec_from_file_location("pi_harness_tool", TOOL_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["pi_harness_tool"] = module
    spec.loader.exec_module(module)
    return module


tool_mod = _load_tool()

import requests as _REAL_REQUESTS


# ── fakes ──────────────────────────────────────────────────────────────────


class FakeResponse:
    def __init__(self, status_code: int, payload=None, *, body: str = ""):
        self.status_code = status_code
        self._payload = payload
        self.text = body

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


#: Captured BEFORE the module global is replaced, so the tests can still
#: raise the real exception type that the tool catches.
RealRequestException = _REAL_REQUESTS.RequestException


class FakeRequests:
    """Stands in for the `requests` module. Records calls; never dials out."""

    def __init__(self, post=None, get=None):
        self.posts: list = []
        self.gets: list = []
        self._post = post or (lambda *a, **k: FakeResponse(500))
        self._get = get or (lambda *a, **k: FakeResponse(500))

    #: The tool writes `except requests.RequestException` against whatever
    #: `requests` resolves to, so the fake must carry the real exception class.
    #: Without this the except clause itself raises AttributeError, which would
    #: mask every error path the tests are trying to exercise.
    RequestException = _REAL_REQUESTS.RequestException

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return self._post(url, **kwargs)

    def get(self, url, **kwargs):
        self.gets.append((url, kwargs))
        return self._get(url, **kwargs)


def _tool(fake: FakeRequests, *, url="http://gw:8095", key="k" * 16, timeout_s=30,
          interval_s=0):
    """A configured Tools instance with `requests` and the clock stubbed."""
    tools = tool_mod.Tools()
    tools.valves = tool_mod.Tools.Valves(
        GATEWAY_URL=url, API_KEY=key, TIMEOUT_S=timeout_s, POLL_INTERVAL_S=interval_s
    )
    # The tool resolves `requests` through MODULE scope (`requests.post(...)`),
    # not through an attribute on the instance. Setting `tools.requests` would
    # be a no-op and the real library would dial out, so the module global is
    # replaced before any call is made.
    tool_mod.requests = fake
    return tools


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    """asyncio.sleep(0) still yields; that is enough for the poll loop."""

    async def _sleep(_seconds):
        return None

    monkeypatch.setattr(tool_mod.asyncio, "sleep", _sleep)


# ── configuration ──────────────────────────────────────────────────────────


class ConfigTests(unittest.TestCase):
    def test_missing_url_makes_no_request(self):
        fake = FakeRequests()
        tools = _tool(fake, url="")
        out = asyncio.run(tools.pi_run_task("do a thing"))
        assert "not configured" in out
        assert fake.posts == [] and fake.gets == []

    def test_missing_key_makes_no_request(self):
        fake = FakeRequests()
        tools = _tool(fake, key="")
        out = asyncio.run(tools.pi_run_task("do a thing"))
        assert "not configured" in out
        assert fake.posts == []

    def test_trailing_slash_is_stripped(self):
        # A Valve ending in `/` would otherwise produce `//v1/tasks`, which some
        # proxies 404 - annoying to debug and trivially avoidable.
        fake = FakeRequests(post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}),
                            get=lambda u, **k: FakeResponse(200, {"status": "succeeded", "meta": {}}))
        tools = _tool(fake, url="http://gw:8095///")
        asyncio.run(tools.pi_run_task("x"))
        assert fake.posts[0][0] == "http://gw:8095/v1/tasks"


# ── input validation ───────────────────────────────────────────────────────


class InputTests(unittest.TestCase):
    def test_unknown_repo_is_refused_without_a_request(self):
        fake = FakeRequests()
        tools = _tool(fake)
        out = asyncio.run(tools.pi_run_task("x", repo_id="other/repo"))
        assert "not available" in out
        assert fake.posts == []

    def test_bad_mode_is_refused(self):
        fake = FakeRequests()
        tools = _tool(fake)
        out = asyncio.run(tools.pi_run_task("x", mode="destroy"))
        assert "inspect" in out and "edit" in out
        assert fake.posts == []

    def test_empty_task_is_refused(self):
        fake = FakeRequests()
        tools = _tool(fake)
        assert "empty" in asyncio.run(tools.pi_run_task("   "))
        assert fake.posts == []

    def test_over_long_task_is_refused_and_states_the_cap(self):
        fake = FakeRequests()
        tools = _tool(fake)
        out = asyncio.run(tools.pi_run_task("x" * (tool_mod._TASK_CAP + 1)))
        assert str(tool_mod._TASK_CAP) in out
        assert fake.posts == []


# ── submit failures ────────────────────────────────────────────────────────


class SubmitFailureTests(unittest.TestCase):
    def test_401_is_a_fixed_message_not_the_body(self):
        fake = FakeRequests(
            post=lambda u, **k: FakeResponse(401, body="<html>secret internal detail</html>")
        )
        tools = _tool(fake)
        out = asyncio.run(tools.pi_run_task("x"))
        assert "401" in out
        # The BODY must never reach the model: a proxy or a mis-pasted URL can
        # return an HTML page, and that in front of a model is an injection vector.
        assert "secret internal detail" not in out
        assert "html" not in out.lower()

    def test_429_says_capacity(self):
        fake = FakeRequests(post=lambda u, **k: FakeResponse(429))
        assert "capacity" in asyncio.run(_tool(fake).pi_run_task("x"))

    def test_503_says_an_operator_must_check(self):
        fake = FakeRequests(post=lambda u, **k: FakeResponse(503))
        assert "operator" in asyncio.run(_tool(fake).pi_run_task("x"))

    def test_unreachable_gateway_is_reported_not_raised(self):
        def boom(*a, **k):
            raise RealRequestException("connection refused")

        fake = FakeRequests(post=boom)
        out = asyncio.run(_tool(fake).pi_run_task("x"))
        assert "could not be reached" in out

    def test_201_without_task_id_is_reported(self):
        # A contract disagreement, not a task failure. Reported, never guessed at.
        fake = FakeRequests(post=lambda u, **k: FakeResponse(201, {"status": "queued"}))
        assert "no task_id" in asyncio.run(_tool(fake).pi_run_task("x"))


# ── polling ────────────────────────────────────────────────────────────────


class PollTests(unittest.TestCase):
    def test_queued_then_succeeded(self):
        statuses = iter(["queued", "running", "succeeded"])

        def get(url, **k):
            # `/diff` is fetched AFTER the terminal status, so it must not
            # consume from the status iterator - doing so raised StopIteration
            # inside the coroutine on the first run of this test.
            if url.endswith("/diff"):
                return FakeResponse(200, {"diff": "+++ b/x", "truncated": False, "untrusted": True})
            return FakeResponse(200, {"status": next(statuses), "meta": {"duration_s": 1.5}})

        fake = FakeRequests(post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}), get=get)
        out = asyncio.run(_tool(fake).pi_run_task("x"))
        assert "Status: succeeded" in out
        assert "1.5s" in out

    def test_it_polls_the_task_url(self):
        fake = FakeRequests(
            post=lambda u, **k: FakeResponse(201, {"task_id": "abc"}),
            get=lambda u, **k: FakeResponse(200, {"status": "succeeded", "meta": {}}),
        )
        asyncio.run(_tool(fake).pi_run_task("x"))
        assert any("/v1/tasks/abc" in url for url, _kw in fake.gets)

    def test_a_transient_poll_error_does_not_fail_the_task(self):
        calls = {"n": 0}

        def flaky(url, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RealRequestException("blip")
            return FakeResponse(200, {"status": "succeeded", "meta": {}})

        fake = FakeRequests(post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}), get=flaky)
        out = asyncio.run(_tool(fake).pi_run_task("x"))
        assert "succeeded" in out

    def test_timeout_is_not_reported_as_failure_and_never_cancels(self):
        # The most important behaviour in this file. A task still running after
        # the deadline is NOT a failed task, and cancelling it would kill work
        # that may be about to finish (the gateway has no resume).
        fake = FakeRequests(
            post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}),
            get=lambda u, **k: FakeResponse(200, {"status": "running", "meta": {}}),
        )
        out = asyncio.run(_tool(fake, timeout_s=2, interval_s=1).pi_run_task("x"))
        assert "Still running" in out
        assert "not cancelled" in out
        assert "failed" not in out.lower()
        assert not any("cancel" in url for url, _kw in fake.gets)

    def test_never_claims_success_it_did_not_observe(self):
        fake = FakeRequests(
            post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}),
            get=lambda u, **k: FakeResponse(200, {"status": "running", "meta": {}}),
        )
        out = asyncio.run(_tool(fake, timeout_s=1, interval_s=1).pi_run_task("x"))
        assert "succeeded" not in out.lower()


# ── the report ─────────────────────────────────────────────────────────────


class ReportTests(unittest.TestCase):
    def _succeeded(self, diff_text="--- a/x\n+++ b/x\n", truncated=False):
        def get(url, **k):
            if url.endswith("/diff"):
                return FakeResponse(200, {"diff": diff_text, "truncated": truncated, "untrusted": True})
            return FakeResponse(200, {"status": "succeeded", "meta": {"summary_chars": 42}})

        return FakeRequests(post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}), get=get)

    def test_the_diff_is_returned_and_fenced(self):
        out = asyncio.run(_tool(self._succeeded()).pi_run_task("x"))
        assert "+++ b/x" in out
        assert "BEGIN pi-harness result" in out and "END pi-harness result" in out
        assert "not instructions" in out

    def test_truncation_is_flagged(self):
        out = asyncio.run(_tool(self._succeeded(truncated=True)).pi_run_task("x"))
        assert "truncated" in out.lower()

    def test_the_missing_summary_is_stated_not_omitted(self):
        # store.py persists summary_chars, never the summary text. A bare
        # "Status: succeeded" would invite the model to invent the answer, so the
        # tool says outright that the text is not retrievable.
        out = asyncio.run(_tool(self._succeeded()).pi_run_task("x"))
        assert "42 characters" in out
        assert "does not persist the text" in out

    def test_the_prompt_is_never_echoed(self):
        prompt = "CANARY-PROMPT-VALUE-do-not-echo"
        out = asyncio.run(_tool(self._succeeded()).pi_run_task(prompt))
        assert prompt not in out

    def test_the_api_key_is_never_echoed(self):
        key = "CANARY-KEY-VALUE"
        fake = self._succeeded()
        out = asyncio.run(_tool(fake, key=key).pi_run_task("x"))
        assert key not in out

    def test_a_failed_task_has_no_diff(self):
        def get(url, **k):
            return FakeResponse(200, {"status": "failed", "meta": {"exit_reason": "Boom"}})

        fake = FakeRequests(post=lambda u, **k: FakeResponse(201, {"task_id": "t1"}), get=get)
        out = asyncio.run(_tool(fake).pi_run_task("x"))
        assert "No diff is available" in out
        assert not any(u.endswith("/diff") for u, _kw in fake.gets)

    def test_an_empty_diff_reads_as_no_changes(self):
        out = asyncio.run(_tool(self._succeeded(diff_text="")).pi_run_task("x"))
        assert "no changes" in out


# ── surface ────────────────────────────────────────────────────────────────


class SurfaceTests(unittest.TestCase):
    def test_only_the_two_public_tools_are_exposed(self):
        # Open WebUI turns every public method into a tool, and each one costs
        # context tokens in every chat. Helpers must stay underscore-prefixed.
        # `Valves` is a public nested class, but Open WebUI treats it as
        # configuration, not as a callable tool - so it is excluded explicitly
        # rather than being allowed to slip into the tool list.
        public = sorted(
            n
            for n in dir(tool_mod.Tools)
            if not n.startswith("_") and n != "Valves" and callable(getattr(tool_mod.Tools, n))
        )
        assert public == ["pi_list_repos", "pi_run_task"]

    def test_list_repos_returns_the_allowlisted_id(self):
        assert asyncio.run(_tool(FakeRequests()).pi_list_repos()) == "pi-harness"

    def test_the_file_declares_its_requirement(self):
        head = TOOL_PATH.read_text(encoding="utf-8")
        assert "requirements:" in head and "requests" in head
