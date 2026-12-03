"""Guards that the pi-harness OWUI tool never blocks the Open WebUI event loop.

WHY THIS FILE EXISTS
--------------------
Open WebUI awaits a tool coroutine on the event loop it already owns. This
deployment runs uvicorn with ``--workers 1``, so that one loop also serves every
chat SSE stream and the container healthcheck. A blocking call inside an
``async def`` therefore freezes the whole UI for the length of the call - and it
looks completely correct in review, because the method IS ``async``.

That was not hypothetical for this tool. ``pi_run_task`` was ``async`` and made
three inline ``requests`` calls: the submit (timeout 30s), the status poll
(inside the wait loop, timeout 30s) and the diff fetch (timeout 60s). The last
poll and the diff fetch also ran back to back with nothing yielding between
them. MEASURED on the pre-fix code, with a fake gateway taking 3s per status
read and a 20ms heartbeat on the same loop:

    before:  worst event-loop stall 6.02s
    after:   worst event-loop stall 0.02s

with identical wall time (7.20s) and a BYTE-IDENTICAL report string. So this is
a scheduling change and nothing else.

WHAT IS PINNED HERE
-------------------
1. STATIC (ast, no import of the tool needed): every public tool method is
   ``async def``; no blocking-module call sits directly in an async body unless
   it is an argument of ``asyncio.to_thread``; and an async body does not call a
   SYNC helper that transitively reaches a blocking call (moving the block one
   frame deeper does not move it off the loop).
2. DYNAMIC: a 20ms heartbeat runs alongside a real ``pi_run_task`` call and the
   worst gap must stay small. This is the only check that measures the loop
   rather than the shape of the source.

Both halves carry CONTROLS that are asserted to FIRE. A guard that cannot fail
is worse than no guard: this project has shipped four of them (D-81, F-162,
F-164), and the first version of ``ci/test_ci_embedded_python.py`` is one of
them. The controls are the reason a green run here means anything.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import pathlib
import time

import unittest

#: The artefact that actually ships (hyphens, so it is loaded by path).
TOOL_PATH = pathlib.Path(__file__).resolve().parent / "pi-harness-openwebui-tool.py"

#: Captured at import, BEFORE any test patches ``asyncio.sleep``. The dynamic
#: test needs the real one: a heartbeat driven by a no-op sleep measures
#: nothing and would report a stall of zero for any input.
REAL_ASYNCIO_SLEEP = asyncio.sleep

#: Calls that occupy the calling thread for a whole network round trip.
BLOCKING_MODULES = frozenset({"requests", "urllib", "http", "socket", "subprocess"})

NL = chr(10)


def _src(*lines: str) -> str:
    """A synthetic module body. Explicit, so no escape can be eaten in transit."""
    return NL.join(lines) + NL


def _parse(source: str = None) -> ast.Module:
    """Parse the tool, or a synthetic module supplied by a control test."""
    if source is None:
        source = TOOL_PATH.read_text(encoding="utf-8")
    return ast.parse(source)


def _tools_class(tree: ast.Module):
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "Tools":
            return node
    return None


def _methods(cls) -> list:
    return [n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _calls_in_own_body(fn) -> list:
    """Call nodes in this function own body, not inside a nested callable."""
    found, stack = [], list(fn.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        found.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return [n for n in found if isinstance(n, ast.Call)]


def _offloaded_call_ids(fn) -> set:
    """ids of Call nodes handed to asyncio.to_thread / run_in_executor."""
    ids = set()
    for node in ast.walk(fn):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("to_thread", "run_in_executor")):
            for arg in node.args:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Call):
                        ids.add(id(sub))
    return ids


def _module_calls(fn) -> list:
    """Blocking-module calls made directly in this function own body."""
    return [c for c in _calls_in_own_body(fn)
            if isinstance(c.func, ast.Attribute)
            and isinstance(c.func.value, ast.Name)
            and c.func.value.id in BLOCKING_MODULES]


def _self_called_names(fn) -> set:
    out = set()
    for call in _calls_in_own_body(fn):
        f = call.func
        if (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                and f.value.id == "self"):
            out.add(f.attr)
    return out


def _sync_helpers_that_block(cls) -> set:
    """Private SYNC helpers that transitively reach a blocking call.

    Pure helpers (_headers, _base, _fence, _error_for) are excluded
    deliberately: they cost microseconds and offloading them would only add
    thread hops.
    """
    methods = {f.name: f for f in _methods(cls)}
    blocking = {name for name, fn in methods.items() if _module_calls(fn)}
    changed = True
    while changed:
        changed = False
        for name, fn in methods.items():
            if name in blocking:
                continue
            if _self_called_names(fn) & blocking:
                blocking.add(name)
                changed = True
    return {n for n in blocking
            if n.startswith("_")
            and n in methods
            and not isinstance(methods[n], ast.AsyncFunctionDef)}


def loop_blockers(source: str = None) -> list:
    """Descriptions of everything that would block the loop. Empty is good."""
    cls = _tools_class(_parse(source))
    if cls is None:
        return ["no Tools class"]
    risky = _sync_helpers_that_block(cls)
    out = []
    for fn in _methods(cls):
        if not isinstance(fn, ast.AsyncFunctionDef):
            continue
        offloaded = _offloaded_call_ids(fn)
        for call in _module_calls(fn):
            if id(call) in offloaded:
                continue
            out.append("Tools." + fn.name + " line " + str(call.lineno)
                       + " -> bare " + call.func.value.id + "." + call.func.attr)
        for call in _calls_in_own_body(fn):
            f = call.func
            if not (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                    and f.value.id == "self"):
                continue
            if f.attr in risky:
                out.append("Tools." + fn.name + " line " + str(call.lineno)
                           + " -> sync helper self." + f.attr + " (blocks)")
    return out


def sync_public_tools(source: str = None) -> list:
    """Public tool methods that are plain def, so OWUI calls them inline."""
    cls = _tools_class(_parse(source))
    if cls is None:
        return ["no Tools class"]
    return [fn.name for fn in _methods(cls)
            if not fn.name.startswith("_")
            and not isinstance(fn, ast.AsyncFunctionDef)]


class StaticGuardTests(unittest.TestCase):
    """The shipped tool must contain no loop-blocking shape."""

    def test_no_public_tool_is_a_plain_def(self):
        offenders = sync_public_tools()
        assert not offenders, (
            "these public tools are plain def, so Open WebUI awaits them inline "
            "on the event loop and every HTTP call freezes the UI: " + ", ".join(offenders)
        )

    def test_no_blocking_call_runs_on_the_event_loop(self):
        offenders = loop_blockers()
        assert not offenders, (
            "these run on the event loop; hand them to asyncio.to_thread: "
            + "; ".join(offenders)
        )

    def test_the_tool_offloads_all_three_hops(self):
        """Count the offloads by VALUE, not by the presence of a name.

        The pre-fix file also contained the text `requests.post` and
        `requests.get`; a substring check would have passed on the broken code.
        This counts Call nodes that are actually arguments of to_thread.
        """
        cls = _tools_class(_parse())
        offloaded = []
        for fn in _methods(cls):
            if isinstance(fn, ast.AsyncFunctionDef):
                for node in ast.walk(fn):
                    if (isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Attribute)
                            and node.func.attr == "to_thread"):
                        target = node.args[0]
                        offloaded.append(getattr(target, "attr", getattr(target, "id", "?")))
        assert sorted(offloaded) == ["get", "get", "post"], (
            "expected the submit, the poll and the diff fetch each handed to "
            "asyncio.to_thread; found " + repr(offloaded)
        )


class StaticGuardControlTests(unittest.TestCase):
    """Prove the static detector FIRES. Without these, green means nothing."""

    def test_it_flags_a_bare_blocking_call_in_an_async_body(self):
        src = _src(
            "import requests",
            "class Tools:",
            "    async def bad(self):",
            "        return requests.post(URL)",
        )
        found = loop_blockers(src)
        assert len(found) == 1, found
        assert "Tools.bad" in found[0] and "requests.post" in found[0]

    def test_it_accepts_an_offloaded_call_and_a_pure_helper(self):
        src = _src(
            "import asyncio",
            "import requests",
            "class Tools:",
            "    def _h(self):",
            "        return {'k': 1}",
            "    async def good(self):",
            "        return await asyncio.to_thread(requests.post, URL,",
            "                                      headers=self._h())",
        )
        assert loop_blockers(src) == []

    def test_it_flags_an_async_body_calling_a_sync_helper_that_blocks(self):
        """The exact shipped defect: a plain def helper called inline from async."""
        src = _src(
            "import requests",
            "class Tools:",
            "    def _fetch(self, t):",
            "        return requests.get(URL + t)",
            "    async def bad(self):",
            "        return self._fetch('t1')",
        )
        found = loop_blockers(src)
        assert len(found) == 1, found
        assert "sync helper self._fetch" in found[0]

    def test_it_flags_a_plain_def_public_tool(self):
        src = _src(
            "class Tools:",
            "    def bad(self):",
            "        return 1",
        )
        assert sync_public_tools(src) == ["bad"]


class LoopStaysResponsiveTests(unittest.TestCase):
    """Dynamic: measure the loop, do not infer it from the source."""

    SLOW_CALL_S = 0.30
    TICK_S = 0.02

    @staticmethod
    def _load():
        spec = importlib.util.spec_from_file_location("pi_harness_async_guard", TOOL_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @classmethod
    def _measure(cls, coro):
        """Worst heartbeat gap observed while `coro` runs on the same loop."""
        async def main():
            gaps, stop = [], {"v": False}

            async def heartbeat():
                last = time.perf_counter()
                while not stop["v"]:
                    await REAL_ASYNCIO_SLEEP(cls.TICK_S)
                    now = time.perf_counter()
                    gaps.append(now - last)
                    last = now

            task = asyncio.create_task(heartbeat())
            await REAL_ASYNCIO_SLEEP(2 * cls.TICK_S)
            try:
                result = await coro
            finally:
                stop["v"] = True
                await task
            return result, (max(gaps) if gaps else 0.0)

        return asyncio.run(main())

    def _install_fake_gateway(self, module, *, slow_reads: bool):
        """A fake gateway whose blocking read takes SLOW_CALL_S."""
        slow = self.SLOW_CALL_S

        class Response:
            def __init__(self, code, payload):
                self.status_code = code
                self._payload = payload
                self.text = "{}"

            def json(self):
                return self._payload

        class Fake:
            RequestException = Exception

            def post(self, url, **kwargs):
                if slow_reads:
                    time.sleep(slow * 0.2)
                return Response(201, {"task_id": "t1"})

            def get(self, url, **kwargs):
                if slow_reads:
                    time.sleep(slow)
                if url.endswith("/diff"):
                    return Response(200, {"diff": "+++ b/x", "truncated": False})
                return Response(200, {"status": "succeeded", "meta": {}})

        module.requests = Fake()

    def _configured_tool(self, module):
        tools = module.Tools()
        tools.valves = module.Tools.Valves(
            GATEWAY_URL="http://gw:8095", API_KEY="k" * 16, TIMEOUT_S=10, POLL_INTERVAL_S=1
        )
        return tools

    def test_pi_run_task_leaves_the_loop_responsive(self):
        module = self._load()
        self._install_fake_gateway(module, slow_reads=True)
        report, stall = self._measure(
            self._configured_tool(module).pi_run_task("do a thing")
        )
        assert "Status: succeeded" in report
        assert stall < self.SLOW_CALL_S / 3, (
            "pi_run_task blocked the event loop for " + str(round(stall, 2))
            + "s; Open WebUI would be frozen for the whole run, because every "
            "chat SSE stream and the healthcheck share this one loop"
        )

    def test_the_measurement_can_detect_blocking(self):
        """NEGATIVE CONTROL: a deliberately blocking coroutine MUST be caught.

        Without this, a broken heartbeat would make the test above pass on a
        blocking tool - the D-82 failure, which this project has now had four
        times.
        """
        async def blocks():
            time.sleep(self.SLOW_CALL_S)
            return "blocked"

        _, stall = self._measure(blocks())
        assert stall >= self.SLOW_CALL_S / 2, (
            "the heartbeat failed to observe a " + str(self.SLOW_CALL_S)
            + "s block (measured " + str(round(stall, 2)) + "s), so the "
            "responsiveness test cannot fail and proves nothing"
        )

    def test_the_correct_shape_is_not_flagged(self):
        """POSITIVE CONTROL: an offloaded call must NOT read as a stall."""
        async def offloaded():
            return await asyncio.to_thread(time.sleep, self.SLOW_CALL_S)

        _, stall = self._measure(offloaded())
        assert stall < self.SLOW_CALL_S / 3, (
            "asyncio.to_thread itself registered a " + str(round(stall, 2))
            + "s stall, so the instrument is measuring something other than blocking"
        )
