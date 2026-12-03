"""Tests for the prompt-response / disposition handling in gateway/pi_rpc.py.

WRITTEN BEFORE THE IMPLEMENTATION. That is deliberate: runs 418 and 419 in this
project were both caused by tests that asserted a shape the code did not
actually produce. For this change the shape is known (FACTS.md F-32) and these
tests encode it directly.

TWO OF THESE TESTS WERE WRONG IN THEIR FIRST VERSION — recorded, not quietly
rewritten. `test_T22_handled_returns_immediately` and its T-23 twin used a
finite transport, so `read()` returned b"" and the loop broke on EOF immediately.
The assertions would have passed with **no early-exit code at all** — exactly the
run-418/419 failure mode, reproduced in the very commit meant to avoid it.
They now use `EndlessTransport` (a live Pi holding the pipe open) with
`deadline_s=1000` and a clock that advances 1.0 per read: without the early exit
the loop needs ~1000 iterations, and the test asserts fewer than 10. A test that
cannot fail is not evidence.

THE PROBLEM THESE TESTS DESCRIBE
--------------------------------
A `prompt` command is answered with a `response` record. Measured (run 420):

    {"id":"contract-1","type":"response","command":"prompt","success":true,
     "data":{"disposition":"started"}}

`disposition` is `"started" | "queued" | "handled"`. Per the pi RPC docs, quoted
in STATUS.md §3:

    "If it is `handled`, no run started for this prompt, so don't wait for
     `agent_settled`."

Before this change the parser had no `response` branch at all, so:

  * `success: false`   -> waited for a settle that would never come -> `timed_out`
  * `"handled"`        -> same -> `timed_out`
  * `"queued"`         -> worked, but by accident

`timed_out` is a wrong *reason*: it says "we gave up waiting", when the truth is
"you never started". Those need different messages and different operator action.
It is the same defect class as reading the stop reason from `agent_settled`: a
status that cannot distinguish two very different situations.

NOTE ON CORRELATION: every test that wants a response to *count* calls
`expect_request_id(REQUEST_ID)` first, mirroring what `run()` does. A response
carrying an id we never sent is ignored — which is the point of the two
"foreign id" tests.

Test-plan IDs: T-22 (`handled`), T-23 (`success:false`).
"""

import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import pi_rpc  # noqa: E402


# ── measured shapes (FACTS.md F-29, F-30, F-32) ────────────────────────────

REQUEST_ID = "req-test-1"


def prompt_response(success=True, disposition="started", error=None, request_id=REQUEST_ID):
    """The `response` record Pi emits for a `prompt` command. F-32."""
    rec = {
        "type": "response",
        "command": "prompt",
        "success": success,
    }
    if request_id:
        rec["id"] = request_id
    if success:
        rec["data"] = {"disposition": disposition}
    elif error is not None:
        rec["error"] = error
    return rec


def assistant_message_end(stop="stop"):
    """The assistant `message_end` record. F-30."""
    return {
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": "STUB-OK"}],
            "stopReason": stop,
            "rawStopReason": stop,
        },
    }


def settled(aborted=False):
    """The terminal record. Carries no stop reason. F-30."""
    return {"type": "agent_settled", "aborted": aborted}


def parser_with_id(request_id=REQUEST_ID):
    """A parser that expects OUR id, as `run()` sets up."""
    p = pi_rpc.PiEventParser()
    p.expect_request_id(request_id)
    return p


class FakeTransport:
    """Pre-scripted byte chunks, then EOF. Same contract as the main suite."""

    def __init__(self, chunks, exit_code=0):
        self._chunks = list(chunks)
        self.written = []
        self.exit_code = exit_code

    def write(self, data: bytes) -> None:
        self.written.append(data)

    def read(self) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def sent_commands(self):
        return [json.loads(l) for l in b"".join(self.written).split(b"\n") if l.strip()]


class EndlessTransport:
    """Yields its chunks, then blank lines forever — never EOF.

    Models the case that actually matters: Pi is alive and holding the pipe open
    because it is waiting for something that will never come. A finite transport
    makes every early-exit test vacuous, because `read()` returning b"" breaks
    the loop regardless of what the code does. See the module docstring.
    """

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.written = []
        self.exit_code = None

    def write(self, data: bytes) -> None:
        self.written.append(data)

    def read(self) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        return b"\n"  # a blank line: a real byte, not EOF, and not a record

    def sent_commands(self):
        return [json.loads(l) for l in b"".join(self.written).split(b"\n") if l.strip()]


class CountingClock:
    """Advances by `step` on each call and counts calls."""

    def __init__(self, step=1.0):
        self._t = 0.0
        self._step = step
        self.calls = 0

    def __call__(self):
        self.calls += 1
        self._t += self._step
        return self._t


def as_chunks(records):
    return [json.dumps(r).encode("utf-8") + b"\n" for r in records]


# ── parser: the response branch ────────────────────────────────────────────


class PromptResponseParsingTests(unittest.TestCase):
    def test_disposition_started_is_recorded(self):
        p = parser_with_id()
        p.observe(prompt_response(disposition="started"))
        self.assertEqual(p.disposition, "started")
        self.assertFalse(p.run_will_not_start())

    def test_disposition_queued_is_recorded_and_is_not_terminal(self):
        """`queued` means a run IS coming. Waiting is correct."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="queued"))
        self.assertEqual(p.disposition, "queued")
        self.assertFalse(p.run_will_not_start())

    def test_T22_handled_means_no_run_started(self):
        """T-22. The docs are explicit: don't wait for agent_settled."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="handled"))
        self.assertEqual(p.disposition, "handled")
        self.assertTrue(p.run_will_not_start())

    def test_T23_success_false_means_the_command_was_rejected(self):
        """T-23. A rejected command never starts a run either."""
        p = parser_with_id()
        p.observe(prompt_response(success=False, error="Model not found: bad/model"))
        self.assertTrue(p.run_will_not_start())
        self.assertIn("Model not found", p.prompt_error)

    def test_success_false_without_an_error_string_still_stops(self):
        """Absence of a message must not become a hang."""
        p = parser_with_id()
        p.observe(prompt_response(success=False))
        self.assertTrue(p.run_will_not_start())
        self.assertTrue(p.prompt_error)  # a fallback string, never empty

    def test_an_unknown_disposition_keeps_waiting(self):
        """Fail-open here, deliberately.

        Abandoning a run that might be about to start is worse than waiting a
        little longer. Only the two *measured* no-run cases stop early.
        """
        p = parser_with_id()
        p.observe(prompt_response(disposition="something-new"))
        self.assertEqual(p.disposition, "something-new")
        self.assertFalse(p.run_will_not_start())

    def test_a_response_for_another_command_is_ignored(self):
        """Command handling is asynchronous; we correlate by `command`."""
        p = parser_with_id()
        p.observe({"id": REQUEST_ID, "type": "response", "command": "set_model", "success": False})
        self.assertIsNone(p.disposition)
        self.assertFalse(p.run_will_not_start())

    def test_a_response_for_another_id_is_ignored(self):
        """If we sent an id, a response with a different id is not ours."""
        p = parser_with_id()
        p.observe(
            {
                "id": "somebody-else",
                "type": "response",
                "command": "prompt",
                "success": True,
                "data": {"disposition": "handled"},
            }
        )
        self.assertFalse(p.run_will_not_start())

    def test_a_response_with_no_id_is_accepted_when_we_sent_none(self):
        """With no id sent, Pi echoes none; we must still honour the response."""
        p = pi_rpc.PiEventParser()  # no expect_request_id
        p.observe(prompt_response(success=False, request_id=""))
        self.assertTrue(p.run_will_not_start())

    def test_a_response_with_no_id_is_rejected_when_we_sent_one(self):
        """If we sent an id, only a matching id is ours.

        Otherwise a stray unlabelled response could cancel an unrelated run.
        """
        p = parser_with_id()
        p.observe(prompt_response(success=False, request_id=""))
        self.assertFalse(p.run_will_not_start())

    def test_a_matching_id_is_accepted(self):
        p = parser_with_id()
        p.observe(prompt_response(success=False))
        self.assertTrue(p.run_will_not_start())

    def test_response_counts_as_a_known_event_not_an_unknown_one(self):
        """`response` must not inflate unknown_events; it is a protocol record.

        Checked for a response that is OURS and one that is NOT, because both
        paths must return before the unknown-event counter.
        """
        p = parser_with_id()
        p.observe(prompt_response())
        self.assertEqual(p.unknown_events, 0)

        foreign = parser_with_id()
        foreign.observe(prompt_response(request_id="somebody-else"))
        self.assertEqual(foreign.unknown_events, 0)

    def test_first_prompt_response_wins(self):
        """A second response cannot flip a decision already taken."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="handled"))
        p.observe(prompt_response(disposition="started"))
        self.assertTrue(p.run_will_not_start())
        self.assertEqual(p.disposition, "handled")


# ── outcome: the new precedence ────────────────────────────────────────────


class PromptRejectionOutcomeTests(unittest.TestCase):
    def _decide(self, parser, exit_code=0, timed_out=False, cancelled=False):
        return parser.outcome(
            exit_code=exit_code,
            stderr_text="",
            timed_out=timed_out,
            cancelled=cancelled,
            duration_s=0.1,
        )

    def test_T22_handled_reports_failed_not_timed_out(self):
        """THE POINT OF THIS CHANGE.

        Before: no settled event -> the deadline expires -> `timed_out`, which
        reads as "the agent ran too long". Truth: "no run ever started".
        """
        p = parser_with_id()
        p.observe(prompt_response(disposition="handled"))
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertNotEqual(out.status, pi_rpc.STATUS_TIMED_OUT)
        self.assertIn("handled", out.exit_reason)
        self.assertFalse(out.settled_seen)
        self.assertEqual(out.disposition, "handled")

    def test_T23_success_false_reports_failed_with_the_error_text(self):
        p = parser_with_id()
        p.observe(prompt_response(success=False, error="Model not found: bad/model"))
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("Model not found", out.exit_reason)

    def test_a_definite_rejection_beats_a_deadline(self):
        """Ordering test.

        A rejection is an answer; a deadline is the absence of one. If both are
        somehow set, report the answer. (In practice the loop breaks early on a
        rejection, so they cannot co-occur — this pins the precedence anyway.)
        """
        p = parser_with_id()
        p.observe(prompt_response(disposition="handled"))
        out = self._decide(p, timed_out=True)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("handled", out.exit_reason)

    def test_cancellation_still_beats_a_rejection(self):
        """The operator asked us to stop; that is why we stopped."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="handled"))
        out = self._decide(p, cancelled=True)
        self.assertEqual(out.status, pi_rpc.STATUS_CANCELLED)

    def test_started_then_settled_is_still_success(self):
        """Regression: the normal path must be untouched by this change."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="started"))
        p.observe(assistant_message_end("stop"))
        p.observe(settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)
        self.assertEqual(out.stop_reason, "stop")

    def test_queued_then_settled_is_success(self):
        """`queued` is not an error; the run starts a little later."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="queued"))
        p.observe(assistant_message_end("stop"))
        p.observe(settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)

    def test_handled_metadata_records_the_reason(self):
        """A rejection must be auditable from stored metadata alone."""
        p = parser_with_id()
        p.observe(prompt_response(disposition="handled"))
        meta = self._decide(p).as_metadata()
        self.assertEqual(meta["status"], "failed")
        self.assertIn("handled", meta["exit_reason"])
        self.assertEqual(meta["disposition"], "handled")


# ── session: early exit must not wait for the deadline ─────────────────────


class EarlyExitTests(unittest.TestCase):
    def test_T22_handled_returns_immediately(self):
        """The loop must break on the response, not spin until the deadline.

        EndlessTransport: after the response, the transport is a live Pi holding
        the pipe open. A correct implementation breaks in ~2 iterations; the
        broken one needs ~1000 (deadline_s=1000, clock step 1.0).
        """
        clock = CountingClock(step=1.0)
        t = EndlessTransport(as_chunks([prompt_response(disposition="handled")]))
        out = pi_rpc.PiRpcSession(t, clock=clock).run(
            "x", deadline_s=1000, request_id=REQUEST_ID
        )
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertNotEqual(out.status, pi_rpc.STATUS_TIMED_OUT)
        self.assertIn("handled", out.exit_reason)
        self.assertLess(clock.calls, 10, "loop did not exit early on `handled`")

    def test_T23_rejected_command_returns_immediately(self):
        clock = CountingClock(step=1.0)
        t = EndlessTransport(as_chunks([prompt_response(success=False, error="bad model")]))
        out = pi_rpc.PiRpcSession(t, clock=clock).run(
            "x", deadline_s=1000, request_id=REQUEST_ID
        )
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("bad model", out.exit_reason)
        self.assertLess(clock.calls, 10, "loop did not exit early on success:false")

    def test_without_the_early_exit_the_loop_would_run_to_the_deadline(self):
        """Control case, so the two tests above are not vacuous.

        A `started` disposition with no settled event and an endless transport
        MUST run to the deadline. If this test ever stops reporting TIMED_OUT,
        the early-exit guard has grown too broad and is abandoning live runs.
        """
        clock = CountingClock(step=1.0)
        t = EndlessTransport(as_chunks([prompt_response(disposition="started")]))
        out = pi_rpc.PiRpcSession(t, clock=clock).run(
            "x", deadline_s=5, request_id=REQUEST_ID
        )
        self.assertEqual(out.status, pi_rpc.STATUS_TIMED_OUT)
        self.assertGreaterEqual(clock.calls, 5, "the control case did not actually wait")

    def test_the_request_id_is_actually_sent(self):
        """Correlation only works if we send the id. F-32 depends on it."""
        t = FakeTransport([])
        s = pi_rpc.PiRpcSession(t, clock=lambda: 0.0)
        s.run("hello", deadline_s=10, request_id=REQUEST_ID)
        cmd = t.sent_commands()[0]
        self.assertEqual(cmd["id"], REQUEST_ID)
        self.assertEqual(cmd["message"], "hello")
        self.assertNotIn("text", cmd)

    def test_no_request_id_means_no_id_field(self):
        """Absent an id, we must not invent one."""
        t = FakeTransport([])
        s = pi_rpc.PiRpcSession(t, clock=lambda: 0.0)
        s.run("hello", deadline_s=10)
        cmd = t.sent_commands()[0]
        self.assertNotIn("id", cmd)

    def test_records_in_the_same_chunk_as_the_rejection_are_still_processed(self):
        """Early exit must not discard records already read in that chunk.

        Both records are in ONE chunk, because that is the case where they can
        genuinely coexist. A record in a later chunk is intentionally not read:
        once Pi says no run will start, draining is pointless.
        """
        both = json.dumps(prompt_response(disposition="handled")).encode() + b"\n"
        both += json.dumps({"type": "agent_start"}).encode() + b"\n"
        t = FakeTransport([both])
        out = pi_rpc.PiRpcSession(t, clock=lambda: 0.0).run(
            "x", deadline_s=10, request_id=REQUEST_ID
        )
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertEqual(out.event_count, 2)

    def test_started_still_waits_for_the_settled_event(self):
        """Regression: a `started` response must NOT short-circuit the run."""
        records = [
            prompt_response(disposition="started"),
            assistant_message_end("stop"),
            settled(),
        ]
        t = FakeTransport(as_chunks(records))
        out = pi_rpc.PiRpcSession(t, clock=lambda: 0.0).run(
            "x", deadline_s=1000, request_id=REQUEST_ID
        )
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)
        self.assertTrue(out.settled_seen)


if __name__ == "__main__":
    unittest.main(verbosity=2)
