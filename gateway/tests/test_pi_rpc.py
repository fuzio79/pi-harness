"""Tests for gateway/pi_rpc.py — the Pi RPC protocol layer.

No network, no Docker, no model, no container. Everything here drives the parser
over an in-memory transport, so these tests are fast and free.

WHY THIS FILE WAS REWRITTEN
---------------------------
The previous suite was green (39 passed, CI run 416) while the module under test
had three defects that would have broken every real task. It was green because
the tests asserted invented event shapes:

  * `test_prompt_is_sent_as_jsonl_command` asserted `cmds[0]["text"] == "hello"`.
    Pi's field is `message`. The test proved the defect, not the behaviour.
  * Stop-reason tests fed `{"type": "agent_settled", "stopReason": "end_turn"}`.
    Real `agent_settled` records carry no stop reason at all, so those tests
    exercised a shape that never occurs and never touched the real one.

The fix is not more careful reading; it is to pin the shapes Pi actually emits.
`RUN_416_TRANSCRIPT` below is a verbatim replay of the records captured in CI run
416 (commit 9b6e4d3, job `contract`, Pi 1.4.0), and the transcript tests drive the
parser through them in order. A future Pi change that alters a shape now fails
here, loudly, instead of being silently misread in production.

A NOTE ON HELPER NAMES
----------------------
Do not name a TestCase helper `_outcome`. unittest.TestCase assigns its own
`_Outcome` object to `self._outcome` when the test runs, so a method of that name
is silently replaced and every call raises
`TypeError: '_Outcome' object is not callable`. That cost CI run 419. The same
hazard applies to any name unittest already uses on the instance (e.g. `_type`,
`_result`, `_err`). Hence `_decide`.

Test-plan IDs from PLAN.md are kept where they map:

    T-11  happy path: settled observed, success from the assistant stop reason
    T-12  agent_end WITHOUT agent_settled must NOT count as completion
    T-13  assistant `error` stop reason with exit code 0 is a FAILURE
    T-14  `aborted` is not success
    T-15  `length` (truncated) is not success
    T-16  unknown event types are tolerated
    T-17  required event missing entirely -> clear failure, not silent success
    T-19  cancellation mid-run
    T-20  wall-clock timeout
    T-21  unexpected exit (EOF with no settle)

Run with:
    python -m pytest gateway/tests/test_pi_rpc.py -v
    python -m unittest discover -s gateway/tests -v      # stdlib-only fallback
"""

import json
import os
import sys
import unittest

# Import by path: gateway/ is not necessarily a package on sys.path, and the
# test must run from a plain checkout with no install step.
_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import pi_rpc  # noqa: E402


# ── the measured shapes ────────────────────────────────────────────────────
#
# CI run 416, commit 9b6e4d3, job `contract`. Copied from the job log. Long
# string fields are truncated only where the content is irrelevant to the parser
# (the system prompt preamble); every field the parser reads is verbatim.
#
# Keeping this as data, rather than constructing records inline per test, is the
# point: one authoritative description of the wire format, and the tests read
# from it. If Pi changes, this constant is what gets corrected.

PROMPT_TEXT = "Reply with the single word STUB-OK. Do not use any tools."

_SYSTEM_PREAMBLE = (
    "You are an expert coding assistant operating inside pi, a coding agent "
    "harness. You help users by reading files, executing commands, editing "
    "code, and writing new files."
)

_USAGE = {
    "input": 0,
    "output": 0,
    "cacheRead": 0,
    "cacheWrite": 0,
    "totalTokens": 0,
    "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "total": 0},
}

#: The assistant message as it appears in BOTH message_end and turn_end.
ASSISTANT_DONE = {
    "role": "assistant",
    "content": [{"type": "text", "text": "STUB-OK"}],
    "api": "openai-completions",
    "provider": "pi-proxy",
    "model": "deepseek-v4.1-flash",
    "usage": _USAGE,
    "stopReason": "stop",
    "timestamp": 1793713399029,
    "responseId": "stub-1",
    "rawStopReason": "stop",
    "durationMs": 31,
    "thinkingLevel": "off",
}

RUN_416_TRANSCRIPT = [
    # The command response. `message` was the accepted field; disposition says a
    # run started.
    {
        "id": "contract-1",
        "type": "response",
        "command": "prompt",
        "success": True,
        "data": {"disposition": "started"},
    },
    {"type": "agent_start"},
    {"type": "turn_start"},
    {
        "type": "message_start",
        "message": {
            "role": "system",
            "content": "",
            "sections": {"preamble": _SYSTEM_PREAMBLE, "tools": "<tools>..."},
        },
    },
    {
        "type": "message_end",
        "message": {
            "role": "system",
            "content": "",
            "sections": {"preamble": _SYSTEM_PREAMBLE, "tools": "<tools>..."},
        },
    },
    {
        "type": "message_start",
        "message": {
            "role": "user",
            "content": [{"type": "text", "text": PROMPT_TEXT}],
            "timestamp": 1793713399018,
        },
    },
    {
        "type": "message_end",
        "message": {
            "role": "user",
            "content": [{"type": "text", "text": PROMPT_TEXT}],
            "timestamp": 1793713399018,
        },
    },
    # In flight: stopReason is the literal "pending".
    {
        "type": "message_start",
        "message": {
            "role": "assistant",
            "content": [],
            "api": "openai-completions",
            "provider": "pi-proxy",
            "model": "deepseek-v4.1-flash",
            "usage": _USAGE,
            "stopReason": "pending",
            "timestamp": 1793713399029,
        },
    },
    {
        "type": "message_update",
        "usage": _USAGE,
        "assistantMessageEvent": {"type": "text_start", "contentIndex": 0},
    },
    {
        "type": "message_update",
        "usage": _USAGE,
        "assistantMessageEvent": {
            "type": "text_delta",
            "contentIndex": 0,
            "delta": "STUB-OK",
        },
    },
    {
        "type": "message_update",
        "usage": _USAGE,
        "assistantMessageEvent": {
            "type": "text_end",
            "contentIndex": 0,
            "content": "STUB-OK",
        },
    },
    {"type": "message_end", "message": ASSISTANT_DONE},
    {"type": "turn_end", "message": ASSISTANT_DONE, "toolResults": []},
    {"type": "agent_end", "messages": [ASSISTANT_DONE]},
    # The terminal event. Note what is NOT here: no stopReason, no message.
    {"type": "agent_settled", "aborted": False},
]


def as_chunks(records):
    """One JSONL record per chunk, mirroring how the driver reads a pipe."""
    return [json.dumps(r).encode("utf-8") + b"\n" for r in records]


# ── test transport ─────────────────────────────────────────────────────────


class FakeTransport:
    """Yields pre-scripted byte chunks, then EOF.

    Mirrors the tiny contract PiRpcSession needs: write(bytes) and read()->bytes
    with b"" meaning EOF. No sockets, no threads, no timing.
    """

    def __init__(self, chunks, exit_code=0, read_exc=None):
        self._chunks = list(chunks)
        self.written = []
        self.exit_code = exit_code
        self._read_exc = read_exc

    def write(self, data: bytes) -> None:
        self.written.append(data)

    def read(self) -> bytes:
        if self._read_exc is not None:
            raise self._read_exc
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    # convenience for assertions
    def sent_commands(self):
        return [json.loads(line) for line in b"".join(self.written).split(b"\n") if line.strip()]


class FakeClock:
    """Monotonic clock that advances a fixed amount on every call.

    Lets a timeout test run instantly instead of sleeping. Each call advances,
    so a loop that polls the clock will hit the deadline deterministically.
    """

    def __init__(self, step=1.0):
        self._t = 0.0
        self._step = step

    def __call__(self):
        self._t += self._step
        return self._t


def record(**fields) -> bytes:
    """A JSONL record as bytes, LF-terminated."""
    return json.dumps(fields).encode("utf-8") + b"\n"


# ── framing ────────────────────────────────────────────────────────────────


class FrameReaderTests(unittest.TestCase):
    def test_single_record(self):
        r = pi_rpc.FrameReader()
        out = list(r.feed(record(type="x", n=1)))
        self.assertEqual(out, [{"type": "x", "n": 1}])

    def test_split_across_chunks(self):
        """A record delivered in three pieces must still parse as one."""
        r = pi_rpc.FrameReader()
        whole = record(type="agent_settled")
        got = []
        for i in range(0, len(whole), 5):
            got.extend(r.feed(whole[i : i + 5]))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["type"], "agent_settled")

    def test_multiple_records_one_chunk(self):
        r = pi_rpc.FrameReader()
        got = list(r.feed(record(type="a") + record(type="b") + record(type="c")))
        self.assertEqual([g["type"] for g in got], ["a", "b", "c"])

    def test_crlf_tolerated(self):
        """One optional preceding CR is stripped, per the docs."""
        r = pi_rpc.FrameReader()
        got = list(r.feed(b'{"type":"a"}\r\n'))
        self.assertEqual(got, [{"type": "a"}])

    def test_blank_lines_ignored(self):
        r = pi_rpc.FrameReader()
        got = list(r.feed(b"\n\n" + record(type="a") + b"\n"))
        self.assertEqual(len(got), 1)
        self.assertEqual(r.parse_errors, 0)

    def test_partial_record_not_yielded(self):
        """No terminating LF means the record is still in flight."""
        r = pi_rpc.FrameReader()
        got = list(r.feed(b'{"type":"a"}'))
        self.assertEqual(got, [])

    def test_malformed_json_counted_not_fatal(self):
        r = pi_rpc.FrameReader()
        got = list(r.feed(b"{not json}\n" + record(type="ok")))
        self.assertEqual([g["type"] for g in got], ["ok"])
        self.assertEqual(r.parse_errors, 1)

    def test_non_dict_record_counted(self):
        r = pi_rpc.FrameReader()
        got = list(r.feed(b"[1,2,3]\n"))
        self.assertEqual(got, [])
        self.assertEqual(r.parse_errors, 1)

    def test_unicode_separators_do_not_split_record(self):
        """THE HAZARD (F-22).

        U+2028 (line separator) and U+2029 (paragraph separator) are legal
        inside a JSON string. `str.splitlines()` and `readline()` treat them as
        boundaries and would split this single record into three, producing
        parse errors and a lost event.

        A byte-level LF split must keep it intact.
        """
        payload = '{"type":"message_end","text":"a\u2028b\u2029c"}'
        raw = payload.encode("utf-8") + b"\n"

        r = pi_rpc.FrameReader()
        got = list(r.feed(raw))

        self.assertEqual(len(got), 1, "record was split on a Unicode separator")
        self.assertEqual(got[0]["text"], "a\u2028b\u2029c")
        self.assertEqual(r.parse_errors, 0)

        # Demonstrate the failure mode this prevents, so the reason is not lost.
        self.assertEqual(
            len(payload.splitlines()),
            3,
            "splitlines() should have split this into 3 - if not, the hazard "
            "changed and this test needs revisiting",
        )


# ── stop reason extraction (the shape that actually arrives) ───────────────


class StopReasonTests(unittest.TestCase):
    def test_verbatim_run416_message_end(self):
        """The exact message_end payload from run 416 resolves to "stop"."""
        self.assertEqual(pi_rpc.extract_stop_reason(ASSISTANT_DONE), "stop")

    def test_raw_stop_reason_is_the_fallback(self):
        """`rawStopReason` is the provider's own spelling, used only when
        stopReason is missing."""
        payload = {"role": "assistant", "rawStopReason": "length"}
        self.assertEqual(pi_rpc.extract_stop_reason(payload), "length")

    def test_pending_is_not_an_outcome(self):
        """`"pending"` marks a response still in flight (run 416 message_start).

        Returning it would let a half-finished response be scored as finished.
        """
        self.assertIsNone(
            pi_rpc.extract_stop_reason({"role": "assistant", "stopReason": "pending"})
        )

    def test_pending_falls_through_to_a_settled_raw_reason(self):
        payload = {"stopReason": "pending", "rawStopReason": "stop"}
        self.assertEqual(pi_rpc.extract_stop_reason(payload), "stop")

    def test_absent_returns_none(self):
        """None means 'unknown', and unknown fails the task. It must not
        default to a success value."""
        self.assertIsNone(pi_rpc.extract_stop_reason({"content": "hi"}))

    def test_empty_string_is_none(self):
        self.assertIsNone(pi_rpc.extract_stop_reason({"stopReason": ""}))

    def test_non_string_is_none(self):
        self.assertIsNone(pi_rpc.extract_stop_reason({"stopReason": 42}))

    def test_snake_case_is_not_accepted(self):
        """The speculative spellings are gone on purpose.

        `stop_reason` was one of four guesses from before the shape was known.
        A parser that still accepts it would mask a genuine wire-format change.
        """
        self.assertIsNone(pi_rpc.extract_stop_reason({"stop_reason": "error"}))
        self.assertIsNone(pi_rpc.extract_stop_reason({"finish_reason": "stop"}))


class MessagePayloadTests(unittest.TestCase):
    def test_reads_the_message_key(self):
        rec = {"type": "message_end", "message": ASSISTANT_DONE}
        self.assertIs(pi_rpc.message_payload(rec), ASSISTANT_DONE)

    def test_absent_is_none(self):
        self.assertIsNone(pi_rpc.message_payload({"type": "agent_settled"}))

    def test_data_key_is_not_probed(self):
        """`data` appears on command *responses*, not on message records. It was
        removed from the probe list so a response can never be mistaken for a
        message."""
        rec = {"type": "response", "data": {"disposition": "started"}}
        self.assertIsNone(pi_rpc.message_payload(rec))


# ── streaming deltas ───────────────────────────────────────────────────────


class DeltaTests(unittest.TestCase):
    def _update(self, event):
        return {"type": "message_update", "usage": _USAGE, "assistantMessageEvent": event}

    def test_verbatim_run416_text_delta(self):
        rec = self._update({"type": "text_delta", "contentIndex": 0, "delta": "STUB-OK"})
        self.assertEqual(pi_rpc.extract_delta(rec), "STUB-OK")

    def test_text_end_does_not_double_count(self):
        """`text_end` carries the whole block. Appending it would duplicate the
        text already accumulated from deltas."""
        rec = self._update({"type": "text_end", "contentIndex": 0, "content": "STUB-OK"})
        self.assertEqual(pi_rpc.extract_delta(rec), "")

    def test_text_start_contributes_nothing(self):
        rec = self._update({"type": "text_start", "contentIndex": 0})
        self.assertEqual(pi_rpc.extract_delta(rec), "")

    def test_message_update_without_assistant_event_is_ignored(self):
        self.assertEqual(pi_rpc.extract_delta({"type": "message_update"}), "")


# ── outcome decisions (the security-relevant part) ─────────────────────────


def _assistant(stop):
    return {"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": stop}}


def _settled(aborted=False):
    return {"type": "agent_settled", "aborted": aborted}


class OutcomeTests(unittest.TestCase):
    # NOTE: this helper is `_decide`, not `_outcome`. unittest.TestCase stores
    # its own `_Outcome` object on `self._outcome`, which replaces any method of
    # that name. See the module docstring.
    def _decide(self, parser, exit_code=0, timed_out=False, cancelled=False):
        return parser.outcome(
            exit_code=exit_code,
            stderr_text="",
            timed_out=timed_out,
            cancelled=cancelled,
            duration_s=1.0,
        )

    def test_T11_happy_path_succeeds_from_the_assistant_stop_reason(self):
        """T-11. Success comes from message_end's stopReason, via the settled
        event's presence. The settled event itself carries no stop reason."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)
        self.assertEqual(out.stop_reason, "stop")
        self.assertTrue(out.settled_seen)

    def test_T12_agent_end_alone_is_not_completion(self):
        """T-12: the trap. Repeated agent_end with exit code 0 must NOT pass."""
        p = pi_rpc.PiEventParser()
        p.observe({"type": "agent_end"})
        p.observe({"type": "agent_end"})
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertFalse(out.settled_seen)
        self.assertIn("agent_settled", out.exit_reason)

    def test_T13_error_stop_with_exit_zero_is_failure(self):
        """T-13: exit code 0 does not rescue an errored response."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("error"))
        p.observe(_settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("error", out.exit_reason)

    def test_T14_aborted_stop_reason_is_not_success(self):
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("aborted"))
        p.observe(_settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)

    def test_T15_length_is_not_success(self):
        """T-15: a truncated response is a failure, not a finished task."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("length"))
        p.observe(_settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("token limit", out.exit_reason)

    def test_unknown_stop_reason_fails_closed(self):
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("some_new_value"))
        p.observe(_settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("unrecognised", out.exit_reason)

    def test_settled_without_stop_reason_fails_closed(self):
        """A settled event with no assistant message is not success.

        This is the exact defect the old code had, inverted: it read the stop
        reason from here and therefore failed every run. Now the absence of a
        stop reason is correctly indistinguishable from 'unknown'.
        """
        p = pi_rpc.PiEventParser()
        p.observe(_settled())
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("stop reason", out.exit_reason)

    def test_T20_timeout_beats_a_settled_event(self):
        """T-20: if we stopped for a deadline, that is why, even if a settled
        event happened to arrive. Timeout describes the wall clock, which the
        event stream cannot overrule."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled())
        out = self._decide(p, timed_out=True)
        self.assertEqual(out.status, pi_rpc.STATUS_TIMED_OUT)

    def test_T19_cancel_beats_timeout(self):
        p = pi_rpc.PiEventParser()
        out = self._decide(p, exit_code=137, timed_out=True, cancelled=True)
        self.assertEqual(out.status, pi_rpc.STATUS_CANCELLED)

    def test_T21_unexpected_exit_without_settle(self):
        p = pi_rpc.PiEventParser()
        out = self._decide(p, exit_code=137)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("137", out.exit_reason)

    def test_first_settled_event_wins(self):
        """A second settled event must not overwrite the first outcome."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled(aborted=True))
        p.observe(_settled(aborted=False))
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_CANCELLED)


class AbortedTests(unittest.TestCase):
    """`agent_settled.aborted` is the purpose-built cancellation signal."""

    # `_decide`, not `_outcome` — see the module docstring.
    def _decide(self, parser, timed_out=False):
        return parser.outcome(
            exit_code=0,
            stderr_text="",
            timed_out=timed_out,
            cancelled=False,
            duration_s=1.0,
        )

    def test_aborted_true_is_cancelled(self):
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled(aborted=True))
        self.assertEqual(self._decide(p).status, pi_rpc.STATUS_CANCELLED)

    def test_aborted_beats_an_ok_stop_reason(self):
        """Ordering test: aborted is checked BEFORE the stop reason.

        A run aborted after a turn that ended with stopReason "stop" would other-
        wise be reported as a success, which is the worst possible direction.
        """
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled(aborted=True))
        out = self._decide(p)
        self.assertEqual(out.status, pi_rpc.STATUS_CANCELLED)
        self.assertIn("aborted", out.exit_reason)

    def test_aborted_false_is_not_cancelled(self):
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled(aborted=False))
        self.assertEqual(self._decide(p).status, pi_rpc.STATUS_SUCCEEDED)

    def test_timeout_still_beats_aborted(self):
        """Ordering test: a deadline is reported as a deadline even if the
        settled event also says aborted."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled(aborted=True))
        self.assertEqual(self._decide(p, timed_out=True).status, pi_rpc.STATUS_TIMED_OUT)


# ── tolerating unknown events (T-16) ───────────────────────────────────────


class UnknownEventTests(unittest.TestCase):
    def test_T16_unknown_events_do_not_break_the_run(self):
        p = pi_rpc.PiEventParser()
        p.observe({"type": "something_new"})
        p.observe({"type": "tool_call_start", "tool": "bash"})
        p.observe({"whatever": "no type field"})
        p.observe(_assistant("stop"))
        p.observe({"type": "agent_settled", "aborted": False})

        out = p.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0
        )
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)
        self.assertEqual(out.unknown_events, 3)

    def test_event_type_accepts_alternate_keys(self):
        self.assertEqual(pi_rpc.event_type({"event": "x"}), "x")
        self.assertEqual(pi_rpc.event_type({"kind": "y"}), "y")
        self.assertEqual(pi_rpc.event_type({"name": "z"}), "z")
        self.assertEqual(pi_rpc.event_type({"nope": 1}), "")

    def test_settled_matched_case_insensitively_but_exactly(self):
        p = pi_rpc.PiEventParser()
        p.observe({"type": "AGENT_SETTLED", "aborted": False})
        self.assertIsNotNone(p.settled)

    def test_agent_end_is_not_confused_with_settled(self):
        p = pi_rpc.PiEventParser()
        p.observe({"type": "agent_end"})
        self.assertIsNone(p.settled)
        self.assertTrue(p.agent_end_seen)


class UnknownEventsCountsOnlyUnknownsTests(unittest.TestCase):
    """MEASURED ON THE LIVE STACK (task 05deb78b, deploy e7774e5).

    A run whose every event was KNOWN and expected reported
    `event_count=15 unknown_events=5`, and its event buckets summed to exactly
    15 - so the 5 were not extra events, they were the SAME events double-filed::

        agent_start=1 turn_start=1 response=1 message_start=3 message_update=3
        message_end=3 turn_end=1 agent_end=1 agent_settled=1   (sum = 15)

    The five: the USER message_end takes the early `role != assistant` return
    WITHOUT incrementing, and agent_start / turn_start / agent_end /
    agent_settled each fall through to the generic counter. Every one of those
    is modelled behaviour, so `unknown_events` was measuring absence-of-a-branch,
    not protocol surprise. The field exists to make a FLOOD visible; a run made
    only of known events must therefore read 0.

    `authoritative_text` is the assistant text the parser trusts over the
    deltas, and until this test NOTHING in the suite referenced it - which is
    why a run could produce a correct answer and leave no evidence of that here.
    """

    KNOWN_ONLY = [
        {"type": "response", "command": "prompt", "success": True,
         "data": {"disposition": "started"}},
        {"type": "agent_start"},
        {"type": "turn_start"},
        {"type": "message_start", "message": {"role": "system", "content": ""}},
        {"type": "message_end", "message": {"role": "system", "content": ""}},
        {"type": "message_start", "message": {"role": "user", "content": "hi"}},
        {"type": "message_end", "message": {"role": "user", "content": "hi"}},
        {"type": "message_start", "message": {"role": "assistant", "content": []}},
        {"type": "message_update",
         "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0,
                                   "delta": "READY"}},
        {"type": "message_end", "message": ASSISTANT_DONE},
        {"type": "turn_end", "message": ASSISTANT_DONE},
        {"type": "agent_end"},
        {"type": "agent_settled", "aborted": False},
    ]

    def _parse(self):
        p = pi_rpc.PiEventParser()
        for rec in self.KNOWN_ONLY:
            p.observe(rec)
        return p.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False,
            duration_s=1.0
        )

    def test_a_run_of_only_known_events_reports_zero_unknowns(self):
        out = self._parse()
        with self.subTest(unknown_events=out.unknown_events):
            self.assertEqual(
                out.unknown_events, 0,
                "every event in this run is modelled, so none may be filed as "
                "unknown; a non-zero count here means a branch is MISSING, not "
                "that the protocol surprised us")

    def test_the_assistant_text_is_captured_as_authoritative(self):
        out = self._parse()
        with self.subTest(summary=out.summary):
            self.assertEqual(out.summary, "STUB-OK")
            self.assertTrue(out.summary.strip(), "the run produced NO text")

    def test_the_known_run_still_succeeds(self):
        # The property must not be bought by rejecting the transcript.
        self.assertEqual(self._parse().status, pi_rpc.STATUS_SUCCEEDED)

# ── the regression suite: run 416's actual transcript ──────────────────────


class TranscriptTests(unittest.TestCase):
    """Drive the parser through the records CI actually captured.

    These are the tests that would have caught the three defects. Each asserts a
    property that was broken, using data nobody invented.
    """

    def _parse(self, records):
        p = pi_rpc.PiEventParser()
        for rec in records:
            p.observe(rec)
        return p

    def _decide(self, parser):
        return parser.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=0.21
        )

    def test_full_transcript_settles_as_success(self):
        out = self._decide(self._parse(RUN_416_TRANSCRIPT))
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)
        self.assertEqual(out.stop_reason, "stop")
        self.assertTrue(out.settled_seen)
        self.assertFalse(out.aborted)

    def test_summary_is_the_assistant_text(self):
        out = self._decide(self._parse(RUN_416_TRANSCRIPT))
        self.assertEqual(out.summary, "STUB-OK")

    def test_the_prompt_never_becomes_the_summary(self):
        """Run 416 emits the user message as a message_end.

        Without a role guard the echoed prompt would overwrite the summary, and
        a run that ended before the assistant replied would report the user's own
        instructions back as the agent's output.
        """
        out = self._decide(self._parse(RUN_416_TRANSCRIPT))
        self.assertNotIn(PROMPT_TEXT, out.summary)

    def test_deltas_alone_yield_the_text_when_no_message_end_arrives(self):
        """Fallback path: if the run is cut short after streaming but before
        message_end, the assembled deltas are still usable."""
        truncated = [
            rec
            for rec in RUN_416_TRANSCRIPT
            if not (
                rec.get("type") in ("message_end", "turn_end")
                and isinstance(rec.get("message"), dict)
                and rec["message"].get("role") == "assistant"
            )
        ]
        out = self._decide(self._parse(truncated))
        self.assertEqual(out.summary, "STUB-OK")


# ── session driver end to end ──────────────────────────────────────────────


class SessionTests(unittest.TestCase):
    def test_prompt_uses_the_message_field_not_text(self):
        """THE RUN-414 BUG.

        The old code sent `{"type": "prompt", "text": ...}` and this test
        asserted it, which is why the suite was green while every real prompt
        was rejected. Pi's field is `message` (STATUS.md §3, and run 416).
        """
        t = FakeTransport([record(type="agent_settled", aborted=False)])
        s = pi_rpc.PiRpcSession(t, clock=lambda: 0.0)
        s.run("hello", deadline_s=10)
        cmd = t.sent_commands()[0]
        self.assertEqual(cmd["message"], "hello")
        self.assertNotIn("text", cmd, "the run-414 field must not be sent")

    def test_request_id_is_sent_when_supplied(self):
        """Command handling is asynchronous, so a caller correlates by id."""
        t = FakeTransport([])
        s = pi_rpc.PiRpcSession(t, clock=lambda: 0.0)
        s.send_prompt("hi", request_id="req-7")
        cmd = t.sent_commands()[0]
        self.assertEqual(cmd["id"], "req-7")
        self.assertEqual(cmd["type"], "prompt")

    def test_happy_path_end_to_end(self):
        t = FakeTransport(as_chunks(RUN_416_TRANSCRIPT))
        s = pi_rpc.PiRpcSession(t, clock=lambda: 0.0)
        out = s.run("do a thing", deadline_s=10)
        self.assertEqual(out.status, pi_rpc.STATUS_SUCCEEDED)
        self.assertTrue(out.settled_seen)
        self.assertEqual(out.summary, "STUB-OK")
        self.assertEqual(out.stop_reason, "stop")

    def test_summary_falls_back_to_deltas_when_no_message_end(self):
        chunks = [
            json.dumps(
                {
                    "type": "message_update",
                    "assistantMessageEvent": {"type": "text_delta", "delta": "par"},
                }
            ).encode()
            + b"\n",
            json.dumps(
                {
                    "type": "message_update",
                    "assistantMessageEvent": {"type": "text_delta", "delta": "tial"},
                }
            ).encode()
            + b"\n",
        ]
        t = FakeTransport(chunks)
        out = pi_rpc.PiRpcSession(t, clock=lambda: 0.0).run("x", deadline_s=10)
        self.assertEqual(out.summary, "partial")

    def test_T19_cancellation_mid_run(self):
        """Pipeline has not finished but we were asked to stop."""
        t = FakeTransport(
            [record(type="message_update", text="working")],
        )
        calls = {"n": 0}

        def cancelled():
            calls["n"] += 1
            return calls["n"] > 1  # not on the first check

        out = pi_rpc.PiRpcSession(t, clock=FakeClock(step=0.1)).run(
            "x", deadline_s=100, cancelled=cancelled
        )
        self.assertEqual(out.status, pi_rpc.STATUS_CANCELLED)

    def test_T20_deadline_enforced(self):
        """A transport that never produces a settled event must time out."""
        t = FakeTransport([record(type="message_update", text="a")] * 50)
        out = pi_rpc.PiRpcSession(t, clock=FakeClock(step=1.0)).run(
            "x", deadline_s=3
        )
        self.assertEqual(out.status, pi_rpc.STATUS_TIMED_OUT)

    def test_transport_exception_does_not_raise(self):
        t = FakeTransport([], read_exc=OSError("pipe closed"))
        out = pi_rpc.PiRpcSession(t, clock=lambda: 0.0).run("x", deadline_s=10)
        self.assertEqual(out.status, pi_rpc.STATUS_FAILED)
        self.assertIn("transport", out.stderr_tail.lower())

    def test_stderr_tail_is_bounded(self):
        s = pi_rpc.PiRpcSession(FakeTransport([]), clock=lambda: 0.0)
        big = b"x" * 100_000
        s.note_stderr(big)
        self.assertLessEqual(len(s._stderr_text()), pi_rpc.MAX_STDERR_BYTES)

    def test_stderr_tail_keeps_the_end(self):
        """The useful part of stderr is the tail, not the head."""
        s = pi_rpc.PiRpcSession(FakeTransport([]), clock=lambda: 0.0)
        s.note_stderr(b"A" * 70_000)
        s.note_stderr(b"B" * 70_000)
        text = s._stderr_text()
        self.assertTrue(text.endswith("B"), "tail should end with the newest bytes")


class MetadataTests(unittest.TestCase):
    def test_metadata_carries_no_transcript_and_no_credentials(self):
        """as_metadata is what gets persisted. It must not contain the prompt,
        the summary body, or anything secret-shaped."""
        p = pi_rpc.PiEventParser()
        p.observe(
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "content": "a long transcript with sk-test-abc123",
                    "stopReason": "stop",
                },
            }
        )
        p.observe(_settled())
        meta = p.outcome(
            exit_code=0,
            stderr_text="sk-live-should-not-persist",
            timed_out=False,
            cancelled=False,
            duration_s=1.234,
        ).as_metadata()

        blob = json.dumps(meta)
        self.assertNotIn("sk-test", blob)
        self.assertNotIn("sk-live", blob)
        self.assertNotIn("long transcript", blob)
        # but the shape is recorded
        self.assertEqual(meta["status"], "succeeded")
        self.assertEqual(
            meta["summary_chars"], len("a long transcript with sk-test-abc123")
        )

    def test_as_metadata_reports_an_UNOBSERVED_exit_code_as_None_not_zero(self):
        """F-151. 0 means "the process exited cleanly"; an exit we never read is
        a different fact. Serializing it as 0 would make an unmeasured run
        indistinguishable from a clean one - D-68's silent default.

        THIS ASSERTS THE REAL RunOutcome, deliberately. The app tests drive
        FakeOutcome, whose as_metadata() is its OWN method and never calls this
        one, so a mutation here is invisible to them by construction. A mutant
        that replaced `self.exit_code` with `0 if self.exit_code is None else
        ...` survived the entire suite until this test existed.
        """
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled())
        meta = p.outcome(
            exit_code=None,
            stderr_text="",
            timed_out=False,
            cancelled=False,
            duration_s=0.5,
        ).as_metadata()
        self.assertIn("exit_code", meta, "the field is gone from the persisted shape")
        self.assertIsNone(
            meta["exit_code"],
            "an unobserved exit was serialized as a value; 0 would read as success",
        )

    def test_as_metadata_exposes_the_BOUNDED_exit_observation(self):
        """F-152. `exit_code` absent is ambiguous: still-running vs unreadable are
        different facts and a client cannot tell them apart from a missing key.
        This asserts the BOUNDED value on the REAL class - the fake shadows
        as_metadata(), which is exactly how M5 survived the previous round.

        MUTATION THAT MUST FAIL THIS: drop exit_observation from as_metadata.
        """
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled())
        outcome = p.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False,
            duration_s=0.5,
        )
        # sessions.py sets these AFTER outcome() returns; model that order.
        outcome.exit_observation = "observed"
        meta = outcome.as_metadata()
        self.assertIn("exit_observation", meta)
        self.assertEqual(meta["exit_observation"], "observed")

    def test_the_raw_daemon_exit_state_is_NOT_in_the_body(self):
        """`exit_state` is a Docker list-row string, so it is daemon text and must
        stay in the log. Only the bounded label crosses over."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled())
        outcome = p.outcome(
            exit_code=None, stderr_text="", timed_out=False, cancelled=False,
            duration_s=0.5,
        )
        outcome.exit_state = "some-daemon-string"
        outcome.exit_observation = "unreadable"
        self.assertNotIn("some-daemon-string", json.dumps(outcome.as_metadata()))

    def test_as_metadata_reports_a_REAL_exit_code(self):
        """The other direction: without this, a method that always returned None
        would pass the test above and lose every exit code."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled())
        meta = p.outcome(
            exit_code=9,
            stderr_text="",
            timed_out=False,
            cancelled=False,
            duration_s=0.5,
        ).as_metadata()
        self.assertEqual(meta["exit_code"], 9)

    def test_metadata_records_the_aborted_flag(self):
        """A cancellation must be auditable from stored metadata alone."""
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe(_settled(aborted=True))
        meta = p.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0
        ).as_metadata()
        self.assertEqual(meta["status"], "cancelled")
        self.assertTrue(meta["aborted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

# ── F-123: what Pi RETURNED from the tool call ─────────────────────────────


class ToolResultDiagnosticTests(unittest.TestCase):
    """The structural diagnostic that answers F-123.

    WHY THIS EXISTS: run 793 measured `tools_offered=7`, `tool_call name=write`
    and "tool already executed", then `files=0`. The tool round trip was proven
    and the RESULT was thrown away, because `observe()` read only `message` from
    `turn_end` and `toolResults` sits beside it. These tests pin what the log may
    and may not say about that payload.
    """

    #: Deliberately shaped like a real tool result, INCLUDING a content value that
    #: looks like a credential. Nothing from it may reach the logged line.
    SECRET_ID = "sk-live-DEADBEEFdeadbeef0123456789"

    def _result(self, role="tool", is_error=False):
        return {
            "message": {"role": role},
            "isError": is_error,
            "content": [{"type": "text", "text": "the tool wrote 0 bytes " + self.SECRET_ID}],
        }

    def test_a_turn_end_toolResults_is_recorded_and_does_not_change_unknown_events(self):
        """The core measurement, and the property it must NOT disturb.

        Reading `toolResults` is additive: it must not alter `unknown_events`,
        which other tests and D-45-style flood detection depend on.
        """
        p = pi_rpc.PiEventParser()
        p.observe(_assistant("stop"))
        p.observe({"type": "turn_end", "message": ASSISTANT_DONE, "toolResults": [self._result()]})
        p.observe(_settled())

        self.assertIn("tool results: 1", p.tool_results_line)
        self.assertIn("tool/ok", p.tool_results_line)
        out = self._decide(p)
        self.assertEqual(out.tool_results_line, p.tool_results_line)

    def test_a_failed_tool_result_is_reported_as_error_not_ok(self):
        """THE ANSWER F-123 NEEDS. `isError: true` is how Pi says the call was
        rejected - `ok` here would make a rejected argument schema look like a
        successful write that vanished."""
        p = pi_rpc.PiEventParser()
        p.observe({"type": "turn_end", "message": ASSISTANT_DONE, "toolResults": [self._result(is_error=True)]})
        self.assertIn("tool/error", p.tool_results_line)
        self.assertNotIn("tool/ok", p.tool_results_line)

    def test_the_logged_line_never_contains_a_result_VALUE(self):
        """SECURITY. Tool output derives from REPOSITORY CONTENT, which is
        untrusted (H4). Only structure is logged - role, error flag, key names."""
        p = pi_rpc.PiEventParser()
        p.observe({"type": "turn_end", "message": ASSISTANT_DONE, "toolResults": [self._result()]})
        self.assertNotIn(self.SECRET_ID, p.tool_results_line)
        self.assertNotIn("wrote 0 bytes", p.tool_results_line)
        # A POSITIVE CONTROL: the line is not empty, so the assertions above are
        # not passing merely because nothing was printed.
        self.assertIn("content", p.tool_results_line)

    def test_an_absent_toolResults_key_is_stated_rather_than_silent(self):
        """D-45: a diagnostic that can be SILENT is not a diagnostic. A shape we
        did not expect must say so, or the next reader infers absence from
        nothing."""
        self.assertEqual(
            pi_rpc.describe_tool_results({}), "tool results: key ABSENT"
        )
        self.assertEqual(
            pi_rpc.describe_tool_results({"toolResults": "x"}),
            "tool results: not a list (type=str)",
        )
        self.assertEqual(
            pi_rpc.describe_tool_results({"toolResults": []}), "tool results: 0"
        )

    def test_the_line_is_BOUNDED_for_many_results_and_long_keys(self):
        """A line that grows with the run is a cost every dispatch pays."""
        many = [self._result() for _ in range(20)]
        line = pi_rpc.describe_tool_results({"toolResults": many})
        self.assertIn("tool results: 20", line)
        self.assertIn("more)", line)
        # Only capped number of entries are described.
        self.assertEqual(line.count("tool/ok"), pi_rpc.TOOL_RESULTS_SHOWN)
        long_key = {("k" * 400): 1}
        line2 = pi_rpc.describe_tool_results({"toolResults": [dict(message={"role": "tool"}, **long_key)]})
        self.assertLessEqual(len(line2), 600)

    def test_isError_0_and_False_are_both_ok(self):
        """A false-valued flag must not be reported as an error. `isError: 0` is a
        plausible spelling of false, and a WRONG answer in this line is worse than
        no line: F-123 is decided from it."""
        for falsy in (0, False, None):
            line = pi_rpc.describe_tool_results(
                {"toolResults": [{"message": {"role": "tool"}, "isError": falsy}]}
            )
            self.assertIn("tool/ok", line, "isError=%r was reported as %s" % (falsy, line))
            self.assertNotIn("tool/error", line)
        self.assertIn(
            "tool/error",
            pi_rpc.describe_tool_results(
                {"toolResults": [{"message": {"role": "tool"}, "isError": 1}]}
            ),
        )
        # NO ROLE IS PRINTED AS `?`, not as a guessed role: an entry without one
        # must look unresolved rather than assume "tool".
        self.assertIn(
            "?/error",
            pi_rpc.describe_tool_results({"toolResults": [{"isError": 1}]}),
        )

    def test_non_dict_results_do_not_raise(self):
        """A fake provider must never turn a protocol surprise into a crash."""
        line = pi_rpc.describe_tool_results({"toolResults": ["plain", None]})
        self.assertIn("<str>", line)
        self.assertIn("<NoneType>", line)

    def _decide(self, p):
        return p.outcome(exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0)


class EventKindSummaryTests(unittest.TestCase):
    """`unknown_events` is a COUNT; these names say WHICH events those were.

    Run 793 printed `unknown_events=10` and no log this project produced could say
    whether the ten were tool calls, `message_start`, or something else - so the
    next step was inference. This is the measurement that replaces it.
    """

    def test_names_are_counted_with_their_ORIGINAL_SPELLING(self):
        p = pi_rpc.PiEventParser()
        p.observe({"type": "message_start"})
        p.observe({"type": "message_start"})
        p.observe({"type": "Whatever_Case"})
        self.assertEqual(p.event_summary(), "Whatever_Case=1 message_start=2")

    def test_the_count_total_equals_event_count(self):
        p = pi_rpc.PiEventParser()
        for name in ("a", "b", "a", "c"):
            p.observe({"type": name})
        total = sum(p.event_kinds.values()) + p.event_kinds_overflow
        self.assertEqual(total, p.event_count)

    def test_a_record_with_no_type_is_named_rather_than_dropped(self):
        p = pi_rpc.PiEventParser()
        p.observe({"whatever": 1})
        self.assertEqual(p.event_summary(), "<no type>=1")

    def test_it_is_BOUNDED_and_the_tail_is_counted_not_lost(self):
        """The LAST item of the bucket list matters: an implementation that
        stopped one short would still print plausible output."""
        p = pi_rpc.PiEventParser()
        names = ["n%02d" % i for i in range(pi_rpc.EVENT_BUCKETS)]
        for name in names:
            p.observe({"type": name})
        # Exactly EVENT_BUCKETS distinct names: all present, no overflow yet.
        self.assertEqual(len(p.event_kinds), pi_rpc.EVENT_BUCKETS)
        self.assertEqual(p.event_kinds_overflow, 0)
        # ONE MORE distinct name overflows rather than being dropped.
        p.observe({"type": "one-too-many"})
        self.assertEqual(p.event_kinds_overflow, 1)
        self.assertNotIn("one-too-many", p.event_kinds)
        self.assertIn("<other>=1", p.event_summary())
        # An ALREADY-KNOWN name still counts after the buckets are full.
        p.observe({"type": names[0]})
        self.assertEqual(p.event_kinds[names[0]], 2)
        self.assertEqual(p.event_kinds_overflow, 1)

    def test_an_empty_run_says_none_rather_than_printing_nothing(self):
        self.assertEqual(pi_rpc.PiEventParser().event_summary(), "<none>")


# ── F-123: the tool EXECUTION event, where the outcome actually lives ──────


class ToolExecutionDiagnosticTests(unittest.TestCase):
    """`tool_execution_end` is where Pi reports the tool outcome. F-123.

    WHY THIS EXISTS, PRECISELY. Run 802 measured one tool_execution_start, one
    tool_execution_end, then `files=0`. The diagnostic shipped to find out WHY
    read `turn_end.toolResults` - which is EMPTY on this wire - so it was
    structurally incapable of answering the question it was written for. The
    JSON event stream docs name the real fields:

        tool_execution_start  toolCallId, toolName, args
        tool_execution_end    toolCallId, toolName, result, isError, durationMs

      -- https://pi.dev/docs/latest/json, section "Tool execution events"

    The record below is that documented shape, so the fixture is the doc rather
    than an invention.
    """

    #: A canary placed where a tool result's TEXT would be. On the success path
    #: it must never be printed; on the error path the text IS printed, which is
    #: why the redaction lives in app.py and is asserted there too. Both
    #: directions are tested, because a guard that only proves the safe half
    #: proves nothing about the dangerous one.
    SECRET = "sk-live-CANARYdeadbeef0123456789"

    def _end(self, is_error, text=None, **extra):
        record = {
            "type": "tool_execution_end",
            "toolCallId": "call_abc123",
            "toolName": "write",
            "result": {
                "content": [{"type": "text", "text": text or "Successfully wrote"}],
                "details": {},
            },
            "isError": is_error,
            "durationMs": 12,
        }
        record.update(extra)
        return record

    def _parse(self, *records):
        parser = pi_rpc.PiEventParser()
        for record in records:
            parser.observe(record)
        return parser

    def test_both_tool_events_are_MODELLED_not_counted_as_unknown(self):
        """The 5 -> 10 jump, and its cause.

        Neither event had a branch, so both fell through to the generic counter
        and the events that PROVE Pi acted were filed as events the gateway did
        not understand. That is why the pre-change line said
        `unknown_events=10` and no line said what the tool returned.
        """
        parser = self._parse(
            {"type": "tool_execution_start", "toolName": "write", "args": {"path": "x"}},
            self._end(False),
        )
        self.assertEqual(parser.unknown_events, 0)
        self.assertEqual(parser.event_count, 2)
        # AND the names are still recorded, so the evidence is not lost by
        # modelling: both halves of F-123 remain visible.
        self.assertIn("tool_execution_start=1", parser.event_summary())
        self.assertIn("tool_execution_end=1", parser.event_summary())

    def test_the_ARITHMETIC_still_closes(self):
        """Names must still sum to event_count.

        That arithmetic is what made run 802's numbers trustworthy, so a new
        branch must not be able to silently drop a record from the count.
        """
        parser = self._parse(
            {"type": "agent_start"},
            {"type": "tool_execution_start", "toolName": "write"},
            self._end(False),
            _assistant("stop"),
            _settled(),
        )
        total = sum(parser.event_kinds.values()) + parser.event_kinds_overflow
        self.assertEqual(total, parser.event_count)

    def test_a_SUCCESSFUL_tool_prints_structure_and_NO_value(self):
        """The security property, with a positive control.

        Tool output derives from REPOSITORY CONTENT, which is untrusted (H4).
        A success-path result must contribute KEY NAMES and block TYPES only.
        """
        parser = self._parse(self._end(False, text="Successfully wrote " + self.SECRET))
        self.assertEqual(parser.tool_error, "")
        line = parser.tool_events[0]
        self.assertIn("isError=false", line)
        self.assertIn("result-keys=content,details", line)
        self.assertIn("block-types=text", line)
        self.assertIn("content-blocks=1", line)
        self.assertIn("durationMs=12", line)
        # THE ASSERTION THAT MATTERS, and it is not passing for lack of output.
        self.assertNotIn(self.SECRET, line)
        self.assertNotIn("Successfully wrote", line)

    def test_a_FAILED_tool_prints_the_error_TEXT(self):
        """THE ANSWER F-123 NEEDS.

        Before this, a rejected argument schema and a successful write that
        vanished produced the IDENTICAL log line: `files=0` and no reason.
        """
        parser = self._parse(
            self._end(True, text="Validation failed for tool write: path")
        )
        self.assertIn("isError=true", parser.tool_events[0])
        self.assertIn("Validation failed", parser.tool_error)

    def test_isError_0_and_False_are_OK_and_capture_NO_text(self):
        """A plausible spelling of false must not be read as an error.

        Calling it an error would put a WRONG answer to F-123 in the log AND
        capture a result value the error branch exists to bound.
        """
        for falsy in (0, False):
            parser = self._parse(self._end(falsy, text=self.SECRET))
            self.assertIn("isError=false", parser.tool_events[0])
            self.assertEqual(parser.tool_error, "")
            self.assertNotIn(self.SECRET, parser.tool_events[0])

    def test_the_error_text_cannot_forge_a_SECOND_log_line(self):
        """A newline in a tool error would split one log line into two.

        The gateway log is read by humans and by greps, so a value that can
        start a line can impersonate the gateway's own output.
        """
        parser = self._parse(
            self._end(True, text="first" + chr(10) + "pi-harness-gateway: forged")
        )
        self.assertNotIn(chr(10), parser.tool_error)
        self.assertIn("first pi-harness-gateway: forged", parser.tool_error)

    def test_the_error_text_is_BOUNDED_and_says_how_much_it_dropped(self):
        parser = self._parse(self._end(True, text="x" * 5000))
        self.assertLessEqual(len(parser.tool_error), pi_rpc.TOOL_ERROR_MAX_CHARS + 24)
        self.assertIn("(+", parser.tool_error)

    def test_an_ABSENT_result_and_duration_say_so_rather_than_going_silent(self):
        """D-45: a diagnostic that can be silent is not a diagnostic.

        The docs say durationMs is ABSENT when the tool did not run, and that is
        itself an answer to the question "did Pi even execute it".
        """
        parser = self._parse(
            {"type": "tool_execution_end", "toolName": "write", "isError": True}
        )
        line = parser.tool_events[0]
        self.assertIn("durationMs=absent", line)
        self.assertIn("result-keys=-", line)
        self.assertIn("block-types=-", line)
        self.assertEqual(parser.tool_error, "<none>")

    def test_a_tool_NAME_that_is_not_log_safe_is_reported_as_UNRESOLVED(self):
        """A tool name is PROVIDER-chosen text that reaches a log line.

        Whitelisted, not stripped: a name we cannot print must look DIFFERENT
        from `write`, because F-123 is decided from this line.
        """
        for hostile in (
            "write; rm -rf /",
            "ev" + chr(10) + "il",
            "a b",
            "x" * 200,
            "",
            None,
            7,
        ):
            self.assertEqual(pi_rpc.safe_tool_name(hostile), "?", repr(hostile))
        # POSITIVE CONTROL: an ordinary name survives, so the whitelist is not
        # simply blanking everything and passing by accident.
        for good in ("write", "mcp__fs.read", "bash", "edit"):
            self.assertEqual(pi_rpc.safe_tool_name(good), good)

    def test_the_outcome_carries_a_SNAPSHOT_not_a_LIVE_reference(self):
        """D-55: a record arriving after the outcome was built must not
        retroactively edit what a finished run reported."""
        parser = self._parse(self._end(False))
        outcome = parser.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0
        )
        self.assertEqual(len(outcome.tool_events), 1)
        self.assertIsInstance(outcome.tool_events, tuple)
        parser.observe(self._end(False))
        self.assertEqual(len(outcome.tool_events), 1)

    def test_the_summary_says_none_rather_than_printing_nothing(self):
        outcome = self._parse().outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0
        )
        self.assertEqual(outcome.tool_events_summary, "<none>")

    def test_the_diagnostics_stay_OUT_of_as_metadata(self):
        """as_metadata() is persisted to SQLite AND returned over HTTP.

        Widening it would be a schema change and a new response surface for a
        value whose only job is to be read by a human in a CI log (D-55).
        """
        outcome = self._parse(self._end(True, text="boom")).outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0
        )
        metadata = outcome.as_metadata()
        self.assertNotIn("tool_events", metadata)
        self.assertNotIn("tool_error", metadata)
        self.assertNotIn("tool_events_summary", metadata)
        # A positive control: the dict is not empty, so the assertions above are
        # not passing because nothing was returned.
        self.assertIn("status", metadata)

    def test_the_OUTCOME_property_agrees_with_the_PARSER(self):
        """THE PROPERTY IS WHAT PRODUCTION PRINTS, so it needs its own assertion.

        THE MUTATION THAT ESCAPED: replacing `RunOutcome.event_summary`'s body with
        a constant left 23 tests green, because the snapshot test compared the
        outcome to ITSELF (both constants) and the app-level test reads the FAKE.
        Only a comparison ACROSS the two real implementations can see this - the
        same F-107b shape as the printing guard.
        """
        p = pi_rpc.PiEventParser()
        p.observe({"type": "message_start"})
        p.observe({"type": "message_start"})
        p.observe({"type": "agent_settled", "aborted": False})
        out = p.outcome(exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0)
        self.assertEqual(out.event_summary, p.event_summary())
        self.assertEqual(out.event_summary, "agent_settled=1 message_start=2")
        self.assertNotEqual(out.event_summary, "<none>")

    def test_the_outcome_carries_a_SNAPSHOT_not_a_live_reference(self):
        """A later record must not retroactively edit a finished outcome."""
        p = pi_rpc.PiEventParser()
        p.observe({"type": "agent_settled", "aborted": False})
        out = p.outcome(exit_code=0, stderr_text="", timed_out=False, cancelled=False, duration_s=1.0)
        before = out.event_summary
        p.observe({"type": "agent_settled", "aborted": False})
        self.assertEqual(out.event_summary, before)


class TestTheThirdToolEventIsModelledToo(unittest.TestCase):
    """`tool_execution_update` is a documented THIRD event (F-125), and until now
    it had NO branch - so it fell through to `unknown_events`, which is the exact
    defect class F-123 existed to remove, left in place for one of the three names.

    It was left deliberately: the order was to prove the existing guards could
    fail BEFORE adding the twelfth behaviour. Those 10 mutations have now run and
    were all caught (STATUS 1.0v), so this is the twelfth.

    Docs, https://pi.dev/docs/latest/json section "Tool execution events":
        tool_execution_update  toolCallId, toolName, args, partialResult
    """

    @staticmethod
    def _run(records):
        parser = pi_rpc.PiEventParser()
        for record in records:
            parser.observe(record)
        return parser.outcome(
            exit_code=0, stderr_text="", timed_out=False, cancelled=False,
            duration_s=0.0,
        )

    def test_an_UPDATE_is_NOT_counted_as_unknown(self):
        """The whole point. Before the branch this was 1; it must be 0."""
        outcome = self._run([
            {"type": "tool_execution_update", "toolCallId": "c1", "toolName": "bash",
             "args": {}, "partialResult": {"content": [{"type": "text", "text": "x"}]}},
        ])
        self.assertEqual(0, outcome.unknown_events,
                         "tool_execution_update still inflates unknown_events")

    def test_an_UPDATE_is_NAMED_and_the_names_still_sum_to_event_count(self):
        """D-56 rule 2: modelling an event must not remove it from event_kinds.
        A branch that returned before _record_kind would fix the flood and
        destroy the evidence, and the arithmetic would stop closing."""
        outcome = self._run([
            {"type": "tool_execution_update", "toolCallId": "c1", "toolName": "bash"},
            {"type": "tool_execution_start", "toolCallId": "c1", "toolName": "bash"},
        ])
        self.assertEqual(2, outcome.event_count)
        self.assertEqual(1, outcome.event_kinds.get("tool_execution_update", 0))
        self.assertEqual(outcome.event_count, sum(outcome.event_kinds.values()),
                         "the event names no longer sum to event_count")

    def test_an_UPDATE_is_labelled_UPDATE_not_START(self):
        """A distinct label, because 'START' for an UPDATE would make the log say
        the tool began twice and hide that a partial arrived."""
        outcome = self._run([
            {"type": "tool_execution_update", "toolCallId": "c1", "toolName": "bash"},
        ])
        self.assertEqual(1, len(outcome.tool_events))
        self.assertIn("UPDATE", outcome.tool_events[0])
        self.assertNotIn("START", outcome.tool_events[0])
        self.assertNotIn("END", outcome.tool_events[0])

    def test_an_UPDATE_prints_STRUCTURE_and_NEVER_the_partial_value(self):
        """A partial result derives from repository content and is UNTRUSTED
        (H4). Only key names and block types may be printed."""
        outcome = self._run([
            {"type": "tool_execution_update", "toolCallId": "c1", "toolName": "bash",
             "partialResult": {"content": [{"type": "text", "text": "CANARY-PARTIAL-abc"}]}},
        ])
        line = outcome.tool_events[0]
        self.assertIn("partial-keys=content", line)
        self.assertIn("block-types=text", line)
        self.assertNotIn("CANARY-PARTIAL-abc", line,
                         "a partial result VALUE reached the diagnostic line")

    def test_an_UPDATE_cannot_forge_a_SECOND_log_line_via_the_tool_name(self):
        """The name is provider-chosen text that reaches a log line."""
        outcome = self._run([
            {"type": "tool_execution_update", "toolCallId": "c1",
             "toolName": "bad name\nwith-newline"},
        ])
        line = outcome.tool_events[0]
        self.assertNotIn(chr(10), line)
        self.assertIn("name=?", line)

    def test_the_update_diagnostics_stay_OUT_of_as_metadata(self):
        """D-55: a diagnostic is carried on RunOutcome and is NOT persisted."""
        outcome = self._run([
            {"type": "tool_execution_update", "toolCallId": "c1", "toolName": "bash"},
        ])
        metadata = outcome.as_metadata()
        self.assertNotIn("tool_events", metadata)
        self.assertNotIn("tool_error", metadata)
