"""
Pi RPC client. SECURITY-CRITICAL (correctness) — needs review.

This module turns a stream of bytes from `pi --mode rpc` into a task outcome.
It contains no Docker and no HTTP, so it is testable without a container, a
provider key, or a network. The Docker transport lives elsewhere; anything with
`write(bytes)` / `read() -> bytes` can drive this.

WHY THE DESIGN LOOKS LIKE THIS — four facts from the docs, each of which breaks
a naive implementation:

1. `agent_settled` is the terminal event, NOT `agent_end`.
   "`agent_end` can be followed by automatic recovery or queued work.
    `agent_settled` marks the end of automatic work for the current run."

2. Exit code is NOT a success signal in json/rpc mode.
   "A failed or aborted assistant response appears in the event stream but does
    not by itself produce a nonzero exit status."

3. Records must be split on LF at the BYTE level.
   "Unicode line and paragraph separators are valid inside JSON strings and are
    not record boundaries."

4. The reader must never stall.
   "A reader that stops consuming records can stall Pi when the pipe buffer
    fills."

VERIFIED BY MEASUREMENT — CI run 416 (commit 9b6e4d3) and run 420 (commit
3a834b3), job `contract`, Pi 1.4.0. These shapes are no longer guesses, and
`RUN_416_TRANSCRIPT` in the test module replays them verbatim:

    prompt command      {"id": "contract-1", "type": "prompt",
                         "message": "..."}                  <- `message`
    prompt response     {"id": "contract-1", "type": "response",
                         "command": "prompt", "success": true,
                         "data": {"disposition": "started"}}
    assistant start     {"type": "message_start", "message": {"role": "assistant",
                         "stopReason": "pending", ...}}       <- in flight
    streaming text      {"type": "message_update",
                         "assistantMessageEvent": {"type": "text_delta",
                                                   "delta": "STUB-OK"}}
    assistant finished  {"type": "message_end", "message": {"role": "assistant",
                         "content": [{"type": "text", "text": "STUB-OK"}],
                         "stopReason": "stop", "rawStopReason": "stop", ...}}
    turn boundary       {"type": "turn_end", "message": {...same message...},
                         "toolResults": []}
    terminal            {"type": "agent_settled", "aborted": false}

WHAT MEASUREMENT CHANGED. Five defects existed in earlier versions, and all were
invisible to a green test suite because the tests encoded invented shapes:

  a) `send_prompt` sent the field `text`. Pi's field is `message` (F-29). The
     sole test asserted `text`, so the suite was green *because* it pinned the
     defect.

  b) The outcome was read from `agent_settled`, which carries no stop reason at
     all (F-30). The stop reason lives on the ASSISTANT MESSAGE in `message_end`
     / `turn_end`. Reading it from the settled event meant every successful run
     fell through to "settled without a recognisable stop reason" and was
     reported as `failed`.

  c) `agent_settled.aborted` is the purpose-built cancellation signal and was
     ignored in favour of overloading a stop-reason string.

  d) `message_update` deltas live in `assistantMessageEvent.text_delta` (F-33).
     The old path read a top-level `text` field and could never match.

  e) System and user messages also arrive as `message_end` (F-30). Without a
     role check the echoed prompt became the run summary.

  f) The prompt `response` record was not handled at all. See below.

THE `response` RECORD, AND WHY SILENCE IS THE WRONG ANSWER
----------------------------------------------------------
A `prompt` command is answered with a `response` whose `data.disposition` is
`"started" | "queued" | "handled"` (F-32). The docs are explicit:

    "If it is `handled`, no run started for this prompt, so don't wait for
     `agent_settled`."

And `success: false` means the command was rejected before acceptance, so no run
starts either.

Without this branch, all three cases looked identical to the client: no events
arrive, the deadline expires, and the task is reported `timed_out`. That is a
wrong *reason* — it says "we gave up waiting" when the truth is "you never
started". Different message, different operator action. Same defect class as (b):
a status that cannot distinguish two very different situations.

`extract_stop_reason` used to probe four spellings at two nesting levels. That
guesswork was correct while the shape was unknown; it is now dead weight, and
dead guesswork is worse than none because it hides a wrong shape instead of
failing on it.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

# ── outcomes ───────────────────────────────────────────────────────────────

STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"
STATUS_TIMED_OUT = "timed_out"

# ── event names ────────────────────────────────────────────────────────────

#: Exact terminal event. Compared against the lowercased type, so the casing of
#: an incoming record does not matter, but only this spelling is terminal.
SETTLED = "agent_settled"

#: Recorded, never terminal. This is the trap F-19 describes.
AGENT_END = "agent_end"

#: Pi's reply to a command. F-32.
RESPONSE = "response"

#: The only command whose response changes the outcome.
PROMPT_COMMAND = "prompt"

#: The in-flight marker Pi puts in an assistant message's `stopReason` while the
#: response is still streaming (run 416/420, `message_start`). It is NEVER an
#: outcome: a parser that accepted it would call a half-finished response done.
PENDING_STOP_REASON = "pending"

#: How long to wait for Pi to exit after stdin is closed (F-113).
#:
#: The RPC docs say closing stdin disposes the session and exits 0. That should
#: be immediate, so this is a SAFETY BOUND rather than a policy: it exists so a
#: Pi that ignores EOF cannot hang the gateway the way the pre-F-113 loop did.
#: Deliberately much smaller than TASK_DEADLINE_S: the run is already over when
#: this is used, so waiting long buys nothing.
SETTLED_EXIT_TIMEOUT_S = 30.0

# ── dispositions (F-32) ────────────────────────────────────────────────────

#: Pi accepted the prompt and started a run.
DISPOSITION_STARTED = "started"

#: Pi queued the prompt during an active run. A run IS coming; keep waiting.
DISPOSITION_QUEUED = "queued"

#: An extension or input handler consumed the prompt. NO RUN STARTS.
DISPOSITION_HANDLED = "handled"

#: Stop reasons that mean "the assistant finished normally".
#:
#: `"stop"` is VERIFIED (run 416/420: message_end and turn_end both carry it).
#: `end_turn` / `stop_sequence` are UNVERIFIED tolerance: Anthropic-style
#: spellings, kept so a different provider or a future Pi cannot turn a genuinely
#: finished run into a false failure. They are NOT evidence of anything, and
#: anything outside this set still fails closed.
#:
#: Judgement call, flagged for review: removing them is stricter but converts a
#: provider vocabulary difference into a spurious task failure.
OK_STOP_REASONS = frozenset({"stop", "end_turn", "stop_sequence"})

#: Stop reasons we can name specifically, for better error messages.
ERROR_STOP_REASONS = {
    "error": "the provider returned an error",
    "aborted": "the run was aborted",
    "length": "the response hit the model's output token limit",
}


class RpcError(RuntimeError):
    """Protocol-level failure: we could not determine the outcome."""


# ── framing ────────────────────────────────────────────────────────────────


class FrameReader:
    """Accumulates bytes and yields whole JSONL records.

    Splitting is on b"\\n" only, with one optional preceding b"\\r" stripped.
    This is what the docs require; anything that splits on Unicode separators
    (like str.splitlines or readline) will corrupt records containing U+2028 or
    U+2029 inside a JSON string.

    A trailing partial record is kept in the buffer until more bytes arrive —
    a record is only yielded once its terminating LF has been seen.
    """

    def __init__(self) -> None:
        self._buf = b""
        self.records_seen = 0
        self.parse_errors = 0

    def feed(self, chunk: bytes) -> Iterator[Dict[str, Any]]:
        """Feed raw bytes; yield each complete record that parses."""
        if not chunk:
            return
        self._buf += chunk

        while True:
            idx = self._buf.find(b"\n")
            if idx < 0:
                return
            line, self._buf = self._buf[:idx], self._buf[idx + 1 :]

            if line.endswith(b"\r"):
                line = line[:-1]
            if not line.strip():
                continue  # blank line: not a record, not an error

            self.records_seen += 1
            try:
                record = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                # Malformed JSON on a protocol stream is a real signal, not
                # noise — count it, skip it, keep going. If it is the only
                # thing we ever get, the caller fails on "no settled event".
                self.parse_errors += 1
                continue

            if isinstance(record, dict):
                yield record
            else:
                # A bare array or scalar is not a protocol record. Ignore
                # rather than crash: unknown shapes must be tolerated.
                self.parse_errors += 1


# ── event parsing ──────────────────────────────────────────────────────────


def event_type(record: Dict[str, Any]) -> str:
    """Type of a record; callers lowercase it.

    `type` is verified as Pi's field (every record in run 416/420 used it). The
    alternate keys are retained deliberately: an unrecognised type degrades to
    "unknown event", which is tolerated. Unlike the old stop-reason probing,
    guessing here cannot turn a failure into a success.
    """
    for key in ("type", "event", "kind", "name"):
        value = record.get(key)
        if isinstance(value, str):
            return value
    return ""


def message_payload(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The `message` object of a message_start / message_end / turn_end record.

    VERIFIED (run 416/420): Pi nests it under the key `message` on every record
    that carries one. Earlier versions also probed `msg` and `data`; that was
    removed once the shape was known.

    `data` in particular is on the `response` record, not on messages, so probing
    it would let a command response be mistaken for a message.
    """
    value = record.get("message")
    if isinstance(value, dict):
        return value
    return None


def extract_stop_reason(message: Dict[str, Any]) -> Optional[str]:
    """Stop reason from an ASSISTANT MESSAGE payload.

    VERIFIED SHAPE (Pi 1.4.0, CI runs 416 and 420):

        {"type": "message_end",
         "message": {"role": "assistant", "content": [...],
                     "stopReason": "stop", "rawStopReason": "stop", ...}}

    `stopReason` is Pi's normalised value and is authoritative. `rawStopReason`
    is the provider's own spelling, present alongside it, and is used only when
    `stopReason` is missing.

    Returns None for anything else, and None means "unknown", which fails the
    task. In particular `"pending"` returns None: it marks a response still in
    flight, not a finished one.

    This used to probe stopReason / stop_reason / finish_reason / finishReason at
    two nesting levels. That speculation is gone: a wrong shape must now show up
    as a failure rather than being papered over by a lucky guess.
    """
    for key in ("stopReason", "rawStopReason"):
        value = message.get(key)
        if isinstance(value, str) and value and value != PENDING_STOP_REASON:
            return value
    return None


def extract_text(message: Dict[str, Any]) -> str:
    """Assistant text from a message payload, for the summary shown to Open WebUI.

    VERIFIED (run 416/420): assistant content is a list of content blocks, e.g.
    `[{"type": "text", "text": "STUB-OK"}]`. Only `text` blocks contribute.
    """
    for key in ("text", "content", "output"):
        value = message.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, list):
            parts = [
                item.get("text", "")
                for item in value
                if isinstance(item, dict) and isinstance(item.get("text"), str)
            ]
            if parts:
                return "".join(parts)
    return ""


def extract_delta(record: Dict[str, Any]) -> str:
    """Streaming text from a `message_update` record.

    VERIFIED SHAPE (run 416/420):

        {"type": "message_update",
         "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0,
                                   "delta": "STUB-OK"}}

    Deltas are deltas, not snapshots (F-23), so they are concatenated here and
    later replaced by the authoritative `message_end` content.

    Only `text_delta` contributes. `text_end` carries the full block content and
    would double-count if it were appended.
    """
    event = record.get("assistantMessageEvent")
    if isinstance(event, dict) and event.get("type") == "text_delta":
        delta = event.get("delta")
        if isinstance(delta, str):
            return delta
    return ""


def extract_disposition(record: Dict[str, Any]) -> Optional[str]:
    """`data.disposition` from a prompt `response`. VERIFIED (F-32)."""
    data = record.get("data")
    if isinstance(data, dict):
        value = data.get("disposition")
        if isinstance(value, str) and value:
            return value
    return None


# ── structural diagnostics (F-123) ─────────────────────────────────────────
#
# WHY THIS EXISTS. Tool calls execute (F-121: the stub saw a `tool`-role message
# come back), the tree does not change, and NOTHING this project logged said what
# Pi returned from the call - so the next step was guesswork about argument
# SHAPES. `unknown_events` rising 5 -> 10 was the only trace, and a count cannot
# distinguish "the tool errored" from "the call succeeded on the wrong path".
#
# WHAT IS EMITTED IS STRUCTURE ONLY: event NAMES, `type`/`role` values, and the
# KEY NAMES of a tool result. Never a `content` value, never tool arguments.
# Tool output is derived from repository content, which is UNTRUSTED, so a value
# printed here would be untrusted text in a gateway log.
#
# Bounded on purpose: at most EVENT_BUCKETS distinct names plus one overflow
# bucket, and TOOL_RESULTS_SHOWN results. A log line that grows with the run is
# a cost every future dispatch pays.
EVENT_BUCKETS = 16
TOOL_RESULTS_SHOWN = 4


def format_event_kinds(kinds: Dict[str, int], overflow: int = 0) -> str:
    """`name=count` pairs, sorted, with an explicit overflow tail.

    Sorted so two runs diff cleanly. Always non-empty (D-45): a run with no
    records prints `<none>` rather than nothing at all.

    ONE definition, used by both the parser and `RunOutcome`, so the line a unit
    test checks and the line production prints cannot diverge.
    """
    if not kinds and not overflow:
        return "<none>"
    parts = [str(n) + "=" + str(kinds[n]) for n in sorted(kinds)]
    if overflow:
        parts.append("<other>=" + str(overflow))
    return " ".join(parts)


def _key_names(value: Any) -> str:
    """Sorted key names of a dict, for logging WITHOUT its values."""
    if not isinstance(value, dict):
        return "-"
    return ",".join(sorted(str(k) for k in value))[:200] or "<none>"


def _role_of(record: Dict[str, Any]) -> str:
    """Role of a tool-result entry, or `?` when it declares none.

    Tolerant ON PURPOSE, and the opposite of `extract_stop_reason`. That function
    refuses to probe because a lucky guess there could turn a failure into a
    SUCCESS; this one only feeds a log line, so reading both plausible locations
    cannot hide a defect - and a wrong guess prints `?`, which is visibly empty
    rather than silently plausible. `role` top-level is the OpenAI spelling;
    nested under `message` is Pi's spelling for message records.
    """
    for container in (record.get("message"), record):
        if isinstance(container, dict):
            role = container.get("role")
            if isinstance(role, str) and role:
                return role
    return "?"


def describe_tool_results(record: Dict[str, Any]) -> str:
    """One-line STRUCTURAL description of a record's `toolResults`.

    Always returns a line, so a caller cannot decide to stay silent (D-45).
    """
    results = record.get("toolResults")
    if results is None:
        return "tool results: key ABSENT"
    if not isinstance(results, list):
        return "tool results: not a list (type=" + type(results).__name__ + ")"
    if not results:
        return "tool results: 0"

    total = len(results)
    shown = results[:TOOL_RESULTS_SHOWN]
    parts = []
    for entry in shown:
        if not isinstance(entry, dict):
            parts.append("<" + type(entry).__name__ + ">")
            continue
        role = _role_of(entry)
        # A tool result declares failure in one of these spellings. Printing the
        # VALUE is the point - this is the field that answers F-123.
        status = "?"
        for key in ("isError", "is_error", "error"):
            if key in entry:
                # TRUTHINESS, not a None/"" check: `isError: 0` is a perfectly
                # plausible spelling of FALSE, and calling it an error would put a
                # WRONG answer to F-123 in the log - worse than no answer.
                status = "error" if entry[key] else "ok"
                break
        parts.append(role + "/" + status + " keys=" + _key_names(entry))

    line = "tool results: " + str(total) + " -> " + " | ".join(parts)
    if total > len(shown):
        line += " | (+" + str(total - len(shown)) + " more)"
    return line


#: Pi's tool EXECUTION events (F-123). Neither `tool_call_*` NOR `tool_result_*`:
#: run 802 measured these exact names, and the JSON event stream docs name the
#: fields each one carries:
#:
#:     tool_execution_start   toolCallId, toolName, args
#:     tool_execution_update  toolCallId, toolName, args, partialResult
#:     tool_execution_end     toolCallId, toolName, result, isError, durationMs
#:
#:   -- https://pi.dev/docs/latest/json, section "Tool execution events"
#:
#: WHY THIS IS THE F-123 LEVER, AND WHY THE PREVIOUS DIAGNOSTIC COULD NOT WORK.
#: `turn_end.toolResults` is the RPC-wire field and it is EMPTY (run 802). The
#: record carrying the tool's OUTCOME is `tool_execution_end`, and its result
#: lives in `result` + `isError` at TOP LEVEL - not under `toolResults`. The
#: earlier line read only `toolResults`, so on the one record that answers the
#: question it printed "key ABSENT": structurally incapable of answering F-123,
#: which is why two dispatches produced a count and no answer.
TOOL_START = "tool_execution_start"

#: Events the parser MODELS but has no branch for, so they used to fall through to
#: the generic `unknown_events` counter and inflate it on every healthy run
#: (measured: 5 on task 05deb78b). Listed here so the set is a named fact a test
#: can assert against, rather than four scattered string literals.
MODELLED_LIFECYCLE_EVENTS = frozenset({
    "agent_start",
    "turn_start",
    "message_start",
})
TOOL_UPDATE = "tool_execution_update"
TOOL_END = "tool_execution_end"

#: Cap on a sanitised provider-supplied token (a tool NAME). A tool name is
#: model/PROVIDER-chosen text that reaches a log line, so it is treated as
#: untrusted input: strict charset, bounded length, `?` for anything else.
TOOL_NAME_MAX_CHARS = 40
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,%d}\Z" % TOOL_NAME_MAX_CHARS)

#: Cap on the tool ERROR text, the ONE place a result VALUE is printed. Bounded
#: and whitespace-collapsed here; app.py runs it through the Docker redactor
#: before it reaches stderr, because tool output derives from repo content.
TOOL_ERROR_MAX_CHARS = 400


def safe_tool_name(value: Any) -> str:
    """A provider-supplied tool name, restricted to a log-safe alphabet.

    A WHITELIST with a `?` fallback, not a blacklist strip: a name that does not
    match is reported as unresolved, so a reader can tell "Pi named a tool we
    could not safely print" from "Pi named `write`". The distinction matters,
    because F-123 is decided from this line.
    """
    if not isinstance(value, str) or not value:
        return "?"
    return value if _TOOL_NAME_RE.match(value) else "?"


def _one_line(text: str, limit: int) -> str:
    """Collapse whitespace and cap length, so one value cannot span a line.

    Collapsing FIRST matters: a tool error carrying newlines would otherwise
    forge a second log line, and the gateway log is read by humans and greps.
    """
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[:limit] + "...(+" + str(len(collapsed) - limit) + ")"


def _block_types(content: Any) -> str:
    """The `type` of each content block, in order. NEVER its text."""
    if not isinstance(content, list):
        return "-"
    kinds = []
    for block in content:
        if isinstance(block, dict):
            kind = block.get("type")
            kinds.append(kind if isinstance(kind, str) and kind else "?")
        else:
            kinds.append("<" + type(block).__name__ + ">")
    return ",".join(kinds) if kinds else "-"


def tool_error_text(result: Any) -> str:
    """The tool's error message, bounded. COLLECTED ONLY WHEN isError IS TRUE.

    Error branch ONLY, so a success-path result - which derives from repository
    content - is never captured. This is the one place a result VALUE is
    printed; it is bounded, whitespace-collapsed, and redacted again in app.py.
    """
    if not isinstance(result, dict):
        return "<none>"
    parts = []
    content = result.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
    if not parts and isinstance(result.get("text"), str):
        parts.append(result["text"])
    if not parts:
        details = result.get("details")
        if isinstance(details, dict):
            for key in ("error", "message"):
                value = details.get(key)
                if isinstance(value, str) and value.strip():
                    parts.append(value)
                    break
    if not parts:
        # D-45: say so rather than print nothing. "<none>" is distinguishable
        # from "we never looked", which is the whole point of the field.
        return "<none>"
    return _one_line(" ".join(parts), TOOL_ERROR_MAX_CHARS)


def format_tool_events(events) -> str:
    """Join tool-event lines, or `<none>` when there were none.

    ONE definition, used by the RunOutcome property AND by the test fake. A fake
    that formatted this itself could drift in FORM while agreeing in value,
    which is the D-39 shape one level down.
    """
    if not events:
        return "<none>"
    return " | ".join(events)


def describe_tool_execution(record: Dict[str, Any]) -> str:
    """One bounded line describing a tool_execution_start/end record. F-123.

    STRUCTURE ONLY on the success path: the tool NAME (sanitised), whether a
    correlation id was present, the `isError` VALUE, `durationMs` presence, and
    the KEY NAMES of `result` plus its content block TYPES. No result VALUE is
    printed here - a tool result derives from repository content, which is
    untrusted (H4). The error branch is a SEPARATE field for exactly that reason.
    """
    kind = event_type(record).lower()
    name = safe_tool_name(record.get("toolName"))
    call_id = (
        "present"
        if isinstance(record.get("toolCallId"), str) and record.get("toolCallId")
        else "absent"
    )
    if kind == TOOL_UPDATE:
        # A PARTIAL RESULT EXISTS. Same rule as the success path: KEY NAMES and
        # block TYPES only, never the value - a partial result derives from
        # repository content just as a final one does (H4).
        partial = record.get("partialResult")
        partial_content = partial.get("content") if isinstance(partial, dict) else None
        return (
            "tool execution: UPDATE name=" + name
            + " callid=" + call_id
            + " partial-keys=" + _key_names(partial)
            + " block-types=" + _block_types(partial_content)
        )
    if kind != TOOL_END:
        return (
            "tool execution: START name=" + name
            + " callid=" + call_id
            + " args-keys=" + _key_names(record.get("args"))
        )
    is_error = "?"
    for key in ("isError", "is_error", "error"):
        if key in record:
            # TRUTHINESS, the same rule describe_tool_results uses: `isError: 0`
            # is a plausible spelling of FALSE, and calling it an error would
            # put a WRONG answer to F-123 in the log.
            is_error = "true" if record[key] else "false"
            break
    duration = record.get("durationMs")
    duration_text = (
        str(duration)
        if isinstance(duration, (int, float)) and not isinstance(duration, bool)
        else "absent"
    )
    result = record.get("result")
    content = result.get("content") if isinstance(result, dict) else None
    return (
        "tool execution: END name=" + name
        + " callid=" + call_id
        + " isError=" + is_error
        + " durationMs=" + duration_text
        + " result-keys=" + _key_names(result)
        + " content-blocks=" + (str(len(content)) if isinstance(content, list) else "0")
        + " block-types=" + _block_types(content)
    )


@dataclass
class RunOutcome:
    """What the caller gets. Every field is populated from observed events."""

    status: str
    exit_reason: str = ""
    stop_reason: Optional[str] = None
    #: From `agent_settled.aborted` — the purpose-built cancellation signal.
    aborted: bool = False
    #: From the prompt response's `data.disposition` (F-32), when one arrived.
    disposition: Optional[str] = None
    summary: str = ""
    settled_seen: bool = False
    event_count: int = 0
    parse_errors: int = 0
    unknown_events: int = 0
    stderr_tail: str = ""
    duration_s: float = 0.0
    #: The container's exit code, when one was observed (F-111 diagnostic).
    #: DELIBERATELY NOT in as_metadata(): that dict is persisted to SQLite and
    #: returned over HTTP, and widening it is a schema and surface change. This
    #: is a stderr diagnostic only, so the transcript stays byte-identical.
    exit_code: Optional[int] = None
    #: WHAT THE CONTAINER SAID ABOUT ITS OWN EXIT (F-114b). `exit_code=None` is
    #: ambiguous on its own - "never asked", "asked and it was still running",
    #: and "asked and the answer was unreadable" all look identical - so the
    #: status carries its own state and a FIXED reason string chosen by
    #: `docker_client.exit_status`. Same rules as `exit_code`: a stderr and log
    #: diagnostic, NOT in as_metadata(), so the persisted schema and the HTTP
    #: body are unchanged.
    exit_state: str = ""
    #: A BOUNDED, CLIENT-SAFE summary of exit_state (F-152). `exit_state` carries
    #: whatever string the daemon put in a list row ("exited", "running", ""),
    #: so exposing it verbatim would put daemon text in the HTTP body. This is
    #: one of EXIT_OBSERVATION_* and exists so a client can tell "no code because
    #: the process was still running" from "no code because we could not look" -
    #: two facts `exit_code` absent cannot distinguish on its own.
    exit_observation: str = ""
    #: A fixed, daemon-free explanation for the line above. Never daemon text.
    exit_detail: str = ""
    #: STRUCTURAL tool-result evidence (F-123). One bounded line describing the
    #: `toolResults` seen on the LAST record that carried them - role and error
    #: flag per result, plus KEY NAMES only. Same rules as `exit_code`: a stderr
    #: diagnostic, NOT in as_metadata(), so the persisted schema and the HTTP
    #: surface are unchanged and the transcript stays byte-identical.
    tool_results_line: str = ""
    #: EXACT event name -> count (F-123). Names only, bounded at EVENT_BUCKETS.
    #: `unknown_events` is a COUNT, so it could not say whether the ten
    #: unrecognised events were tool calls, message_start, or something else.
    event_kinds: Dict[str, int] = field(default_factory=dict)
    #: Count of event names beyond EVENT_BUCKETS, never dropped silently.
    event_kinds_overflow: int = 0
    #: One bounded STRUCTURAL line per tool_execution_start/end event (F-123).
    #: Names, `isError`, `durationMs` presence and KEY NAMES - never a success
    #: result value. Same rules as the fields above: a stderr diagnostic and NOT
    #: in as_metadata(), so the persisted schema and the HTTP body are unchanged.
    tool_events: Tuple[str, ...] = ()
    #: The tool ERROR text, and ONLY when `isError` was true (owner-approved Q3).
    #: This is the single place a result VALUE is printed. Bounded and collapsed
    #: in the parser; app.py redacts it again before it reaches stderr, because a
    #: tool message can quote repository content. Empty on every non-error path,
    #: which is what makes "never printed for a success" assertable.
    tool_error: str = ""
    #: Raw settled event, kept so the contract test can show the real shape and
    #: a future change in it is visible rather than guessed at.
    settled_event: Optional[Dict[str, Any]] = field(default=None, repr=False)

    @property
    def event_summary(self) -> str:
        """Event-name counts seen this run (F-123 diagnostic).

        CARRIED ON THE OUTCOME, not recomputed here: `sessions.py` does not keep
        the parser, so the outcome is the only object that reaches the caller.
        Same rules as every other diagnostic field - not in `as_metadata()`.
        """
        return format_event_kinds(self.event_kinds, self.event_kinds_overflow)

    @property
    def tool_events_summary(self) -> str:
        """The tool_execution lines joined, or `<none>` (D-45: never silent).

        A PROPERTY, and that is load-bearing: the guard comparing
        `dataclasses.fields()` against the test fake cannot see a property, which
        is exactly how `event_summary` cost seven red tests (D-55). A second
        guard compares `dir()` so both kinds are covered.
        """
        return format_tool_events(self.tool_events)

    def as_metadata(self) -> Dict[str, Any]:
        """Safe to persist: no credentials, no full transcript."""
        return {
            "status": self.status,
            # F-151: exit_code IS persisted now. It was excluded deliberately
            # before, to keep the schema and the HTTP body unchanged, but that
            # left the one fact an API client most needs - how the process
            # ended - readable only by parsing a log line. `None` still means
            # NOT OBSERVED and must never be read as success (D-69).
            "exit_code": self.exit_code,
            "exit_observation": self.exit_observation,
            "exit_reason": self.exit_reason,
            "stop_reason": self.stop_reason,
            "aborted": self.aborted,
            "disposition": self.disposition,
            "settled_seen": self.settled_seen,
            "event_count": self.event_count,
            "parse_errors": self.parse_errors,
            "unknown_events": self.unknown_events,
            "duration_s": round(self.duration_s, 2),
            "summary_chars": len(self.summary),
        }


class PiEventParser:
    """Consumes records and decides the outcome. No I/O, no clock, no Docker."""

    def __init__(self) -> None:
        self.settled: Optional[Dict[str, Any]] = None
        self.agent_end_seen = False
        self.event_count = 0
        self.unknown_events = 0
        #: Last assistant message seen (message_end or turn_end).
        self.last_message: Optional[Dict[str, Any]] = None
        #: Last non-pending stop reason from an assistant message. This, not the
        #: settled event, is what decides success.
        self.stop_reason: Optional[str] = None
        #: Deltas are appended here for a live view; message_end replaces them.
        self._deltas: List[str] = []
        self.authoritative_text: str = ""
        #: Prompt-response state (F-32).
        self.disposition: Optional[str] = None
        self.prompt_error: str = ""
        self._prompt_response_seen = False
        #: When set, only a `response` carrying this id is treated as ours.
        self._expected_request_id: Optional[str] = None
        #: EXACT event name -> count, capped at EVENT_BUCKETS. The overflow is
        #: summed under `<other>` so the tail is counted, never dropped silently.
        self.event_kinds: Dict[str, int] = {}
        #: Capped counter for names beyond EVENT_BUCKETS.
        self.event_kinds_overflow = 0
        #: Structural description of the last toolResults seen (F-123).
        #: NOTE: `turn_end` carries this and it is EMPTY on this wire (run 802).
        #: The record that actually answers F-123 is `tool_execution_end`, whose
        #: outcome is `result` + `isError` - a DIFFERENT field on a DIFFERENT
        #: record, which is why reading only this one produced no answer.
        self.tool_results_line = ""
        #: Bounded STRUCTURAL lines from tool_execution_* records, in order.
        self.tool_events: List[str] = []
        #: Tool error text, set ONLY from an isError:true tool_execution_end.
        self.tool_error = ""

    # -- correlation -------------------------------------------------------
    def expect_request_id(self, request_id: Optional[str]) -> None:
        """Declare the id we sent, so responses can be correlated.

        Command handling is asynchronous (F-28), so a response is matched by id,
        never by arrival order. If we sent an id, only that id can end our run —
        otherwise a stray unlabelled response could cancel an unrelated one.
        """
        self._expected_request_id = request_id or None

    def _response_is_ours(self, record: Dict[str, Any]) -> bool:
        rid = record.get("id")
        if self._expected_request_id is None:
            # We sent no id, so Pi echoes none. Anything carrying a non-empty id
            # belongs to some other command.
            return not (isinstance(rid, str) and rid)
        return rid == self._expected_request_id

    # -- the prompt response ----------------------------------------------
    def _observe_response(self, record: Dict[str, Any]) -> None:
        """Handle a `response` record. F-32.

        First matching prompt response wins: a second must not be able to flip a
        decision already taken mid-flight.
        """
        if self._prompt_response_seen:
            return
        if record.get("command") != PROMPT_COMMAND:
            return
        if not self._response_is_ours(record):
            return

        self._prompt_response_seen = True

        # `success: false` means rejected BEFORE acceptance: no run will start.
        if record.get("success") is False:
            err = record.get("error")
            self.prompt_error = (
                err
                if isinstance(err, str) and err.strip()
                else "the prompt command was rejected without an error message"
            )
            return

        self.disposition = extract_disposition(record)

    def run_will_not_start(self) -> bool:
        """True when Pi has told us no run is coming, so waiting is pointless.

        Two measured cases (F-32):
          * `success: false`            — rejected before acceptance
          * `disposition: "handled"`    — consumed by an extension/input handler

        `"started"` and `"queued"` both mean a run IS coming. An unknown or
        missing disposition is treated as "keep waiting", because abandoning a
        run that might be about to start is worse than waiting a little longer.
        """
        if self.prompt_error:
            return True
        return self.disposition == DISPOSITION_HANDLED

    # -- records -----------------------------------------------------------
    def observe(self, record: Dict[str, Any]) -> None:
        self.event_count += 1
        kind = event_type(record).lower()
        self._record_kind(event_type(record))
        # TOOL RESULTS ARE READ BEFORE THE DISPATCH, because `turn_end` carries
        # them and the branch below otherwise reads only `message` (F-123: the
        # result payload was arriving and being discarded).
        if "toolResults" in record:
            self.tool_results_line = describe_tool_results(record)

        if kind == SETTLED:
            # First settled event wins; a second would be a protocol surprise
            # and we keep the first so the outcome cannot be swapped mid-flight.
            if self.settled is None:
                self.settled = record
            return

        if kind == AGENT_END:
            # Recorded, never terminal. This is the trap F-19 describes.
            self.agent_end_seen = True
            return

        if kind == RESPONSE:
            # A protocol record, not an unknown event: it must not inflate
            # unknown_events, which is a flood indicator.
            self._observe_response(record)
            return

        # TOOL EXECUTION EVENTS ARE MODELLED, NOT COUNTED AS UNKNOWN (F-123).
        #
        # Run 802 measured exactly one tool_execution_start and one
        # tool_execution_end, and BOTH fell through to the generic counter: no
        # branch existed for them, so the events that prove Pi acted were filed
        # as events the gateway did not understand. That is why unknown_events
        # went 5 -> 10 when tool calls began, and why the log carried a count
        # instead of an answer.
        #
        # THE OUTCOME LIVES HERE, NOT IN toolResults. Per the JSON event stream
        # docs, tool_execution_end carries result + isError at TOP LEVEL. The
        # previous diagnostic read only turn_end.toolResults, which is EMPTY on
        # this wire - so it was structurally incapable of answering the question
        # it was written for.
        if kind in (TOOL_START, TOOL_UPDATE, TOOL_END):
            self.tool_events.append(describe_tool_execution(record))
            if kind == TOOL_END:
                # THE ERROR TEXT IS COLLECTED ON THE ERROR BRANCH ONLY
                # (owner-approved Q3). A success-path result derives from
                # repository content and is never captured, so the one place a
                # value can be printed is a failing call.
                explicit = [
                    record[k]
                    for k in ("isError", "is_error", "error")
                    if k in record
                ]
                if explicit and explicit[0]:
                    self.tool_error = tool_error_text(record.get("result"))
            return

        if kind == "message_update":
            delta = extract_delta(record)
            if delta:
                self._deltas.append(delta)
            return

        if kind in ("message_end", "turn_end"):
            message = message_payload(record)
            if message is None:
                self.unknown_events += 1
                return
            role = message.get("role")
            if role is not None and role != "assistant":
                # System and user messages carry no stop reason, and the user
                # message echoes the prompt. Run 416/420 emit both as
                # message_end, so without this guard the prompt itself briefly
                # becomes the summary — and permanently would be, if a run ended
                # before the assistant replied.
                return
            self.last_message = message
            stop = extract_stop_reason(message)
            if stop is not None:
                self.stop_reason = stop
            text = extract_text(message)
            if text:
                self.authoritative_text = text
            self._deltas.clear()
            return

        # MODELLED LIFECYCLE EVENTS ARE NOT UNKNOWN (measured on task 05deb78b,
        # deploy e7774e5). A run whose every event was expected reported
        # `event_count=15 unknown_events=5`, and its buckets summed to exactly
        # 15 - so the five were the SAME events, double-filed. They are exactly
        # these: agent_start, turn_start, message_start (x3 here). `agent_end`
        # and `agent_settled` already returned above.
        #
        # WHY THIS MATTERS RATHER THAN BEING COSMETIC: `unknown_events` exists so
        # that a FLOOD of genuinely unrecognised records is visible (F-123). A
        # baseline of 5 on every healthy run means the real signal - a run that
        # reports 8 because three records arrived for the first time - looks like
        # noise. The counter was measuring "which branches are missing", not
        # "what surprised us", and the two are different questions.
        if kind in MODELLED_LIFECYCLE_EVENTS:
            return

        # Anything else is tolerated. Requirement 1 says unknown events must not
        # break the run; we count them so a sudden flood is visible.
        self.unknown_events += 1

    def _record_kind(self, raw_name: str) -> None:
        """Count the event NAME exactly as Pi spelled it, bounded.

        Names only: never a record value. This is the measurement that makes
        `unknown_events` actionable - a count says "ten events we do not model",
        while the names say WHICH, which is what F-123 needs.
        """
        name = raw_name if isinstance(raw_name, str) and raw_name else "<no type>"
        known = self.event_kinds.get(name)
        if known is not None:
            self.event_kinds[name] = known + 1
            return
        if len(self.event_kinds) < EVENT_BUCKETS:
            self.event_kinds[name] = 1
            return
        self.event_kinds_overflow += 1

    def event_summary(self) -> str:
        """`name=count` pairs for this run. Delegates to the ONE formatter."""
        return format_event_kinds(self.event_kinds, self.event_kinds_overflow)

    def outcome(
        self,
        *,
        exit_code: Optional[int],
        stderr_text: str,
        timed_out: bool,
        cancelled: bool,
        duration_s: float,
        reader: Optional[FrameReader] = None,
    ) -> RunOutcome:
        """Decide the result.

        ORDER IS LOAD-BEARING and is tested. In precedence order:

          1. cancellation requested by the caller
          2. Pi told us no run will start (`success:false`, or "handled")
          3. wall-clock deadline
          4. no `agent_settled` event at all
          5. `agent_settled.aborted` is true  -> cancelled
          6. the assistant message's stop reason

        (1) comes first: the operator asked us to stop, so that is the reason.
        (2) comes before (3) because a rejection is a *definite answer* while a
        deadline is the *absence* of one — reporting "timed out" when Pi said
        "no run started" is a wrong reason, not a wrong status. (5) comes before
        (6) because `aborted` is Pi's purpose-built cancellation signal and a
        stop reason is a weaker, overloaded proxy for it.
        """
        summary = self.authoritative_text or "".join(self._deltas)
        aborted = self.settled is not None and self.settled.get("aborted") is True
        outcome = RunOutcome(
            status=STATUS_FAILED,
            stop_reason=self.stop_reason,
            aborted=bool(aborted),
            disposition=self.disposition,
            summary=summary,
            settled_seen=self.settled is not None,
            event_count=self.event_count,
            unknown_events=self.unknown_events,
            parse_errors=(reader.parse_errors if reader else 0),
            stderr_tail=stderr_text[-2000:] if stderr_text else "",
            duration_s=duration_s,
            exit_code=exit_code,
            settled_event=self.settled,
            tool_results_line=self.tool_results_line,
            # A SNAPSHOT, never a live reference (D-55): a record arriving after
            # the outcome was built must not retroactively edit what a finished
            # run reported.
            tool_events=tuple(self.tool_events),
            tool_error=self.tool_error,
            event_kinds=dict(self.event_kinds),
            event_kinds_overflow=self.event_kinds_overflow,
        )

        if cancelled:
            outcome.status = STATUS_CANCELLED
            outcome.exit_reason = "cancelled by request"
            return outcome

        if self.run_will_not_start():
            outcome.status = STATUS_FAILED
            if self.prompt_error:
                outcome.exit_reason = f"prompt command rejected: {self.prompt_error}"
            else:
                outcome.exit_reason = (
                    f"prompt disposition {self.disposition!r}: no run started, "
                    "so waiting for agent_settled would be wrong"
                )
            return outcome

        if timed_out:
            outcome.status = STATUS_TIMED_OUT
            outcome.exit_reason = "wall-clock deadline exceeded"
            return outcome

        if self.settled is None:
            # No settled event. This is the "required event missing" case: we
            # must fail clearly rather than assume the run finished. Note we do
            # NOT use exit_code to rescue this.
            if self.agent_end_seen:
                outcome.exit_reason = (
                    "agent_end observed but never agent_settled; treat as "
                    "incomplete rather than done"
                )
            elif exit_code not in (None, 0):
                outcome.exit_reason = f"process exited {exit_code} before settling"
            else:
                outcome.exit_reason = "no agent_settled event; outcome unknown"
            return outcome

        if aborted:
            outcome.status = STATUS_CANCELLED
            outcome.exit_reason = "agent_settled reports aborted=true"
            return outcome

        stop = self.stop_reason
        if stop is None:
            outcome.exit_reason = (
                "settled without a stop reason on any assistant message; "
                "refusing to call it success"
            )
            return outcome

        if stop in OK_STOP_REASONS:
            outcome.status = STATUS_SUCCEEDED
            outcome.exit_reason = f"settled with stop reason {stop!r}"
            return outcome

        if stop in ERROR_STOP_REASONS:
            outcome.exit_reason = f"settled with {stop!r}: {ERROR_STOP_REASONS[stop]}"
            return outcome

        outcome.exit_reason = f"settled with unrecognised stop reason {stop!r}"
        return outcome


# ── session driver ─────────────────────────────────────────────────────────

#: Upper bound on the stderr we retain. stderr is unbounded in principle; we
#: keep only the end because that is where the error usually is.
MAX_STDERR_BYTES = 64 * 1024


class PiRpcSession:
    """Drives one Pi run over any byte transport.

    The transport contract is deliberately tiny:

        write(data: bytes) -> None
        read() -> bytes            # b"" means EOF; may block

    A Docker attach socket, a subprocess pipe, or a test harness all satisfy it.
    Keeping Docker out of this file is what makes the protocol testable with no
    container.
    """

    def __init__(self, transport: Any, *, clock=time.monotonic) -> None:
        self._transport = transport
        self._clock = clock
        self._reader = FrameReader()
        self._parser = PiEventParser()
        self._stderr_parts: List[bytes] = []
        self._stderr_len = 0
        #: Set when the loop broke because `agent_settled` arrived (F-113).
        #: None means the run never settled, so there is nothing to shut down.
        self._settled_at: Optional[float] = None

    # -- stderr is separate from the protocol stream ------------------------
    def note_stderr(self, chunk: bytes) -> None:
        """Record stderr bytes, keeping a bounded tail.

        Trimming has to handle a SINGLE oversized chunk, not just many small
        ones. The first version of this method only dropped whole chunks, so one
        100 KB burst was retained in full (CI run 406, test
        test_stderr_tail_is_bounded). Now the last chunk is also trimmed in
        place, keeping its newest bytes.
        """
        if not chunk:
            return
        self._stderr_parts.append(chunk)
        self._stderr_len += len(chunk)

        # Drop whole chunks from the front while we are over budget.
        while self._stderr_len > MAX_STDERR_BYTES and len(self._stderr_parts) > 1:
            dropped = self._stderr_parts.pop(0)
            self._stderr_len -= len(dropped)

        # One chunk can still exceed the budget on its own. Trim it from the
        # left, keeping the tail: that is where errors usually land.
        if self._stderr_len > MAX_STDERR_BYTES:
            overflow = self._stderr_len - MAX_STDERR_BYTES
            head = self._stderr_parts[0]
            if overflow < len(head):
                self._stderr_parts[0] = head[overflow:]
                self._stderr_len -= overflow
            else:
                self._stderr_parts[0] = b""
                self._stderr_len = 0

    def _stderr_text(self) -> str:
        return b"".join(self._stderr_parts).decode("utf-8", errors="replace")

    def _shutdown_after_settled(self) -> None:
        """Close stdin and wait for Pi to exit, as the RPC docs prescribe (F-113).

        Closing the transport is how stdin EOF is delivered. For the attach
        transport that closes the hijacked socket, which Docker turns into end
        of the container standard input - the documented shutdown signal. The
        docs: "Closing stdin, or pi.shutdown(), stops an active live session
        before the process exits", and "When stdin closes ... the session is
        disposed, pending stdout is delivered, and normal shutdown exits with
        code 0."

        EVERY step here is best effort and NONE can change the verdict. A
        shutdown that fails is a diagnostic, not a task failure: the run itself
        settled, and reporting a transport detail as the task result is exactly
        the F-111 mistake.
        """
        closer = getattr(self._transport, "close", None)
        if closer is None:
            # Cannot signal EOF. Say so at stderr rather than pretending.
            self.note_stderr(
                b"transport has no close(); could not signal stdin EOF\n"
            )
            return
        try:
            closer()
        except Exception as exc:  # noqa: BLE001 - shutdown must never raise
            self.note_stderr(
                ("transport close failed: " + type(exc).__name__ + "\n").encode()
            )
            return

        # Bounded wait for the exit code, which is a TRANSPORT property and is
        # therefore read through the transport, never assumed.
        waiter = getattr(self._transport, "wait_for_exit", None)
        if waiter is None:
            return
        try:
            waiter(SETTLED_EXIT_TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001
            self.note_stderr(
                ("wait for exit failed: " + type(exc).__name__ + "\n").encode()
            )

    # -- prompt ------------------------------------------------------------
    def send_prompt(self, prompt: str, request_id: str = "") -> None:
        """Send a prompt command.

        THE FIELD IS `message`, NOT `text`. Verified twice: in the pi.dev RPC
        docs (STATUS.md §3) and in runs 416/420, where the accepted command was
        `{"id": "contract-1", "type": "prompt", "message": "..."}` (F-29).
        Sending `text` is the run-414 bug: Pi answers with one error response and
        never starts a run.

        The response confirms the prompt was "accepted, queued, or handled" —
        NOT that the run is complete, so it is not treated as terminal.

        `request_id`, when given, is echoed in the response so a caller can
        correlate by id rather than by arrival order (command handling is
        asynchronous). When absent, no `id` field is emitted at all: inventing
        one would produce a response carrying an id we never sent.
        """
        command: Dict[str, Any] = {"type": "prompt", "message": prompt}
        if request_id:
            command["id"] = request_id
        payload = json.dumps(command, ensure_ascii=False)
        self._transport.write(payload.encode("utf-8") + b"\n")

    # -- main loop ---------------------------------------------------------
    def run(
        self,
        prompt: str,
        *,
        deadline_s: float,
        cancelled=lambda: False,
        request_id: str = "",
    ) -> RunOutcome:
        """Pump events until settled, deadline, cancellation, rejection, or EOF.

        `cancelled` is polled between reads so a cancel request takes effect
        without waiting for the next record.

        IMPORTANT: after we see `agent_settled` we keep draining until EOF or
        deadline. Stopping early would let the pipe fill and stall Pi
        (F-22) — and the process still has to exit before the container is
        removed.

        The one exception is a rejection (`success:false` or `"handled"`): no
        run exists, so there is nothing to drain and nothing that can block on a
        full pipe. Waiting there only converts a definite answer into a
        misleading `timed_out`.
        """
        start = self._clock()
        timed_out = False
        was_cancelled = False
        self._settled_at = None

        self._parser.expect_request_id(request_id)
        self.send_prompt(prompt, request_id=request_id)

        while True:
            if cancelled():
                was_cancelled = True
                break

            if self._parser.run_will_not_start():
                # Pi told us no run is coming. Stop now: see the docstring.
                break

            # THE SETTLED EXIT (F-113). Pi in RPC mode is a PERSISTENT command
            # server: it does NOT exit when a run settles. It waits for its next
            # command on stdin. The documented client therefore breaks here, then
            # closes stdin for an orderly shutdown:
            #
            #     elif record.get("type") == "agent_settled": break
            #     process.stdin.close()
            #     process.wait()
            #
            #   -- https://pi.dev/docs/latest/rpc  ("Minimal client")
            #
            # and "When stdin closes ... the session is disposed, pending stdout
            # is delivered, and normal shutdown exits with code 0."
            #
            # WITHOUT THIS the loop could only end at EOF, the deadline, a cancel
            # or a rejection. Since the channel is deliberately kept open
            # (D-46, StdinOnce: false) the process never saw EOF, so EVERY
            # successful run waited out the full 600 s deadline. Run 742 showed
            # it from the outside: the e2e drive gave up at 240 s with the task
            # still `running` and no diff. This is the same contract the RPC
            # contract test in ci/rpc_contract_test.py has always relied on - it
            # just never exercised it, because that probe runs Pi as a CHILD
            # process with stdin=PIPE rather than over a container attach, which
            # is exactly how F-111 escaped it too.
            if self._parser.settled is not None:
                self._settled_at = self._clock()
                break

            if self._clock() - start >= deadline_s:
                timed_out = True
                break

            try:
                chunk = self._transport.read()
            except Exception as exc:  # transport died
                self.note_stderr(f"transport error: {type(exc).__name__}\n".encode())
                break

            if chunk == b"" or chunk is None:
                break  # EOF: process closed stdout

            for record in self._reader.feed(chunk):
                self._parser.observe(record)

            # Drain-only mode: once settled, keep reading to avoid stalling Pi,
            # but stop as soon as the request is cancelled.
            if self._parser.settled is not None and cancelled():
                was_cancelled = True
                break

        # ORDERLY SHUTDOWN (F-113). Breaking on agent_settled is only half of the
        # documented sequence; the other half closes stdin so Pi disposes the
        # session and exits 0. Do NOT move this after the outcome is built: the
        # outcome reads the exit code, and that is what Pi produces in response
        # to this close.
        #
        # Bounded on purpose. A process that ignored EOF and held stdout open
        # would otherwise hang the gateway, which is the exact failure this
        # change removes - so the wait has its own deadline and failing to get
        # one is recorded rather than raised.
        if self._settled_at is not None:
            self._shutdown_after_settled()

        exit_code = getattr(self._transport, "exit_code", None)

        return self._parser.outcome(
            exit_code=exit_code,
            stderr_text=self._stderr_text(),
            timed_out=timed_out,
            cancelled=was_cancelled,
            duration_s=self._clock() - start,
            reader=self._reader,
        )
