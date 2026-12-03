"""
One Pi run, driven over a container's attach stream. SECURITY-CRITICAL.

WHY THIS MODULE EXISTS
----------------------
`pi_rpc.PiRpcSession` is deliberately Docker-free: it drives a byte transport
and knows nothing about containers. `docker_client.AttachTransport` is the
transport. Something has to join them, own the lifecycle, and translate the
transport's stderr side-channel into the session's bounded tail. That is this
file, and it is deliberately the only thing it does.

WHAT IT DOES NOT DO
-------------------
It does not create, start, stop or remove containers. `app.TaskService` owns the
container lifecycle, and `finally` there removes the container on every path.
Duplicating ownership here would mean two places disagreeing about cleanup.

It does not decide success. `PiRpcSession.run()` returns a `RunOutcome` and
`pi_rpc` derives the status from the settled assistant message's stop reason,
never from an exit code (F-20). This module passes that outcome through
unchanged.

THE STDERR PROBLEM, AND WHY IT IS HANDLED HERE
----------------------------------------------
`AttachTransport.read()` returns only STDOUT payload; stderr frames are
diverted to `stderr_text()`. `PiRpcSession` feeds what `read()` gives it straight
to the JSON parser, so a stderr line on that path would be a parse error and
would inflate `parse_errors` with noise that is not a protocol fault.

So this adapter wraps the transport: every `read()` first drains any NEW stderr
into the session's own `note_stderr()`, then returns the stdout bytes. That keeps
`pi_rpc.MAX_STDERR_BYTES` as the single bound on retained stderr, instead of
accumulating a second unbounded copy here.

See DECISIONS.md D-02 (terminal event is agent_settled), D-03 (byte-level LF
framing), D-07 (the container this attaches to is built from a fixed template).
"""

from __future__ import annotations

import time
from typing import Any, Optional

import docker_client
import pi_rpc


class SessionError(Exception):
    """Base class. Callers must treat every subclass as fatal."""


class StderrDrainingTransport:
    """A transport proxy that moves stderr frames onto the session's tail.

    `pi_rpc` reads `transport.read()` and parses it as JSON records. The attach
    stream carries stderr on a separate frame type; if those bytes came through
    `read()` they would be parsed as protocol and counted as parse errors.

    This proxy reads the underlying `stderr_text()` after every read and passes
    only the NEW suffix to `note_stderr`. Diffing by length rather than by
    splitting is safe here because `stderr_text()` is a decode of an
    ever-growing bytearray: the prefix never changes, so `[seen:]` is exactly the
    new text. A decode boundary can only be at the end.
    """

    def __init__(self, inner: Any, session: Optional[pi_rpc.PiRpcSession]) -> None:
        self._inner = inner
        self._session = session
        self._seen = 0

    def write(self, data: bytes) -> None:
        self._inner.write(data)

    def read(self) -> bytes:
        chunk = self._inner.read()
        self._drain_stderr()
        return chunk

    def _drain_stderr(self) -> None:
        try:
            text = self._inner.stderr_text()
        except Exception:  # noqa: BLE001 - a transport may not expose it
            return
        if len(text) > self._seen:
            new = text[self._seen:]
            self._seen = len(text)
            if new and self._session is not None:
                self._session.note_stderr(new.encode("utf-8", "replace"))

    @property
    def exit_code(self) -> Optional[int]:
        return getattr(self._inner, "exit_code", None)

    # -- lifecycle (F-113) --------------------------------------------------
    # These MUST be forwarded. `PiRpcSession` is handed THIS proxy, not the raw
    # transport, so a `close()` that stopped here would leave the real attach
    # socket open - Docker would never see stdin EOF, Pi would never exit, and
    # the orderly shutdown would silently not happen. That is why the proxy
    # forwards rather than assuming it is the outermost object.
    def close(self) -> None:
        """Forward the stdin-EOF signal to the underlying transport."""
        closer = getattr(self._inner, "close", None)
        if closer is None:
            raise SessionError("underlying transport has no close()")
        closer()

    def wait_for_exit(self, timeout: float) -> Optional[int]:
        """Forward the bounded exit wait, and drain anything it unblocks."""
        waiter = getattr(self._inner, "wait_for_exit", None)
        if waiter is None:
            raise SessionError("underlying transport has no wait_for_exit()")
        try:
            return waiter(timeout)
        finally:
            # Final drain: shutting down can release buffered stderr frames, and
            # those are exactly the ones that explain a failure.
            self._drain_stderr()


#: How many times an "exited" question is re-asked after the run settles, and
#: how long each attempt waits. Pi has just been told to exit, so it is allowed
#: a moment to actually do it - but the run MUST NOT hang on a process that will
#: not die, because a hung gateway is the failure F-113 removed.
EXIT_STATUS_ATTEMPTS = 20
EXIT_STATUS_INTERVAL_S = 0.5


def _apply_exit_status(
    outcome: pi_rpc.RunOutcome, status: Optional["docker_client.ContainerExitStatus"]
) -> pi_rpc.RunOutcome:
    """The ONE place an exit code may change a verdict. Its own function so the
    rule is testable without a transport, a socket or a clock.

    THE PROPERTY, in both directions:

      * an OBSERVED non-zero exit turns `succeeded` into `failed`, naming the
        code. A process that exited 9 did not succeed, whatever the transcript
        said.
      * a container that IS STILL RUNNING after the shutdown budget turns
        `succeeded` into `failed`. Pi was told to exit and was waited on before
        this point, so a process still up is not "finished" in any sense the
        gateway can defend.
      * an exit we could not READ changes NOTHING. Reporting a Docker hiccup as
        the task verdict is the F-111 mistake, so an unreadable status is
        recorded as a diagnostic and the run keeps the status the transcript
        earned. This is deliberately NOT the same as "still running": one is a
        fact about the process, the other is a fact about our own blindness.

    `succeeded` is the ONLY status this may downgrade. A run already reported
    `failed`, `timed_out`, `cancelled` or `rejected` keeps its own reason: that
    reason is more specific than "the process exited", and overwriting it would
    lose why the run actually ended.
    """
    # RECORD THE STATE EITHER WAY, including when nothing was observed. An
    # unobserved exit that leaves no trace is indistinguishable from one that
    # was never attempted - which is how `exit_code=None` stayed unexplained
    # for several sessions.
    if status is None:
        outcome.exit_state = "unreadable"
        outcome.exit_observation = "unreadable"
        outcome.exit_detail = "the exit status reader could not be consulted"
        return outcome
    outcome.exit_state = status.state or "unknown"
    # WHICH CONTAINER-OBSERVATION APPLIES. Only the still-running case can be
    # decided from the LIST route alone, so only that one is set here.
    #
    # MEASURED LIVE, and this is why the rest is decided at the END: the list
    # route is STRUCTURALLY BLIND to a task container, because it is created with
    # auto_remove and Docker deletes the row at exit (D-72). A real run reported
    # `exit_detail=our container was absent from the list response` AND
    # `exit_observation=unreadable` while `exit_code=0` - the code came from
    # `wait_for_exit`, so the process WAS observed and the label was WRONG.
    # Deriving `observed` from `status.observed` asks the blind route.
    if status.running is True:
        outcome.exit_observation = "still_running"
    outcome.exit_detail = status.detail or "no detail"

    if status.running is True:
        # A PROCESS THAT IS STILL UP DID NOT FINISH. `agent_settled` says the
        # AGENT finished its work; it says nothing about the process having
        # exited, and conflating the two is exactly what made `succeeded`
        # unfalsifiable. Only `succeeded` is downgraded: a run already
        # failed/timed_out keeps its own, more specific reason.
        if outcome.status == pi_rpc.STATUS_SUCCEEDED:
            outcome.status = pi_rpc.STATUS_FAILED
            outcome.exit_reason = (
                "the run settled but the container was still running after "
                + str(EXIT_STATUS_ATTEMPTS) + " checks; agent_settled is not "
                "evidence that the process exited, and no exit code was "
                "observed"
            )
        return outcome

    if not status.observed:
        # The LIST route saw no code. The TRANSPORT may still have one (D-72: the
        # list route cannot see an auto_remove container), and that is the route
        # that actually observed the live exit - so ask the outcome, never the
        # blind reader.
        outcome.exit_observation = (
            "observed" if outcome.exit_code is not None else "unreadable"
        )
        return outcome
    # THE CODE ITSELF GOES ON THE OUTCOME. `outcome()` already ran inside
    # `_session.run()` and built it with whatever the TRANSPORT knew, which is
    # nothing on this path - so assigning to the transport afterwards (what the
    # original code did) records the code somewhere no reader ever looks, and
    # `exit_code=None` survived every fix attempt. Measured: with this line
    # absent, a container that exited 9 reported status=failed AND exit_code=None.
    outcome.exit_code = status.exit_code
    outcome.exit_observation = "observed"
    if status.exit_code == 0:
        return outcome
    if outcome.status != pi_rpc.STATUS_SUCCEEDED:
        return outcome
    outcome.status = pi_rpc.STATUS_FAILED
    outcome.exit_reason = (
        "settled cleanly but the process exited " + str(status.exit_code)
        + "; a transcript that looks complete is not evidence the process "
        "finished cleanly"
    )
    return outcome


class PiSession:
    """One run for one container. Constructed by `PiSessions.open()`.

    Holds the attach transport so `close()` can release the socket even when the
    run raised. A leaked attach socket is a leaked file descriptor inside the
    gateway and, worse, keeps the container's stdio open, which can delay its
    exit.
    """

    def __init__(
        self,
        *,
        transport: docker_client.AttachTransport,
        deadline_s: float,
        exit_code_reader: Any = None,
        exit_status_reader: Any = None,
        sleep: Any = None,
    ) -> None:
        self._transport = transport
        self._deadline_s = deadline_s
        #: RETIRED. `docker.wait()` cannot return on a blocking wait (F-142), so
        #: this is no longer consulted; it is kept as an accepted argument so a
        #: caller written against the old shape does not start raising, and any
        #: value passed is IGNORED rather than half-honoured.
        self._exit_code_reader = exit_code_reader
        #: The non-blocking replacement: returns a ContainerExitStatus.
        self._exit_status_reader = exit_status_reader
        #: Injected so the retry loop can be tested without real time passing.
        self._sleep = sleep or time.sleep
        self._session: Optional[pi_rpc.PiRpcSession] = None
        self._proxy: Optional[StderrDrainingTransport] = None

    def run(
        self,
        prompt: str,
        *,
        deadline_s: Optional[float] = None,
        cancelled=lambda: False,
        request_id: str = "",
    ) -> pi_rpc.RunOutcome:
        """Drive one run to a settled outcome.

        `deadline_s` is accepted per call because `app.py` passes it that way;
        the constructor value is the default so a caller that omits it still gets
        a bound rather than running forever.
        """
        if self._session is None:
            # ORDER IS LOAD-BEARING. The session must be handed the PROXY, not
            # the raw transport: `PiRpcSession` feeds whatever `read()` returns
            # straight into the JSON parser, and only the proxy diverts stderr
            # onto `note_stderr()`. Constructing the session with
            # `self._transport` here (the original bug) built the proxy and then
            # never put it in the read path, so `outcome.stderr_tail` was always
            # empty and the module's stated purpose did not happen.
            #
            # The proxy needs the session for `note_stderr`, so the dependency
            # runs both ways; the session does not call the transport during
            # __init__, so binding the attribute afterwards is safe.
            proxied = StderrDrainingTransport(self._transport, None)
            session = pi_rpc.PiRpcSession(proxied)
            proxied._session = session
            self._session = session
            self._proxy = proxied
        assert self._proxy is not None

        limit = self._deadline_s if deadline_s is None else deadline_s
        outcome = self._session.run(
            prompt,
            deadline_s=limit,
            cancelled=cancelled,
            request_id=request_id,
        )

        # Final drain: frames that arrived alongside the terminal event would
        # otherwise be lost, and they are exactly the ones that explain a failure.
        self._proxy._drain_stderr()

        # THE EXIT STATUS, READ AFTER THE RUN AND BEFORE THE VERDICT IS USED.
        #
        # This USED to be a `docker.wait()`, which could never return a value:
        # a wait whose exit code is not yet available BLOCKS, and Docker ignores
        # the timeout in both the body and the query form, so the call was
        # bounded by the Python transport instead (F-142). The result was
        # `exit_code=None` on EVERY run, and the gateway reported success from
        # the transcript alone.
        #
        # `exit_status()` asks the ALREADY-ALLOWLISTED list route instead, which
        # never blocks, and says which of three things is true: still running,
        # exited with N, or exited but unreadable. Still running is retried a
        # bounded number of times - Pi has just been told to stop, so it is
        # allowed a moment to actually exit - and then reported as UNOBSERVED.
        status = self._read_exit_status()
        if status is not None and status.observed:
            # Keep the transport truthful too. This is NOT where the code is
            # consumed - `_apply_exit_status` puts it on the OUTCOME - but a
            # transport that still reported None after its container was read
            # would be a second, silently-wrong answer to the same question.
            self._transport.exit_code = status.exit_code

        # The exit code is recorded AFTER `pi_rpc` decided the outcome, so it
        # cannot silently redefine success on its own (T-13 / F-20: a run that
        # settled with `error` and exited 0 is STILL a failure). It is applied
        # here instead, as ONE explicit rule, so that a process which FAILED is
        # never reported as `succeeded` merely because the transcript looked
        # complete.
        return _apply_exit_status(outcome, status)

        # The exit code lives on the container, not on the stream, so it is
        # recorded AFTER the run. It is deliberately NOT used to re-derive the
        # outcome: `pi_rpc.outcome()` already ran with the parser final state,
        # and its precedence puts "did we settle?" and the stop reason ABOVE
        # the exit code (F-20, D-02). Recomputing here would need three private
        # attributes of `pi_rpc` and would not change any verdict - it would
        # only make one failure message more specific. Not worth a second
        # implementation of the success rule, in the module that does not own it.
        return outcome

    def _read_exit_status(self):
        """Ask the container how it ended, retrying only while it is RUNNING.

        Returns a `ContainerExitStatus`, or None when the reader could not be
        consulted at all. None is NOT "exited 0" - it is "we do not know", and
        `_apply_exit_status` treats it as no evidence rather than as success.

        A reader that RAISES is swallowed to None on purpose: `sessions.py` owns
        no Docker policy, and a socket hiccup must not become a task verdict.
        """
        if self._exit_status_reader is None:
            return None
        last = None
        for attempt in range(EXIT_STATUS_ATTEMPTS):
            try:
                status = self._exit_status_reader()
            except Exception:  # noqa: BLE001 - a reader must never fail a run
                return None
            if status is None:
                return None
            last = status
            # Stop as soon as the question has a final answer: an observed
            # exit code, or any state that is not "still running".
            if status.running is not True:
                return status
            if attempt + 1 < EXIT_STATUS_ATTEMPTS:
                self._sleep(EXIT_STATUS_INTERVAL_S)
        return last

    def close(self) -> None:
        try:
            self._transport.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "PiSession":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class PiSessions:
    """Opens a `PiSession` for a container. This is the collaborator `app.py` injects.

    `open(docker, container_id)` matches the call in `TaskService._run`:
        session = self._sessions.open(self._docker, container_id)

    The socket path is configuration, not input: it is passed at construction so
    nothing in the request path can choose where the gateway connects.
    """

    def __init__(
        self,
        *,
        socket_path: str,
        deadline_s: float = 600.0,
        transport_factory: Any = None,
    ) -> None:
        if not isinstance(socket_path, str) or not socket_path:
            raise SessionError("socket_path is required")
        self._socket_path = socket_path
        self._deadline_s = deadline_s
        self._factory = transport_factory or (
            lambda path, cid: docker_client.AttachTransport(path, cid)
        )

    def open(self, docker: Any, container_id: str) -> PiSession:
        """Attach to `container_id` and return a session bound to that stream.

        The attach goes through `docker.attach()` rather than constructing a
        transport here, so the `_known` guard in `docker_client` applies: this
        cannot be aimed at a container the gateway did not create or list.
        """
        if not hasattr(docker, "attach"):
            raise SessionError("docker client does not support attach")
        transport = docker.attach(container_id, socket_path=self._socket_path)
        transport.open()

        # NON-BLOCKING, on purpose. The previous version called `docker.wait()`
        # here, which blocks until the container exits and could therefore never
        # report a code (F-142: Docker ignores the wait timeout in BOTH the body
        # and query forms, so the call ran to the Python transport's deadline).
        # `exit_status()` reads the already-allowlisted list route and returns
        # immediately, so the retry loop above - not Docker - owns the waiting.
        def read_exit_status() -> "docker_client.ContainerExitStatus":
            return docker.exit_status(container_id)

        return PiSession(
            transport=transport,
            deadline_s=self._deadline_s,
            exit_status_reader=read_exit_status,
        )
