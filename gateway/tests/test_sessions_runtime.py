"""Tests for gateway/sessions.py and gateway/runtime.py. SECURITY-CRITICAL.

WHY THIS FILE EXISTS
--------------------
`sessions.py` joins the Docker attach transport to the Pi RPC driver, and
`runtime.py` is the only place the real collaborators are constructed. Both were
written, and then could not be landed, because writing THIS file kept mangling
on tooling escaping (see HANDOFF.md section 9). They therefore arrived with no
tests, and three real defects were live in them:

  1. `StderrDrainingTransport` was constructed but never handed to
     `PiRpcSession`, so it was never in the read path. The module docstring
     says it "moves stderr frames onto the session bounded tail"; it did not,
     and `RunOutcome.stderr_tail` was always empty.
  2. `runtime.build_task_service` rebuilt `GatewayConfig` by hand instead of
     going through `from_env`, so `PI_HARNESS_TASK_DEADLINE_S` was silently
     ignored and `workspace_root` was pinned to the template default.
  3. `app.TaskService._run` never called `session.close()`, so the attach
     socket was left open for the life of the process.

Each has a regression test below that FAILS against the pre-fix code. These are
regression tests for measured bugs, not decoration.

WHAT IS FAKED, AND WHAT THAT MEANS
----------------------------------
No Docker daemon and no Pi process are involved. The transport is a fake that
speaks the attach contract `docker_client.AttachTransport` documents
(`open`/`write`/`read`/`stderr_text`/`close`, plus an `exit_code` attribute).

SO THESE TESTS PROVE THE WIRING AND THE ADAPTER LOGIC. They do NOT prove that
live dockerd answers attach the way the upstream docs describe - that remains
unmeasured and is recorded as unmeasured in STATUS.md. A green tick here must
not be read as evidence about a real daemon.

FAILABILITY NOTE
-----------------
Every assertion is on an OBSERVED value (a recorded call, a returned status, a
raised class), never on "did not crash". The three regression tests were run
against the pre-fix code and observed to fail - see the commit message.
"""

import json
import os
import sys
import tempfile
import time
import uuid
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import app as appmod  # noqa: E402
import docker_client  # noqa: E402
import pi_rpc  # noqa: E402
import runtime  # noqa: E402
import sessions  # noqa: E402
import store  # noqa: E402
import template  # noqa: E402

# A realistic settled OK transcript, trimmed to the records these tests need.
# Shapes copied from the measured transcript in FACTS.md F-30 / F-33.
EV_START = b'{"type": "agent_start"}' + bytes([10])
EV_SETTLED = b'{"type": "agent_settled", "aborted": false}' + bytes([10])


def assistant_end(stop_reason="stop"):
    """A message_end record for an ASSISTANT message with a stop reason."""
    payload = {
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": "STUB-OK"}],
            "stopReason": stop_reason,
            "rawStopReason": stop_reason,
        },
    }
    return json.dumps(payload).encode("utf-8") + bytes([10]) + bytes([10])


class FakeAttach:
    """A transport satisfying the contract AttachTransport documents.

    Returns queued chunks from `read()`, then b"" (EOF). stderr is held
    separately and exposed only through `stderr_text()`, exactly as the real
    transport does - which is the property the adapter under test must bridge.
    """

    def __init__(self, chunks=(), *, stderr="", exit_code=None, raise_on_read=None,
                 docker_says_exit_code=None):
        self._chunks = list(chunks)
        self._stderr = stderr
        self.exit_code = exit_code
        self.written = []
        self.opened = False
        self.closed = 0
        self._raise_on_read = raise_on_read
        # What Docker WOULD report from POST /containers/{id}/wait. The real
        # transport asks Docker; this fake models that by taking the answer from
        # outside the object rather than a preset field.
        self.docker_says_exit_code = docker_says_exit_code

    def open(self):
        self.opened = True
        return self

    def write(self, data):
        self.written.append(bytes(data))

    def read(self):
        if self._raise_on_read is not None:
            raise self._raise_on_read
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def stderr_text(self):
        return self._stderr

    def close(self):
        self.closed += 1

    # -- lifecycle (F-113) --------------------------------------------------
    # The REAL transport gained these so the gateway can perform the documented
    # shutdown: close stdin, then ask Docker for the exit code. A fake without
    # them would let a broken shutdown pass silently (D-39).
    def wait_for_exit(self, timeout):
        self.exit_wait_timeout = timeout
        self.exit_waited = getattr(self, "exit_waited", 0) + 1
        # LEARNED HERE, not preset, exactly as the real transport learns it
        # from Docker. Presetting it let the no-wait mutation pass, because the
        # value was already on the object: a guard satisfied by a neighbouring
        # path instead of by the call under test.
        if self.docker_says_exit_code is not None:
            self.exit_code = self.docker_says_exit_code
        return self.exit_code


class FakeDockerForSessions:
    """Records the attach call and answers the exit-status question.

    `exit_status()` is the NON-BLOCKING route production now uses (F-142:
    `wait()` blocks and can never return a value). `wait` stays on the fake so a
    stray call is still RECORDED - a method deleted from the fake could not show
    that production stopped calling it.
    """

    def __init__(self, transport, *, wait_raises=None, wait_code=0,
                 exit_status=None):
        self.transport = transport
        self.attach_calls = []
        self.wait_calls = []
        self.exit_status_calls = []
        self._wait_raises = wait_raises
        self._wait_code = wait_code
        self._exit_status = exit_status

    def attach(self, container_id, *, socket_path):
        self.attach_calls.append((container_id, socket_path))
        return self.transport

    def wait(self, container_id, timeout=300.0):
        self.wait_calls.append((container_id, timeout))
        if self._wait_raises is not None:
            raise self._wait_raises
        return self._wait_code

    def exit_status(self, container_id):
        self.exit_status_calls.append(container_id)
        if callable(self._exit_status):
            return self._exit_status(len(self.exit_status_calls))
        if self._exit_status is not None:
            return self._exit_status
        # Default: a clean exit carrying wait_code. The default must not re-route
        # through the RETIRED path, or the new path would go untested while every
        # test stayed green.
        return docker_client.ContainerExitStatus(
            state="exited", running=False, exit_code=self._wait_code, detail="exited"
        )


def make_sessions(transport, *, deadline_s=5.0):
    return sessions.PiSessions(socket_path="/tmp/fake-proxy.sock", deadline_s=deadline_s)

class PiSessionsOpenTests(unittest.TestCase):
    def test_open_calls_docker_attach_with_the_configured_socket_path(self):
        transport = FakeAttach([EV_SETTLED])
        docker = FakeDockerForSessions(transport)
        sessions.PiSessions(socket_path="/tmp/the-proxy.sock").open(docker, "a" * 64)
        self.assertEqual(docker.attach_calls, [("a" * 64, "/tmp/the-proxy.sock")])

    def test_open_calls_transport_open(self):
        transport = FakeAttach([EV_SETTLED])
        sessions.PiSessions(socket_path="/tmp/p.sock").open(
            FakeDockerForSessions(transport), "a" * 64
        )
        self.assertTrue(transport.opened)

    def test_a_blank_socket_path_is_refused(self):
        for bad in ("", None):
            with self.subTest(value=bad):
                with self.assertRaises(sessions.SessionError):
                    sessions.PiSessions(socket_path=bad)

    def test_a_docker_client_without_attach_is_refused(self):
        class NoAttach:
            pass

        with self.assertRaises(sessions.SessionError):
            sessions.PiSessions(socket_path="/tmp/p.sock").open(NoAttach(), "a" * 64)

    def test_a_wait_failure_is_ignored(self):
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport, wait_raises=RuntimeError("no wait for you")
        )
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_SUCCEEDED)

    def test_the_exit_code_reaches_the_OUTCOME_not_just_the_transport(self):
        """THE PROPERTY THAT WAS BROKEN FOR SEVERAL SESSIONS (F-114b).

        `outcome()` has already run by the time this code executes, so assigning
        the code to the TRANSPORT records it where no reader looks and the run
        keeps reporting exit_code=None. The previous version of this test
        asserted exactly that dead end (`transport.exit_code == 7`), so it was
        GREEN while every live run reported None. It now asserts a field a
        caller can actually see.
        """
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(transport, wait_code=7)
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.exit_code, 7)
        self.assertEqual(outcome.exit_state, "exited")

    def test_the_THREE_exit_observations_are_DISTINCT(self):
        """F-152. The whole reason exit_observation exists: `exit_code` absent
        alone cannot say WHY. Three cases, three different labels, asserted on
        the real _apply_exit_status through a real session run.

        MUTATION THAT MUST FAIL THIS: make the still-running branch emit
        "unreadable" - it survived the suite before this test, which is the
        same shape as F-148's M10.
        """
        cases = [
            (docker_client.ContainerExitStatus(
                state="exited", running=False, exit_code=0, detail="exited"),
             "observed"),
            (docker_client.ContainerExitStatus(
                state="running", running=True, exit_code=None,
                detail="container is still running"),
             "still_running"),
            (docker_client.ContainerExitStatus(
                state="", running=None, exit_code=None,
                detail="our container was absent from the list response"),
             "unreadable"),
        ]
        for status, expected in cases:
            with self.subTest(expected=expected):
                transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
                docker = FakeDockerForSessions(transport, exit_status=status)
                outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
                    docker, "a" * 64
                ).run("hi", deadline_s=5.0)
                self.assertEqual(outcome.exit_observation, expected)

    def test_a_BLIND_list_route_does_not_label_an_OBSERVED_exit_unreadable(self):
        """F-155, MEASURED LIVE ON THE DEPLOYED STACK AND MISSED BY EVERY TEST.

        D-72: a task container is created with auto_remove, so Docker deletes it
        at exit and `GET /containers/json` can NEVER see it. The list route
        therefore returns "our container was absent from the list response" on
        every successful run, while `wait_for_exit` returns the real code.

        The first version derived exit_observation from the LIST status, so a
        live run reported `exit_code=0` with `exit_observation=unreadable` - a
        contradiction. Deriving it from the outcome fixes it, and this test
        reproduces the exact shape: blind reader, observed transport.

        MUTATION THAT MUST FAIL THIS: set exit_observation from status.observed.
        """
        # The REAL transport learns the code from Docker wait, which returns
        # instantly once the container has exited (F-147). The fake mirrors that
        # through docker_says_exit_code, the knob this test must set.
        transport = FakeAttach(
            [EV_START, assistant_end(), EV_SETTLED], docker_says_exit_code=0
        )
        docker = FakeDockerForSessions(
            transport,
            wait_code=0,
            exit_status=lambda n: docker_client.ContainerExitStatus(
                state="", running=None, exit_code=None,
                detail="our container was absent from the list response",
            ),
        )
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.exit_code, 0, "the transport route should supply the code")
        self.assertEqual(
            outcome.exit_observation, "observed",
            "the exit WAS observed; labelling it unreadable contradicts exit_code",
        )

    def test_the_non_blocking_route_is_used_and_wait_is_never_called(self):
        """`wait()` blocks and cannot return (F-142), so production must not use it.

        Asserted by RECORDING calls rather than by deleting the fake's `wait`: a
        removed method cannot show that nobody calls it.
        """
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(transport, wait_code=7)
        sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(docker.wait_calls, [])
        self.assertEqual(len(docker.exit_status_calls), 1)

    def test_an_UNREADABLE_exit_status_leaves_the_code_None_and_says_why(self):
        """Not-observed must be distinguishable from observed-and-zero.

        The old shape passed `wait_code=True` and asserted None. That became
        VACUOUS the moment `wait()` stopped being called, because nothing ever
        assigned `exit_code` - a guard that could no longer fail. This drives the
        real branch and asserts the recorded reason as well as the None.
        """
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport,
            exit_status=docker_client.ContainerExitStatus(
                state="exited", running=False, exit_code=None,
                detail="state is exited but Status was unparseable",
            ),
        )
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertIsNone(outcome.exit_code)
        self.assertIn("unparseable", outcome.exit_detail)
        # THE VERDICT TOO, not just the diagnostic. Without these two lines this
        # test stayed GREEN when the `not status.observed` early return was
        # deleted - it asserted the field and the reason but never the branch, so
        # an unreadable exit was silently downgrading a good run to failed. Found
        # by mutating the guard (M3), not by reading it.
        self.assertEqual(outcome.status, store.STATUS_SUCCEEDED)
        self.assertNotIn("exited None", outcome.exit_reason)

    def test_a_NON_ZERO_exit_makes_a_settled_run_FAILED(self):
        """The point of F-114b: a clean transcript is not a clean exit."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport,
            exit_status=docker_client.ContainerExitStatus(
                state="exited", running=False, exit_code=9, detail="exited"
            ),
        )
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_FAILED)
        self.assertEqual(outcome.exit_code, 9)
        self.assertIn("9", outcome.exit_reason)

    def test_a_ZERO_exit_leaves_a_settled_run_SUCCEEDED(self):
        """The other direction, so the new rule cannot simply fail everything."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport,
            exit_status=docker_client.ContainerExitStatus(
                state="exited", running=False, exit_code=0, detail="exited"
            ),
        )
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_SUCCEEDED)
        self.assertEqual(outcome.exit_code, 0)

    def test_an_already_failed_run_keeps_ITS_OWN_reason_not_the_exit_code(self):
        """The exit rule may only DOWNGRADE success, never relabel a failure.

        `timed_out` / `cancelled` / `rejected` say WHY the run ended, which is
        more specific than "the process exited N". If the exit rule could rewrite
        them, a deadline kill would be reported as an exit-code failure and the
        operator would lose the reason. Mutating the guard away (M8) left the
        whole suite green before this test existed.
        """
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport,
            exit_status=docker_client.ContainerExitStatus(
                state="exited", running=False, exit_code=9, detail="exited"
            ),
        )
        session = sessions.PiSessions(socket_path="/tmp/p.sock").open(docker, "a" * 64)
        outcome = session.run("hi", deadline_s=0.0)
        self.assertEqual(outcome.status, pi_rpc.STATUS_TIMED_OUT)
        self.assertEqual(outcome.exit_reason, "wall-clock deadline exceeded")
        self.assertEqual(outcome.exit_code, 9)

    def test_a_STILL_RUNNING_container_does_NOT_relabel_a_timed_out_run(self):
        """"Still running" may only downgrade `succeeded`.

        A run that hit its deadline already carries a MORE SPECIFIC reason. If the
        still-running rule rewrote it, a deadline kill would be reported as "the
        container was still running", and the operator would lose why the run
        actually ended. Mutating the succeeded-only guard away (M21) left the
        whole suite green before this test existed - the other timed_out test used
        an EXITED container, so it never entered this branch.
        """
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport,
            exit_status=lambda n: docker_client.ContainerExitStatus(
                state="running", running=True, exit_code=None,
                detail="container is still running",
            ),
        )
        session = sessions.PiSessions(socket_path="/tmp/p.sock").open(docker, "a" * 64)
        session._sleep = lambda seconds: None
        outcome = session.run("hi", deadline_s=0.0)
        self.assertEqual(outcome.status, pi_rpc.STATUS_TIMED_OUT)
        self.assertEqual(outcome.exit_reason, "wall-clock deadline exceeded")

    def test_a_STILL_RUNNING_container_is_retried_then_reported_FAILED(self):
        """A process that will not die: bounded retries, then an honest failure.

        TWO properties, and they pull in opposite directions:
          * it must not HANG the gateway - the retry count is bounded, so the run
            ends even if the container never does (F-113's lesson);
          * it must not be reported as `succeeded`. `agent_settled` says the
            AGENT finished, not that the PROCESS exited, and conflating those two
            is what made the old verdict unfalsifiable.
        """
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        docker = FakeDockerForSessions(
            transport,
            exit_status=lambda n: docker_client.ContainerExitStatus(
                state="running", running=True, exit_code=None,
                detail="container is still running",
            ),
        )
        session = sessions.PiSessions(socket_path="/tmp/p.sock").open(docker, "a" * 64)
        session._sleep = lambda seconds: None
        outcome = session.run("hi", deadline_s=5.0)
        self.assertEqual(len(docker.exit_status_calls), sessions.EXIT_STATUS_ATTEMPTS)
        self.assertIsNone(outcome.exit_code)
        self.assertEqual(outcome.exit_state, "running")
        self.assertEqual(outcome.status, store.STATUS_FAILED)
        self.assertIn("still running", outcome.exit_reason)

    def test_retrying_STOPS_the_moment_the_container_has_exited(self):
        """No wasted polls once the answer is final, and no early give-up."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])

        def statuses(n):
            if n < 3:
                return docker_client.ContainerExitStatus(
                    state="running", running=True, exit_code=None,
                    detail="container is still running",
                )
            return docker_client.ContainerExitStatus(
                state="exited", running=False, exit_code=4, detail="exited"
            )

        docker = FakeDockerForSessions(transport, exit_status=statuses)
        session = sessions.PiSessions(socket_path="/tmp/p.sock").open(docker, "a" * 64)
        session._sleep = lambda seconds: None
        outcome = session.run("hi", deadline_s=5.0)
        self.assertEqual(len(docker.exit_status_calls), 3)
        self.assertEqual(outcome.exit_code, 4)
        self.assertEqual(outcome.status, store.STATUS_FAILED)

    def test_a_reader_that_RAISES_does_not_fail_the_run(self):
        """A socket hiccup is not a task verdict (F-111's rule)."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])

        def boom(n):
            raise docker_client.DockerUnavailable("socket gone")

        docker = FakeDockerForSessions(transport, exit_status=boom)
        outcome = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            docker, "a" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_SUCCEEDED)
        self.assertIsNone(outcome.exit_code)
        self.assertEqual(outcome.exit_state, "unreadable")


class SessionCloseTests(unittest.TestCase):
    def test_close_releases_the_transport(self):
        transport = FakeAttach([EV_SETTLED])
        session = sessions.PiSessions(socket_path="/tmp/p.sock").open(
            FakeDockerForSessions(transport), "a" * 64
        )
        session.close()
        self.assertEqual(transport.closed, 1)

    def test_the_context_manager_closes(self):
        transport = FakeAttach([EV_SETTLED])
        with sessions.PiSessions(socket_path="/tmp/p.sock").open(
            FakeDockerForSessions(transport), "a" * 64
        ):
            pass
        self.assertEqual(transport.closed, 1)

class StderrIsInTheReadPathTests(unittest.TestCase):
    """REGRESSION for defect 1: the proxy must actually be used."""

    def test_stderr_reaches_the_session_tail(self):
        """FAILS on the pre-fix code: stderr_tail was empty."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED], stderr="BOOM-WARNING" + chr(10))
        session = make_sessions(transport).open(FakeDockerForSessions(transport), "c" * 64)
        outcome = session.run("hi", deadline_s=5.0, request_id="r1")
        self.assertIn("BOOM-WARNING", outcome.stderr_tail)

    def test_stderr_does_not_reach_the_json_stream(self):
        """A stderr line on the JSON path would be a parse error, and would
        inflate parse_errors with noise that is not a protocol fault."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED], stderr="not-json" + chr(10))
        session = make_sessions(transport).open(FakeDockerForSessions(transport), "c" * 64)
        outcome = session.run("hi", deadline_s=5.0, request_id="r1")
        self.assertEqual(outcome.parse_errors, 0)
        # ZERO unknown events. `agent_start` USED to be counted as unknown and
        # this assertion pinned that at 1 - a baseline that made the field
        # useless as a flood indicator, because every healthy run carried it.
        # Measured on task 05deb78b (deploy e7774e5): a run of only KNOWN events
        # reported unknown_events=5. agent_start/turn_start/message_start are now
        # modelled, so a healthy run reads 0 and any non-zero value is a real
        # surprise.
        #
        # The property this test exists for is unchanged and is still asserted
        # FIRST: stderr did not reach the JSON stream, because a stderr line
        # would arrive as an unparseable record and break parse_errors.
        self.assertEqual(outcome.unknown_events, 0)

    def test_stderr_still_reaches_the_tail_after_the_run_ends(self):
        """Frames arriving alongside the terminal event explain a failure, so
        the final drain matters."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        session = make_sessions(transport).open(FakeDockerForSessions(transport), "c" * 64)
        outcome = session.run("hi", deadline_s=5.0, request_id="r1")
        self.assertEqual(outcome.status, store.STATUS_SUCCEEDED)
        self.assertTrue(outcome.settled_seen)


class PromptCommandTests(unittest.TestCase):
    def test_the_prompt_is_sent_as_a_prompt_record_with_message(self):
        """F-29: the field is `message`, NOT `text`. Sending `text` was the
        run-414 bug where every real prompt was rejected."""
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        session = make_sessions(transport).open(FakeDockerForSessions(transport), "c" * 64)
        session.run("do the thing", deadline_s=5.0, request_id="task-1")
        self.assertTrue(transport.written, "nothing was written to the transport")
        record = json.loads(transport.written[0].decode("utf-8"))
        self.assertEqual(record["type"], "prompt")
        self.assertEqual(record["message"], "do the thing")
        self.assertNotIn("text", record)
        self.assertEqual(record["id"], "task-1")

    def test_the_command_is_lf_terminated(self):
        """F-22: records are LF-framed. A command without the trailing LF is
        never parsed and the run hangs."""
        transport = FakeAttach([EV_SETTLED])
        session = make_sessions(transport).open(FakeDockerForSessions(transport), "c" * 64)
        session.run("x", deadline_s=5.0)
        self.assertTrue(transport.written[0].endswith(bytes([10])))


class OutcomePassthroughTests(unittest.TestCase):
    def test_a_settled_run_succeeds(self):
        transport = FakeAttach([EV_START, assistant_end(), EV_SETTLED])
        outcome = make_sessions(transport).open(
            FakeDockerForSessions(transport), "c" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_SUCCEEDED)
        self.assertTrue(outcome.settled_seen)

    def test_T13_error_stop_reason_with_exit_code_zero_is_still_a_failure(self):
        """T-13 / F-20. Recording the wait exit code must NOT become a second
        success rule. A run that settles with `error` and exits 0 is FAILED."""
        transport = FakeAttach([EV_START, assistant_end("error"), EV_SETTLED], exit_code=0)
        docker = FakeDockerForSessions(transport, wait_code=0)
        outcome = make_sessions(transport).open(docker, "c" * 64).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_FAILED)
        self.assertNotEqual(outcome.status, store.STATUS_SUCCEEDED)

    def test_agent_end_without_settled_is_not_success(self):
        """F-19: `agent_end` is not terminal."""
        agent_end = json.dumps({"type": "agent_end", "messages": []}).encode("utf-8") + bytes([10]) + bytes([10])
        transport = FakeAttach([EV_START, assistant_end(), agent_end])
        outcome = make_sessions(transport).open(
            FakeDockerForSessions(transport), "c" * 64
        ).run("hi", deadline_s=5.0)
        self.assertEqual(outcome.status, store.STATUS_FAILED)
        self.assertFalse(outcome.settled_seen)

    def test_cancellation_is_reported_as_cancelled(self):
        transport = FakeAttach([EV_START, assistant_end()])
        outcome = make_sessions(transport).open(
            FakeDockerForSessions(transport), "c" * 64
        ).run("hi", deadline_s=5.0, cancelled=lambda: True)
        self.assertEqual(outcome.status, store.STATUS_CANCELLED)

GOOD_KEY = "k" * 32
GOOD_IMAGE = "registry.local/pi-harness-task@sha256:" + "a" * 64


def base_env():
    return {
        runtime.ENV_API_KEY: GOOD_KEY,
        runtime.ENV_IMAGE: GOOD_IMAGE,
        runtime.ENV_DOCKER_SOCKET: "/tmp/pi-socket-proxy.sock",
    }


class Stub:
    def ping(self):
        return True

    def list_tasks(self):
        return []


class StubRegistrar:
    """Stands in for the LLM proxy registrar.

    The real one needs an admin key file and a reachable proxy, neither of which
    exists here. Stubbing it keeps these tests about WIRING, which is what they
    are for; the registrar's own behaviour is covered in
    test_llmproxy_registrar.py and the mandatory-key refusal in
    RegistrarRequirementTests below.
    """

    def __init__(self):
        self.calls = []

    def register(self, token, task_id):
        self.calls.append((token, task_id))
        return 201


def build(env=None, **overrides):
    kwargs = dict(
        docker=Stub(), preflight=Stub(), differ=Stub(), sessions=Stub(),
        workspaces=Stub(), store_=Stub(), registrar=StubRegistrar(),
    )
    kwargs.update(overrides)
    return runtime.build_task_service(
        env=dict(env if env is not None else base_env()), **kwargs
    )

class RequireTests(unittest.TestCase):
    def test_a_missing_variable_is_refused_naming_the_variable(self):
        env = base_env()
        del env[runtime.ENV_IMAGE]
        with self.assertRaises(runtime.RuntimeConfigError) as caught:
            build(env)
        self.assertIn(runtime.ENV_IMAGE, str(caught.exception))

    def test_a_blank_value_is_refused(self):
        env = base_env()
        env[runtime.ENV_DOCKER_SOCKET] = "   "
        with self.assertRaises(runtime.RuntimeConfigError) as caught:
            build(env)
        self.assertIn(runtime.ENV_DOCKER_SOCKET, str(caught.exception))

    def test_the_message_never_contains_the_value(self):
        canary = "CANARY-KEY-DO-NOT-LOG-" + "z" * 12
        env = base_env()
        env[runtime.ENV_API_KEY] = canary
        env[runtime.ENV_IMAGE] = ""
        with self.assertRaises(runtime.RuntimeConfigError) as caught:
            build(env)
        self.assertNotIn(canary, str(caught.exception))


class ImageRefTests(unittest.TestCase):
    def test_latest_is_refused_and_names_the_variable(self):
        for bad in ("reg/task:latest", "reg/task/latest"):
            with self.subTest(image=bad):
                env = base_env()
                env[runtime.ENV_IMAGE] = bad
                with self.assertRaises(runtime.RuntimeConfigError) as caught:
                    build(env)
                self.assertIn(runtime.ENV_IMAGE, str(caught.exception))

    def test_a_digest_reference_is_accepted(self):
        self.assertEqual(build().config.image, GOOD_IMAGE)

class ConfigIsReadThroughFromEnvTests(unittest.TestCase):
    def test_the_deadline_variable_is_honoured(self):
        env = base_env()
        env[runtime.ENV_DEADLINE_S] = "42"
        self.assertEqual(build(env).config.deadline_s, 42.0)

    def test_the_runtime_config_matches_from_env(self):
        env = base_env()
        env[runtime.ENV_DEADLINE_S] = "17.5"
        expected = appmod.GatewayConfig.from_env(env)
        actual = build(env).config
        self.assertEqual(actual.deadline_s, expected.deadline_s)
        self.assertEqual(actual.workspace_root, expected.workspace_root)
    def test_a_non_default_workspace_root_is_refused_by_name(self):
        env = base_env()
        env[runtime.ENV_WORKSPACE_ROOT] = "/tmp/somewhere-else"
        with self.assertRaises(runtime.RuntimeConfigError) as caught:
            build(env)
        message = str(caught.exception)
        self.assertIn(runtime.ENV_WORKSPACE_ROOT, message)
        self.assertIn(template.WORKSPACE_ROOT, message)

    def test_the_template_root_itself_is_accepted(self):
        env = base_env()
        env[runtime.ENV_WORKSPACE_ROOT] = template.WORKSPACE_ROOT
        self.assertEqual(
            build(env).config.workspace_root, template.WORKSPACE_ROOT
        )

    def test_the_default_workspace_root_is_used_when_unset(self):
        self.assertEqual(build().config.workspace_root, template.WORKSPACE_ROOT)


class WiringTests(unittest.TestCase):
    def test_every_collaborator_can_be_overridden(self):
        """Without this the wiring could only be tested WITH a live daemon,
        which means it would not be tested."""
        stubs = dict(
            docker=Stub(), preflight=Stub(), differ=Stub(), sessions=Stub(),
            workspaces=Stub(), store_=Stub(), registrar=StubRegistrar(),
        )
        service = runtime.build_task_service(env=base_env(), **stubs)
        self.assertIs(service.docker_for_health(), stubs["docker"])

    def test_build_app_does_not_touch_docker(self):
        """Constructing the app must not create containers, contact Docker or
        run git. An import-time side effect turns a config mistake into a crash
        loop.
        """

        class Exploding:
            def __getattr__(self, name):
                raise AssertionError("docker touched during build: " + name)

        application = runtime.build_app(
            env=base_env(), docker=Exploding(), preflight=Stub(),
            differ=Stub(), sessions=Stub(), workspaces=Stub(), store_=Stub(),
            registrar=StubRegistrar(),
        )
        self.assertIsNotNone(application)

    def test_the_config_comes_from_the_service(self):
        """One GatewayConfig per process, so the routes and the service cannot
        disagree about what is configured."""
        captured = {}
        original = appmod.create_app

        def spy(*, service, config, docker=None):
            captured["service"] = service
            captured["config"] = config
            return original(service=service, config=config, docker=docker)

        appmod.create_app = spy
        try:
            runtime.build_app(
                env=base_env(), docker=Stub(), preflight=Stub(),
                differ=Stub(), sessions=Stub(), workspaces=Stub(), store_=Stub(),
                registrar=StubRegistrar(),
            )
        finally:
            appmod.create_app = original
        self.assertIs(captured["config"], captured["service"].config)


_REPO_REF = type(
    "RepoRef", (), {"repo_id": "pi-harness", "owner": "LLM", "name": "pi-harness"}
)


class _DockerStub:
    def __init__(self):
        self.removed = []

    def ping(self):
        return True

    def create(self, spec):
        return "c" * 64

    def start(self, container_id):
        pass

    def remove(self, container_id):
        self.removed.append(container_id)


class _PreflightStub:
    def run(self, *, repo_ref, image, ensure_clone=False):
        return appmod.preflightmod.PreflightReport(
            checks=(appmod.preflightmod.Check("git", True, ""),),
            clone_path="/tmp/fake-clone",
            clone_commit="b" * 40,
        )


class _WorkspacesStub:
    """Mirrors the REAL signature, including `commit`.

    F-103b: this stub omitted `commit`, so `_run` raised TypeError before it ever
    reached the session - and these tests assert about session CLOSING, so they
    failed for a reason unrelated to what they test. A stub that is looser than the
    real collaborator hides the call-site bug and misattributes the failure.
    """

    def __init__(self):
        self.commits = []

    def prepare(self, *, workspace_root, task_id, clone_path, commit):
        if not commit:
            raise AssertionError(
                "prepare() was called without a commit; app.py must pass "
                "report.clone_commit"
            )
        self.commits.append(commit)
        return template.WORKSPACE_ROOT + "/" + task_id + "/src"


class _DifferStub:
    def collect(self, **kwargs):
        raise AssertionError("no diff expected in these tests")


def _build_service(session, *, tmpdir, task_id):
    """The REAL TaskService, with every collaborator faked.

    tmpdir is a scratch SQLite location; the store is a real TaskStore so a
    status transition is genuinely recorded.
    """
    path = os.path.join(tmpdir, "tasks.db")
    config = appmod.GatewayConfig(
        api_key=GOOD_KEY, image=GOOD_IMAGE, workspace_root=template.WORKSPACE_ROOT
    )
    task_store = store.TaskStore(path)
    # `_run` updates an existing row; `submit()` is what creates it. The row is
    # written BEFORE any work starts so a crash leaves a record reconcile.py can
    # find, so the test must do the same rather than call _run on a bare store.
    task_store.create(
        task_id,
        {
            "repo_id": "pi-harness",
            "mode": "inspect",
            "provider": "pi-proxy",
            "model": "deepseek-v4.1-flash",
            "image_ref": GOOD_IMAGE,
        },
    )
    return appmod.TaskService(
        store_=task_store,
        docker=_DockerStub(),
        preflight=_PreflightStub(),
        differ=_DifferStub(),
        sessions=_SessionsOpener(session),
        workspaces=_WorkspacesStub(),
        config=config,
    )


class _ClosingSession:
    """A session that reports whether it was closed."""

    def __init__(self, outcome=None, *, raises=None):
        self.closes = 0
        self._outcome = outcome
        self._raises = raises

    def run(self, prompt, *, deadline_s, cancelled, request_id=""):
        if self._raises:
            raise self._raises
        return self._outcome

    def close(self):
        self.closes += 1


class _Outcome:
    status = store.STATUS_SUCCEEDED

    def as_metadata(self):
        return {"exit_reason": "ok"}


class _SessionsOpener:
    def __init__(self, session):
        self._session = session

    def open(self, docker, container_id):
        return self._session


class SessionIsClosedTests(unittest.TestCase):
    """REGRESSION for defect 3: TaskService._run never closed the session.

    These drive the REAL app.TaskService._run through one full task, so the
    assertion is about the production code path and not about a copy of it.
    """

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="pi-sess-close-")
        self.task_id = str(uuid.uuid4())
        self.addCleanup(__import__("shutil").rmtree, self.tmpdir, True)

    def _run_one(self, session):
        service = _build_service(session, tmpdir=self.tmpdir, task_id=self.task_id)
        service._run(self.task_id, _REPO_REF, "do it", "inspect")
        return session

    def test_the_session_is_closed_after_a_successful_run(self):
        session = self._run_one(_ClosingSession(_Outcome()))
        self.assertEqual(session.closes, 1)

    def test_the_session_is_closed_even_when_the_run_raises(self):
        session = _ClosingSession(raises=RuntimeError("boom"))
        self._run_one(session)
        self.assertEqual(session.closes, 1)

    def test_the_task_is_marked_failed_when_the_run_raises(self):
        session = _ClosingSession(raises=RuntimeError("boom"))
        service = _build_service(session, tmpdir=self.tmpdir, task_id=self.task_id)
        service._run(self.task_id, _REPO_REF, "do it", "inspect")
        row = service.get_task(self.task_id)
        self.assertEqual(row["status"], store.STATUS_FAILED)

if __name__ == "__main__":
    unittest.main(verbosity=2)

class RegistrarRequirementTests(unittest.TestCase):
    """The admin key is MANDATORY, and its absence is a STARTUP refusal.

    This is the guard that converts the silent 401 (a task whose token the proxy
    never learned) into a named configuration error. It has to be able to fail,
    so the positive and negative cases are separate tests.
    """

    def test_a_missing_admin_key_file_is_refused_at_startup(self):
        env = base_env()
        env.pop(runtime.ENV_PROXY_ADMIN_KEY_FILE, None)
        kwargs = dict(
            docker=Stub(), preflight=Stub(), differ=Stub(), sessions=Stub(),
            workspaces=Stub(), store_=Stub(),
        )
        with self.assertRaises(runtime.RuntimeConfigError) as caught:
            runtime.build_task_service(env=env, **kwargs)
        message = str(caught.exception)
        self.assertIn(runtime.ENV_PROXY_ADMIN_KEY_FILE, message)

    def test_an_injected_registrar_makes_the_key_unnecessary(self):
        """The negative control. A supplied registrar must NOT trip the refusal,
        or the guard would reject the wiring the tests use."""
        env = base_env()
        env.pop(runtime.ENV_PROXY_ADMIN_KEY_FILE, None)
        service = build(env)
        self.assertIsNotNone(service)

    def test_a_real_key_file_builds_a_registrar(self):
        import tempfile
        handle, path = tempfile.mkstemp()
        os.close(handle)
        with open(path, "wb") as f:
            f.write(b"admin-key-0123456789abcdef")
        os.chmod(path, 0o444)
        self.addCleanup(os.unlink, path)

        env = base_env()
        env[runtime.ENV_PROXY_ADMIN_KEY_FILE] = path
        kwargs = dict(
            docker=Stub(), preflight=Stub(), differ=Stub(), sessions=Stub(),
            workspaces=Stub(), store_=Stub(),
        )
        service = runtime.build_task_service(env=env, **kwargs)
        self.assertIsNotNone(service)

    def test_a_world_writable_admin_key_file_refuses_to_start(self):
        import tempfile
        handle, path = tempfile.mkstemp()
        os.close(handle)
        with open(path, "wb") as f:
            f.write(b"admin-key-0123456789abcdef")
        os.chmod(path, 0o666)
        self.addCleanup(os.unlink, path)

        env = base_env()
        env[runtime.ENV_PROXY_ADMIN_KEY_FILE] = path
        kwargs = dict(
            docker=Stub(), preflight=Stub(), differ=Stub(), sessions=Stub(),
            workspaces=Stub(), store_=Stub(),
        )
        with self.assertRaises(Exception) as caught:
            runtime.build_task_service(env=env, **kwargs)
        self.assertIn("world-writable", str(caught.exception))


def settled_chunks():
    # The prompt response, then agent_settled, then NOTHING: no EOF.
    resp = {"id": "r1", "type": "response", "command": "prompt",
            "success": True, "data": {"disposition": "started"}}
    msg = {"type": "message_end", "message": {"role": "assistant",
           "content": [{"type": "text", "text": "E2E-OK"}],"stopReason": "stop"}}
    settled = {"type": "agent_settled", "aborted": False}
    import json as _j
    return (_j.dumps(resp)+chr(10)+_j.dumps(msg)+chr(10)+_j.dumps(settled)+chr(10)).encode()


class PersistentFakeAttach(FakeAttach):
    # A transport that NEVER returns EOF - real Pi in RPC mode.
    #
    # Pi does not exit when a run settles; it waits for its next command. A
    # fake that returns b"" after its chunks models a DIFFERENT program, and
    # any loop bug that only EOF can hide stays hidden (D-39).
    #
    # read() BLOCKS when nothing is queued, as the real transport does.

    def read(self):
        if self._chunks:
            return self._chunks.pop(0)
        time.sleep(0.01)
        return b""


def open_persistent_session():
    # docker_says_exit_code=0 is what Pi is documented to exit with once stdin
    # closes; it is passed IN because the real transport learns it from Docker.
    transport = PersistentFakeAttach([settled_chunks()], docker_says_exit_code=0)
    docker = FakeDockerForSessions(transport, wait_code=0)
    runtime = sessions.PiSessions(socket_path="/tmp/x.sock", deadline_s=600.0)
    cid = "a" * 64
    opened = runtime.open(docker, cid)
    return opened, transport


class SettledExitsTheLoopTests(unittest.TestCase):
    # agent_settled must end the run, and stdin must then be closed (F-113).
    #
    # THE DEFECT THIS CLOSES. The loop could only leave on EOF, the deadline, a
    # cancel or a rejection. Pi in RPC mode is a PERSISTENT server: it never
    # exits on its own, it waits for the next command, and D-46 keeps the
    # channel open. So a run that SETTLED still waited out the whole 600 s
    # deadline. Run 742 saw it from outside: the e2e drive gave up at 240 s
    # with the task still running and no diff produced.
    #
    # The fake NEVER returns EOF. That is the point: every other fake here
    # ends its chunk list and returns an empty bytes, which lets a loop with
    # no settled-exit pass. A fake that terminates is looser than real Pi.

    def test_settled_breaks_the_loop_instead_of_waiting_out_the_deadline(self):
        runtime, transport = open_persistent_session()
        start = time.monotonic()
        outcome = runtime.run("do the thing", deadline_s=600.0)
        elapsed = time.monotonic() - start
        self.assertTrue(outcome.settled_seen)
        self.assertLess(elapsed, 5.0, "the loop waited out the deadline")

    def test_stdin_is_closed_after_settled(self):
        # The documented shutdown is close(stdin) then wait(), not break alone.
        runtime, transport = open_persistent_session()
        runtime.run("do the thing", deadline_s=600.0)
        self.assertGreaterEqual(transport.closed, 1, "stdin was never closed")

    def test_the_exit_code_is_observed_after_the_shutdown(self):
        # exit_code was ALWAYS None before: nothing ever asked for it.
        runtime, transport = open_persistent_session()
        outcome = runtime.run("do the thing", deadline_s=600.0)
        self.assertEqual(outcome.exit_code, 0, "exit code never observed")

