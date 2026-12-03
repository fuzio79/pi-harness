"""Tests for gateway/docker_client.py — SECURITY-CRITICAL.

NO DOCKER, NO SOCKET, NO PRIVILEGES. Every test drives `TaskDocker` through a
stub transport that records the exact requests made. That is the point: the
claims under test are about WHAT REQUEST IS BUILT, not about Docker's behaviour.

WHAT THESE TESTS ARE FOR
------------------------
Three properties, each of which a plausible wrong implementation breaks:

1. THE HOST PATH IS ON THE LEFT OF A BIND. `to_binds` reads the template's
   `volumes` mapping as host-key -> container-`bind`. docker-py's docs describe
   the reverse, so this is the single most likely place for a silent, catastrophic
   inversion: a container with the wrong directory mounted and no error at all.
   `test_binds_put_the_host_path_on_the_left` pins it.

2. NO REQUEST IS MADE FOR A BAD INPUT. The stub records requests. A malformed
   container id, a foreign id passed to `remove()`, or a non-TaskSpec passed to
   `create()` must produce ZERO requests — not a request that fails. Asserted with
   the recorded request list, not merely by expecting an exception.

3. DOCKER'S ERROR BODY NEVER REACHES THE CALLER. The stub returns a 500 body
   containing a fake host path and a fake secret. The exception message must not
   contain either. This is the check that stops a docker error from leaking env
   values into a log.

FAILABILITY
-----------
Every test asserts the SPECIFIC exception class and, where it matters, that the
request list is empty. A client that raised a generic DockerError, or that made
the request then failed, would fail these.

THREE CORRECTIONS RECORDED HERE
-------------------------------
1. (failed run 439) `test_a_trailing_newline_is_rejected` is the test that caught
   a real defect. `_CONTAINER_ID_RE` was anchored with `$`, which in Python
   matches before a trailing newline, so "a"*64 + "\n" passed validation and
   reached Docker as `/containers/aaaa…\n/start`. The production code was wrong;
   the test was right. It now exists as a named test so a future edit back to `$`
   fails loudly.

2. (failed run 439) `test_the_filter_asks_for_our_role_label` previously asserted
   that `pi-harness.role` appears as `pi-harness%2Erole`. It does not:
   `urllib.parse.urlencode` uses `quote_plus`, and `.` is a safe character, so it
   is never escaped. The assertion tested an encoding that never happens rather
   than the property that matters. It now decodes the query string and asserts the
   filter actually names our role label.

3. The `$` defect recurred in FIVE other patterns (see RegexAnchorTests below).
   It was found and fixed in `_CONTAINER_ID_RE` for run 439 and then not fixed
   anywhere else for eleven commits, because the only test was at the level of
   the function that wrapped the regex rather than the regex itself.
"""

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import docker_client  # noqa: E402
import template  # noqa: E402


def new_task_id() -> str:
    return str(uuid.uuid4())


def container_id_64() -> str:
    """A container id in the shape Docker actually returns: 64 lowercase hex."""
    return uuid.uuid4().hex + uuid.uuid4().hex


HOST_PATH = f"{template.WORKSPACE_ROOT}/{new_task_id()}/src"


class StubTransport:
    """Records every request; replays queued responses."""

    def __init__(self, responses=None):
        self.requests = []
        self._responses = list(responses or [])

    def queue(self, status, body):
        self._responses.append((status, body))

    def request(self, method, path, body):
        self.requests.append({"method": method, "path": path, "body": body})
        if self._responses:
            return self._responses.pop(0)
        return 200, b""

    def last(self):
        return self.requests[-1]


def make_spec(**overrides):
    fields = dict(
        task_id=new_task_id(),
        image="pi-harness-task:abc1234",
        workspace=HOST_PATH,
        mode="inspect",
        proxy_token="canary-proxy-token-0001",
    )
    fields.update(overrides)
    # Recompute the workspace when a new task_id is supplied, unless the caller
    # gave an explicit workspace.
    if "task_id" in overrides and "workspace" not in overrides:
        fields["workspace"] = f"{template.WORKSPACE_ROOT}/{fields['task_id']}/src"
    return template.TaskSpec(**fields)


# ── the bind direction: the one finding to confirm ────────────────────────


class BindDirectionTests(unittest.TestCase):
    def test_binds_put_the_host_path_on_the_left(self):
        """THE FINDING PINNED AS A TEST.

        template.build_create_request() returns
            "volumes": {<host path>: {"bind": "/workspace", "mode": "ro"}}
        with the HOST path as the dict KEY.

        docker-py documents `volumes` as container-path -> {bind: host-path},
        the reverse. Getting it backwards silently mounts the wrong directory, so
        this client translates to an explicit `host:container:mode` bind string
        instead of trusting either convention.

        If the operator reads the template the other way, THIS test is the one
        that says so.
        """
        spec = make_spec(mode="inspect")
        request = template.build_create_request(spec)
        binds = docker_client.to_binds(request["volumes"])

        self.assertEqual(len(binds), 1)
        host, container, mode = binds[0].split(":")
        self.assertEqual(host, spec.workspace, "host path must be the left-hand side")
        self.assertEqual(container, "/workspace", "container path must be the middle")
        self.assertEqual(mode, "ro", "inspect mode must be read-only")

    def test_edit_mode_bind_is_read_write(self):
        spec = make_spec(mode="edit")
        request = template.build_create_request(spec)
        binds = docker_client.to_binds(request["volumes"])
        self.assertTrue(binds[0].endswith(":rw"))

    def test_bind_string_has_exactly_three_parts(self):
        """A fourth colon would be parsed as an option by Docker."""
        spec = make_spec()
        request = template.build_create_request(spec)
        for bind in docker_client.to_binds(request["volumes"]):
            self.assertEqual(bind.count(":"), 2, f"unexpected bind shape: {bind}")

    def test_host_path_outside_the_workspace_root_is_refused(self):
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({"/etc": {"bind": "/workspace", "mode": "ro"}})

    def test_traversal_in_the_host_path_is_refused(self):
        bad = f"{template.WORKSPACE_ROOT}/../../etc/src"
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({bad: {"bind": "/workspace", "mode": "ro"}})

    def test_colon_in_a_path_is_refused(self):
        """A colon would forge the bind string into four fields."""
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({HOST_PATH: {"bind": "/work:space", "mode": "ro"}})

    def test_newline_in_the_host_path_is_refused(self):
        """Defence in depth, independent of WORKSPACE_RE's anchoring.

        A `$`-anchored pattern accepts a trailing newline, and a newline in a
        bind source is a path Docker should never be given.
        """
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({HOST_PATH + "\n": {"bind": "/workspace", "mode": "ro"}})

    def test_the_explicit_newline_check_is_independent_of_the_regex(self):
        """THE SECOND LAYER ON ITS OWN.

        Two guards refuse a newline in a bind source: the explicit `\n`/`\r`
        check, and `WORKSPACE_RE`. Both raise `DockerError`, so a test that merely
        passes a newline path cannot tell which one fired.

        This test isolates the explicit check by REPLACING `WORKSPACE_RE` with a
        pattern that matches anything. If the explicit check is ever removed as
        "redundant now that the regex is anchored", this test fails.

        Measured: with the check disabled and a permissive WORKSPACE_RE,
        to_binds returns
            ['/var/lib/pi-harness/workspaces/11111111-.../src\n:/workspace:ro']
        i.e. the newline really does reach the bind string.
        """
        original = template.WORKSPACE_RE
        self.addCleanup(setattr, template, 'WORKSPACE_RE', original)
        template.WORKSPACE_RE = docker_client.re.compile(r"[\s\S]*")

        with self.assertRaises(docker_client.DockerError) as ctx:
            docker_client.to_binds({HOST_PATH + "\n": {"bind": "/workspace", "mode": "ro"}})
        self.assertIn("newline", str(ctx.exception))

        with self.assertRaises(docker_client.DockerError) as ctx:
            docker_client.to_binds({HOST_PATH + "\r": {"bind": "/workspace", "mode": "ro"}})
        self.assertIn("newline", str(ctx.exception))

    def test_relative_container_path_is_refused(self):
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({HOST_PATH: {"bind": "workspace", "mode": "ro"}})

    def test_bad_mode_is_refused(self):
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({HOST_PATH: {"bind": "/workspace", "mode": "z"}})

    def test_no_volumes_is_refused(self):
        """A task container with no workspace mounted cannot do its job."""
        with self.assertRaises(docker_client.DockerError):
            docker_client.to_binds({})


# ── memory parsing ────────────────────────────────────────────────────────


class MemoryParseTests(unittest.TestCase):
    def test_suffixes(self):
        self.assertEqual(docker_client.parse_mem_bytes("2g"), 2 * 1024 ** 3)
        self.assertEqual(docker_client.parse_mem_bytes("512m"), 512 * 1024 ** 2)
        self.assertEqual(docker_client.parse_mem_bytes("1024k"), 1024 * 1024)
        self.assertEqual(docker_client.parse_mem_bytes("100b"), 100)

    def test_bare_number_means_bytes(self):
        self.assertEqual(docker_client.parse_mem_bytes("1048576"), 1048576)

    def test_uppercase_accepted(self):
        self.assertEqual(docker_client.parse_mem_bytes("2G"), 2 * 1024 ** 3)

    def test_int_accepted(self):
        self.assertEqual(docker_client.parse_mem_bytes(1024), 1024)

    def test_bool_is_refused_not_coerced(self):
        """bool is an int subclass; True would silently become a 1-byte limit."""
        for bad in (True, False):
            with self.subTest(bad=bad):
                with self.assertRaises(docker_client.DockerError):
                    docker_client.parse_mem_bytes(bad)

    def test_unparseable_is_refused_not_zero(self):
        """Zero would mean NO limit, which can take the host down."""
        for bad in ("", "abc", "2x", "-1g", 0, -5, None, [], {}):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(docker_client.DockerError):
                    docker_client.parse_mem_bytes(bad)


# ── engine request translation ────────────────────────────────────────────


class EngineRequestTests(unittest.TestCase):
    def test_invariants_survive_translation(self):
        """The template's guarantees must be visible in the Engine body."""
        spec = make_spec()
        request = template.build_create_request(spec)
        body = docker_client.to_engine_request(request)
        host = body["HostConfig"]

        self.assertFalse(host["Privileged"])
        self.assertTrue(host["ReadonlyRootfs"])
        self.assertEqual(host["CapDrop"], ["ALL"])
        self.assertIn("no-new-privileges:true", host["SecurityOpt"])
        self.assertGreater(host["Memory"], 0)
        self.assertGreater(host["PidsLimit"], 0)
        self.assertGreater(host["NanoCpus"], 0)
        self.assertEqual(body["User"], "1000:1000")

    # ── stdio: the RPC channel (F-111, run 739) ───────────────────────────

    def test_engine_body_opens_stdin(self):
        """Pi's RPC reads commands from STDIN, so the CREATE body must open it.

        THE PROPERTY, NOT THE SPELLING. This asserts on the Engine body that
        Docker actually receives, not on the template request, because the two
        are different types and only the body crosses the wire.

        F-111: run 739 created a container with no OpenStdin. Docker left stdin
        on /dev/null, Pi read EOF, printed nothing and exited in ~50ms. The
        gateway attached successfully (attach was ACCEPTED) and read zero
        bytes, which reads exactly like a Pi fault. 1063 tests were green.

        It is asserted as `is True`, not truthy: the field must be present and
        affirmatively true, so a body that omits it cannot pass by accident.
        """
        spec = make_spec()
        body = docker_client.to_engine_request(template.build_create_request(spec))

        self.assertIn("OpenStdin", body)
        self.assertIs(body["OpenStdin"], True)
        self.assertIs(body["AttachStdin"], True)
        # A TTY merges stdout/stderr and CRLF-mangles the JSON records that
        # pi_rpc parses, so it must stay false even though stdin is open.
        self.assertIs(body["Tty"], False)
        # StdinOnce MUST BE TRUE (D-71, superseding D-46's False), and this
        # guard exists because the old value looked reasonable and was wrong in
        # a way no local test could see.
        #
        # MEASURED over the real daemon with a container created like this one:
        #   StdinOnce=false -> close the attach socket -> still 'running'
        #   StdinOnce=true  -> close the attach socket -> 'Exited (0)'
        # With FALSE the container never exited, so no exit code ever existed
        # and /containers/{id}/wait blocked forever (F-142/F-144).
        self.assertIs(body["StdinOnce"], True)

    def test_NO_second_stdin_capable_attach_exists_in_production(self):
        """THE INVARIANT StdinOnce=True introduces, asserted over real code.

        With StdinOnce TRUE, Docker treats the FIRST stdin-capable attach as the
        ONLY one: when it closes, stdin gets EOF. Measured, a short-lived
        MONITOR attach (stdin=0) also consumes that slot, so closing it would
        deliver EOF MID-RUN and truncate the session.

        The gateway must therefore open exactly ONE attach and it must carry
        `stdin=1`. The exit status keeps coming from the LIST route, which is a
        plain HTTP call and attaches to nothing.

        This parses SOURCE CODE, skipping comment lines, so a comment mentioning
        the query string cannot satisfy it.
        """
        import re as _re
        path = os.path.join(_GATEWAY, "docker_client.py")
        source = open(path, "r", encoding="utf-8").read()
        code = chr(10).join(
            line for line in source.splitlines() if not line.strip().startswith("#")
        )
        attach_requests = _re.findall(r"\?stdin=\d+&stdout=1", code)
        self.assertEqual(
            attach_requests, ["?stdin=1&stdout=1"],
            "exactly one attach, and it must carry stdin=1; found "
            + repr(attach_requests),
        )

    def test_stdin_cannot_be_switched_off_by_the_request(self):
        """Removing the field from the template must NOT silently pass.

        D-39: a fake or path looser than reality makes the suite agree with the
        code. Here the risk is the `default=False` fallback in
        to_engine_request hiding a request that forgot the field, so this test
        deletes it and requires the TRANSLATION ITSELF to refuse.
        """
        request = template.build_create_request(make_spec())
        for field in ("stdin_open", "attach_stdin"):
            with self.subTest(field=field):
                without = dict(request)
                del without[field]
                with self.assertRaises(template.TemplateError):
                    template.assert_invariants(without)

    def test_env_is_a_list_of_key_equals_value(self):
        """The Engine API wants ["K=V"], not a mapping."""
        spec = make_spec()
        request = template.build_create_request(spec)
        body = docker_client.to_engine_request(request)
        self.assertIsInstance(body["Env"], list)
        for entry in body["Env"]:
            self.assertIsInstance(entry, str)
            self.assertIn("=", entry)
        self.assertTrue(any(e.startswith("OPENCODE_API_KEY=") for e in body["Env"]))

    def test_no_forbidden_env_reaches_the_body(self):
        """The template already forbids these; the body must not reintroduce any."""
        spec = make_spec()
        request = template.build_create_request(spec)
        body = docker_client.to_engine_request(request)
        joined = "\n".join(body["Env"])
        for forbidden in template.FORBIDDEN_ENV:
            self.assertNotIn(f"{forbidden}=", joined)

    def test_no_managed_label_in_the_body(self):
        spec = make_spec()
        request = template.build_create_request(spec)
        body = docker_client.to_engine_request(request)
        self.assertNotIn("managed", body["Labels"])

    def test_network_is_the_internal_task_network(self):
        spec = make_spec()
        request = template.build_create_request(spec)
        body = docker_client.to_engine_request(request)
        self.assertEqual(body["HostConfig"]["NetworkMode"], "pi-harness_tasks")


# ── create: no request on bad input ───────────────────────────────────────


class CreateTests(unittest.TestCase):
    def test_create_sends_a_post_and_returns_the_id(self):
        cid = container_id_64()
        transport = StubTransport([(201, json.dumps({"Id": cid}).encode())])
        client = docker_client.TaskDocker(transport)

        spec = make_spec()
        returned = client.create(spec)

        self.assertEqual(returned, cid)
        self.assertEqual(len(transport.requests), 1)
        self.assertEqual(transport.requests[0]["method"], "POST")
        self.assertIn(docker_client.EP_CREATE, transport.requests[0]["path"])

    def test_create_names_the_container_from_the_task_id(self):
        """The name is a query parameter, derived from a validated UUID."""
        cid = container_id_64()
        transport = StubTransport([(201, json.dumps({"Id": cid}).encode())])
        client = docker_client.TaskDocker(transport)
        spec = make_spec()
        client.create(spec)
        self.assertIn(f"name=pi-task-{spec.task_id}", transport.requests[0]["path"])

    def test_create_refuses_a_mapping_without_any_request(self):
        """Structural: create() takes a TaskSpec, so a dict cannot be aimed at it."""
        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.DockerError):
            client.create({"image": "x", "privileged": True})  # type: ignore[arg-type]
        self.assertEqual(transport.requests, [], "a mapping reached Docker")

    def test_create_refuses_an_invalid_spec_without_any_request(self):
        """The template refuses, and the refusal happens BEFORE the request."""
        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        spec = make_spec(image="pi-harness-task:latest")
        with self.assertRaises(template.TemplateError):
            client.create(spec)
        self.assertEqual(transport.requests, [], "an invalid spec reached Docker")

    def test_create_refuses_a_bad_container_id_from_docker(self):
        transport = StubTransport([(201, json.dumps({"Id": "not-an-id"}).encode())])
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.DockerRefused):
            client.create(make_spec())

    def test_create_refuses_a_missing_id_in_the_response(self):
        transport = StubTransport([(201, json.dumps({}).encode())])
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.DockerRefused):
            client.create(make_spec())


# ── error bodies must not leak ────────────────────────────────────────────


class ErrorLeakTests(unittest.TestCase):
    def test_docker_error_body_is_not_forwarded(self):
        """THE LEAK CHECK.

        A Docker error body can echo an image reference, an environment value, or
        a host path. The client must report the STATUS and its own reason, never
        the body.
        """
        leaky = json.dumps(
            {
                "message": "cannot mount /var/lib/pi-harness/workspaces/secret-path/src: "
                "permission denied; env OPENCODE_API_KEY=canary-token-abc"
            }
        ).encode()
        transport = StubTransport([(500, leaky)])
        client = docker_client.TaskDocker(transport)

        with self.assertRaises(docker_client.DockerRefused) as ctx:
            client.start(container_id_64())

        message = str(ctx.exception)
        self.assertIn("500", message)
        self.assertNotIn("secret-path", message)
        self.assertNotIn("canary-token-abc", message)
        self.assertNotIn("OPENCODE_API_KEY", message)

    def test_unavailable_socket_is_reported_without_a_path_echo(self):
        class Exploding:
            def request(self, method, path, body):
                raise docker_client.DockerUnavailable("cannot reach the Docker socket")

        client = docker_client.TaskDocker(Exploding())
        self.assertFalse(client.ping())


# ── the dollar-anchor defect, at the regex level ──────────────────────────


class RegexAnchorTests(unittest.TestCase):
    """THE DOLLAR-ANCHOR DEFECT, CLOSED AT THE REGEX LEVEL.

    WHY THIS CLASS ASSERTS THE PATTERN AND NOT THE FUNCTION THAT WRAPS IT
    ---------------------------------------------------------------------
    `store.is_valid_task_id()` ALREADY returned False for a trailing newline
    before the fix, because a `uuid.UUID()` round-trip happened to raise. A test
    written at that level passed while the regex underneath was broken — which is
    how the defect survived in `template.py` and `store.py` after being found and
    fixed in `_CONTAINER_ID_RE` for run 439.

    So each test here probes the compiled pattern directly. It cannot be masked
    by a downstream guard.

    MEASURED BEFORE THE FIX (Python 3.12.16, patterns copied verbatim):

        WORKSPACE_RE clean=True trailing-newline=True
        TASK_ID_RE   clean=True trailing-newline=True
        UUID4_RE     clean=True trailing-newline=True

    and the bind source Docker would have received:

        '/var/lib/pi-harness/workspaces/11111111-.../src' plus a trailing newline

    Both patterns live in `template.py`; this class is here because
    `test_template.py` does not exist and `docker_client` is where a bad
    `WORKSPACE_RE` does its damage.

    DECORATIVE-OR-NOT: monkeypatching all five pre-fix patterns back in makes the
    three new test classes report 14 failures and 1 error. Against the fixed
    patterns they all pass. These tests would not have passed before the fix.
    """

    CLEAN_WORKSPACE = template.WORKSPACE_ROOT + '/' + new_task_id() + '/src'
    CLEAN_TASK_ID = new_task_id()

    def test_workspace_re_accepts_a_clean_path(self):
        """Control. Without this, a pattern that rejects everything would pass."""
        self.assertTrue(template.WORKSPACE_RE.match(self.CLEAN_WORKSPACE))

    def test_workspace_re_refuses_a_trailing_newline(self):
        """THE BIND-SOURCE ONE. This match becomes `host:container:mode`."""
        self.assertFalse(template.WORKSPACE_RE.match(self.CLEAN_WORKSPACE + '\n'))
        self.assertFalse(template.WORKSPACE_RE.match(self.CLEAN_WORKSPACE + '\r\n'))
        self.assertFalse(template.WORKSPACE_RE.match(self.CLEAN_WORKSPACE + '\r'))

    def test_task_id_re_accepts_a_clean_id(self):
        self.assertTrue(template.TASK_ID_RE.match(self.CLEAN_TASK_ID))

    def test_task_id_re_refuses_a_trailing_newline(self):
        self.assertFalse(template.TASK_ID_RE.match(self.CLEAN_TASK_ID + '\n'))
        self.assertFalse(template.TASK_ID_RE.match(self.CLEAN_TASK_ID + '\r\n'))

    def test_a_newline_workspace_is_refused_before_any_request(self):
        """End to end: a spec with a newline workspace creates NOTHING."""
        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        spec = make_spec(workspace=template.WORKSPACE_ROOT + '/' + new_task_id() + '/src\n')
        with self.assertRaises(template.TemplateError):
            client.create(spec)
        self.assertEqual(transport.requests, [], "a newline workspace reached Docker")

    def test_invariants_refuse_a_newline_workspace(self):
        """`assert_invariants` re-checks the mount; it must refuse it too."""
        spec = make_spec()
        request = template.build_create_request(spec)
        poisoned = dict(request)
        poisoned['volumes'] = {
            spec.workspace + '\n': {'bind': '/workspace', 'mode': 'rw'}
        }
        with self.assertRaises(template.TemplateError):
            template.assert_invariants(poisoned)

    def test_the_anchor_is_an_explicit_end_of_string(self):
        """A structural assertion, so a revert to `$` is unmistakable.

        Reads `.pattern` rather than behaviour: a trailing `$` is the exact
        character that must never come back, in any of these patterns.
        """
        for name, pattern in (
            ('template.WORKSPACE_RE', template.WORKSPACE_RE),
            ('template.TASK_ID_RE', template.TASK_ID_RE),
            ('docker_client._CONTAINER_ID_RE', docker_client._CONTAINER_ID_RE),
        ):
            with self.subTest(pattern=name):
                self.assertFalse(
                    pattern.pattern.endswith('$'),
                    f"{name} is dollar-anchored; a trailing newline would pass",
                )
                self.assertIn(chr(92) + 'Z', pattern.pattern)


class FrameDecoderTests(unittest.TestCase):
    """The attach multiplexing format, decoded incrementally.

    Format VERIFIED against docker/docker-py `docker/utils/socket.py`:
        next_frame_header: struct.unpack(">BxxxL", 8 bytes)
        STDOUT = 1, STDERR = 2

    The reason this is a separate class with no socket in it: a decoder that
    assumes one recv == one frame works in a smoke test and corrupts the first
    time a payload straddles a TCP boundary. Splitting the input at every offset
    is what proves it does not.
    """

    def test_a_single_frame_decodes(self):
        dec = docker_client.FrameDecoder()
        frames = dec.feed(docker_client.encode_frame(1, b"hello"))
        self.assertEqual(frames, [(1, b"hello")])

    def test_stderr_is_a_distinct_stream(self):
        dec = docker_client.FrameDecoder()
        frames = dec.feed(docker_client.encode_frame(2, b"oops"))
        self.assertEqual(frames, [(2, b"oops")])

    def test_two_frames_in_one_read(self):
        dec = docker_client.FrameDecoder()
        data = docker_client.encode_frame(1, b"a") + docker_client.encode_frame(2, b"b")
        self.assertEqual(dec.feed(data), [(1, b"a"), (2, b"b")])

    def test_a_frame_split_at_every_offset(self):
        """THE BOUNDARY TEST. Every possible split of one frame must decode."""
        whole = docker_client.encode_frame(1, b"payload-1234")
        for cut in range(1, len(whole)):
            with self.subTest(cut=cut):
                dec = docker_client.FrameDecoder()
                frames = dec.feed(whole[:cut]) + dec.feed(whole[cut:])
                self.assertEqual(frames, [(1, b"payload-1234")])

    def test_a_byte_at_a_time(self):
        whole = docker_client.encode_frame(1, b"abc")
        dec = docker_client.FrameDecoder()
        frames = []
        for i in range(len(whole)):
            frames.extend(dec.feed(whole[i:i+1]))
        self.assertEqual(frames, [(1, b"abc")])

    def test_partial_frames_are_buffered_not_returned(self):
        whole = docker_client.encode_frame(1, b"abc")
        dec = docker_client.FrameDecoder()
        self.assertEqual(dec.feed(whole[:4]), [])
        self.assertGreater(dec.pending(), 0)

    def test_a_zero_length_frame_is_legal_and_carries_nothing(self):
        dec = docker_client.FrameDecoder()
        self.assertEqual(dec.feed(docker_client.encode_frame(1, b"")), [(1, b"")])
        # And the decoder must be back in step afterwards.
        self.assertEqual(dec.feed(docker_client.encode_frame(1, b"x")), [(1, b"x")])

    def test_an_unknown_stream_is_refused(self):
        bad = docker_client.struct.pack(">BxxxL", 9, 1) + b"x"
        with self.assertRaises(docker_client.DockerError):
            docker_client.FrameDecoder().feed(bad)

    def test_an_implausible_length_is_refused(self):
        """A corrupt header must not make us buffer gigabytes."""
        bad = docker_client.struct.pack(">BxxxL", 1, docker_client.MAX_FRAME_BYTES + 1)
        with self.assertRaises(docker_client.DockerError):
            docker_client.FrameDecoder().feed(bad)

    def test_tty_framing_is_refused_rather_than_guessed(self):
        """With tty=True docker sends NO header. Parsing raw bytes as frames
        would silently mangle the event stream, so it is refused."""
        with self.assertRaises(docker_client.DockerError):
            docker_client.FrameDecoder(tty=True)

    def test_encode_rejects_an_unknown_stream(self):
        with self.assertRaises(docker_client.DockerError):
            docker_client.encode_frame(7, b"x")

    def test_encode_rejects_non_bytes(self):
        with self.assertRaises(docker_client.DockerError):
            docker_client.encode_frame(1, "text")  # type: ignore[arg-type]


class AttachHandshakeTests(unittest.TestCase):
    """A real unix socket server speaking the real upgrade protocol.

    No byte-level mocking: if the request line, the upgrade headers, or the
    header-only read were wrong, these fail.
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-attach-")
        self.sock_path = os.path.join(self.tmp, "docker.sock")
        self.srv = None
        self.received = bytearray()

    def tearDown(self):
        if self.srv is not None:
            self.srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def start_server(self, response, then=b"", *, chunks=1):
        import socket as pysocket

        self.srv = pysocket.socket(pysocket.AF_UNIX, pysocket.SOCK_STREAM)
        self.srv.bind(self.sock_path)
        self.srv.listen(1)
        received = self.received

        def serve():
            conn, _ = self.srv.accept()
            req = b""
            while b"\r\n\r\n" not in req:
                got = conn.recv(1)
                if not got:
                    return
                req += got
            received.extend(req)
            conn.sendall(response)
            if then:
                step = max(1, len(then) // chunks)
                for i in range(0, len(then), step):
                    conn.sendall(then[i:i + step])
                    time.sleep(0.002)
            conn.close()

        threading.Thread(target=serve, daemon=True).start()

    def test_the_request_asks_for_stdin_stdout_stderr_stream(self):
        """`stdin=1` is REQUIRED: without it the container stdin is closed and
        every prompt write is lost silently."""
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n\r\n")
        t = docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        t.close()
        request = bytes(self.received)
        self.assertIn(b"stdin=1", request)
        self.assertIn(b"stdout=1", request)
        self.assertIn(b"stderr=1", request)
        self.assertIn(b"stream=1", request)

    def test_the_request_upgrades(self):
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n\r\n")
        docker_client.AttachTransport(self.sock_path, "a" * 64).open().close()
        request = bytes(self.received)
        self.assertIn(b"Connection: Upgrade", request)
        self.assertIn(b"Upgrade: tcp", request)

    def test_the_path_is_UNVERSIONED_and_uses_the_attach_endpoint(self):
        """F-107: THIS TEST USED TO ASSERT THE BUG.

        It required `POST /v1.41/containers/...`, a path the socket-proxy
        allowlist REJECTS (measured against the real Go `permitted()`). The suite
        was green while every task would have been refused at attach - the F-101
        shape exactly: a fixture encoding the same wrong belief as the code.

        The property is not the spelling of the prefix; it is that the request line
        the client emits is one the allowlist PERMITS. That is asserted against the
        allowlist own patterns in ci/test_proxy_allowlist_agreement.py; here the
        literal shape is pinned so a prefix cannot creep back.
        """
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n\r\n")
        docker_client.AttachTransport(self.sock_path, "a" * 64).open().close()
        line = bytes(self.received).split(b"\r\n", 1)[0].decode()
        self.assertTrue(line.startswith("POST /containers/"), line)
        self.assertIn("/attach?", line)
        path = line.split(" ")[1]
        self.assertNotRegex(path, r"^/v[0-9]+", path)

    def test_the_default_api_version_prefix_is_empty(self):
        """A non-empty default IS the defect, so the default is pinned."""
        self.assertEqual(docker_client.API_VERSION_PREFIX, "")

    def test_a_configured_prefix_still_produces_a_prefixed_path(self):
        """The interpolation is kept ON PURPOSE, so the next test can prove the
        prefixed form is REJECTED by the allowlist rather than merely absent."""
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n\r\n")
        docker_client.AttachTransport(
            self.sock_path, "a" * 64, api_version="v1.41"
        ).open().close()
        line = bytes(self.received).split(b"\r\n", 1)[0].decode()
        self.assertTrue(line.startswith("POST /v1.41/containers/"), line)
    def test_101_is_accepted(self):
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n\r\n")
        docker_client.AttachTransport(self.sock_path, "a" * 64).open().close()

    def test_200_with_upgrade_is_also_accepted(self):
        """Docker has shipped 200 for attach in some versions."""
        self.start_server(b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\n\r\n")
        docker_client.AttachTransport(self.sock_path, "a" * 64).open().close()

    def test_a_refusal_status_raises_and_does_not_leak_the_body(self):
        body = b'{"message":"no such container /var/lib/secret"}'
        self.start_server(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\n\r\n" + body
        )
        with self.assertRaises(docker_client.DockerRefused) as ctx:
            docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        self.assertIn("404", str(ctx.exception))
        self.assertNotIn("secret", str(ctx.exception))

    def test_headers_only_are_consumed_so_payload_is_not_lost(self):
        """A buffered read would swallow the first payload bytes irrecoverably."""
        payload = docker_client.encode_frame(1, b'{"type":"agent_settled"}' + bytes([10]))
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n\r\n", then=payload)
        t = docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        self.assertEqual(t.read(), b'{"type":"agent_settled"}' + bytes([10]))
        t.close()

    def test_a_truncated_handshake_is_an_error_not_a_hang(self):
        self.start_server(b"HTTP/1.1 101 UPGRADED\r\n")  # no terminating blank line
        with self.assertRaises(docker_client.DockerUnavailable):
            docker_client.AttachTransport(self.sock_path, "a" * 64).open()

    def test_oversized_headers_are_refused(self):
        self.start_server(b"HTTP/1.1 101 " + b"x" * (70 * 1024))
        with self.assertRaises(docker_client.DockerRefused):
            docker_client.AttachTransport(self.sock_path, "a" * 64).open()


class AttachStreamTests(unittest.TestCase):
    """read()/write() behaviour over a real socket."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pi-attach-stream-")
        self.sock_path = os.path.join(self.tmp, "docker.sock")
        self.srv = None
        self.written = bytearray()

    def tearDown(self):
        if self.srv is not None:
            self.srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def serve(self, then=b"", *, keep_open=True):
        import socket as pysocket

        self.srv = pysocket.socket(pysocket.AF_UNIX, pysocket.SOCK_STREAM)
        self.srv.bind(self.sock_path)
        self.srv.listen(1)
        written = self.written

        def run():
            conn, _ = self.srv.accept()
            req = b""
            while b"\r\n\r\n" not in req:
                got = conn.recv(1)
                if not got:
                    return
                req += got
            conn.sendall(b"HTTP/1.1 101 UPGRADED\r\n\r\n")
            if then:
                conn.sendall(then)
            conn.settimeout(1.0)
            try:
                while True:
                    got = conn.recv(4096)
                    if not got:
                        break
                    written.extend(got)
            except OSError:
                pass
            if not keep_open:
                conn.close()

        threading.Thread(target=run, daemon=True).start()

    def test_write_sends_raw_bytes_with_no_frame_header(self):
        """Docker frames only what it SENDS. A header on our write would inject
        8 junk bytes into Pi's command stream."""
        self.serve()
        t = docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        t.write(b'{"type":"prompt","message":"hi"}' + bytes([10]))
        time.sleep(0.15)
        t.close()
        self.assertEqual(bytes(self.written), b'{"type":"prompt","message":"hi"}' + bytes([10]))

    def test_stderr_frames_do_not_reach_read(self):
        """read() feeds the JSON parser; a stderr line in it is a parse error."""
        payload = (docker_client.encode_frame(2, b"warning" + bytes([10]))
                   + docker_client.encode_frame(1, b'{"a":1}' + bytes([10])))
        self.serve(payload)
        t = docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        self.assertEqual(t.read(), b'{"a":1}' + bytes([10]))
        self.assertIn("warning", t.stderr_text())
        t.close()

    def test_eof_returns_empty_bytes(self):
        self.serve(keep_open=False)
        t = docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        self.assertEqual(t.read(), b"")
        t.close()

    def test_write_before_open_raises(self):
        t = docker_client.AttachTransport(self.sock_path, "a" * 64)
        with self.assertRaises(docker_client.DockerError):
            t.write(b"x")

    def test_write_of_a_non_bytes_type_raises(self):
        self.serve()
        t = docker_client.AttachTransport(self.sock_path, "a" * 64).open()
        with self.assertRaises(docker_client.DockerError):
            t.write("text")  # type: ignore[arg-type]
        t.close()

    def test_a_missing_socket_is_docker_unavailable(self):
        with self.assertRaises(docker_client.DockerUnavailable):
            docker_client.AttachTransport(os.path.join(self.tmp, "nope.sock"), "a" * 64).open()


class AttachGuardTests(unittest.TestCase):
    """attach() must refuse a container this client did not list or create.

    This is the same guard as remove(), and it matters more: attach is read AND
    write to a container's stdio.
    """

    def test_attach_refuses_a_foreign_id(self):
        client = docker_client.TaskDocker(StubTransport())
        with self.assertRaises(docker_client.ForeignContainer):
            client.attach(container_id_64(), socket_path="/tmp/x.sock")

    def test_attach_refuses_a_malformed_id_before_any_connection(self):
        client = docker_client.TaskDocker(StubTransport())
        for probe in ("short", "a" * 64 + "\n", "../etc", None):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(docker_client.InvalidContainerId):
                    client.attach(probe, socket_path="/tmp/x.sock")  # type: ignore[arg-type]

    def test_attach_refuses_an_empty_socket_path(self):
        cid = container_id_64()
        client = docker_client.TaskDocker(StubTransport())
        client._known.add(cid)
        with self.assertRaises(docker_client.DockerError):
            client.attach(cid, socket_path="")

    def test_attach_allows_an_id_from_create(self):
        cid = container_id_64()
        transport = StubTransport([(201, json.dumps({"Id": cid}).encode())])
        client = docker_client.TaskDocker(transport)
        created = client.create(make_spec())
        got = client.attach(created, socket_path="/tmp/x.sock")
        self.assertIsInstance(got, docker_client.AttachTransport)


class ContainerIdTests(unittest.TestCase):
    def test_a_trailing_newline_is_rejected(self):
        """THE DEFECT THAT FAILED RUN 439, PINNED BY NAME.

        `$` in Python matches at end-of-string OR just before a trailing newline,
        so `^[0-9a-f]{64}$` accepted "a"*64 + "\n" and the newline went into the
        request path: `/containers/aaaa…` followed by a newline and `/start`.

        `\\Z` matches only at absolute end of string. If a future edit "simplifies"
        this back to `$`, this test fails.
        """
        self.assertFalse(docker_client._CONTAINER_ID_RE.match("a" * 64 + "\n"))
        self.assertTrue(docker_client._CONTAINER_ID_RE.match("a" * 64))

        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.InvalidContainerId):
            client.start("a" * 64 + "\n")
        self.assertEqual(transport.requests, [], "a newline reached a request path")

    def test_malformed_ids_are_refused_without_a_request(self):
        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        for probe in (
            "short",
            "Z" * 64,
            "a" * 63,
            "a" * 65,
            "",
            None,
            42,
            "../etc/passwd",
            "a" * 64 + "\n",
            "a" * 64 + "\r\n",
            "a" * 64 + " ",
        ):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(docker_client.InvalidContainerId):
                    client.start(probe)  # type: ignore[arg-type]
        self.assertEqual(transport.requests, [], "a malformed id reached Docker")

    def test_valid_id_is_accepted(self):
        transport = StubTransport([(204, b"")])
        client = docker_client.TaskDocker(transport)
        client.start(container_id_64())
        self.assertEqual(len(transport.requests), 1)


# ── remove refuses foreign ids ────────────────────────────────────────────


class RemoveTests(unittest.TestCase):
    def test_remove_refuses_an_id_that_was_never_listed(self):
        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.ForeignContainer):
            client.remove(container_id_64())
        self.assertEqual(transport.requests, [], "a foreign id reached Docker")

    def test_remove_allows_an_id_from_list_tasks(self):
        cid = container_id_64()
        task_id = new_task_id()
        listing = json.dumps(
            [
                {
                    "Id": cid,
                    "Image": "pi-harness-task:abc1234",
                    "Names": [f"/pi-task-{task_id}"],
                    "Status": "Exited (0)",
                    "Labels": {
                        template.LABEL_TASK: task_id,
                        template.LABEL_ROLE: template.ROLE_TASK,
                    },
                }
            ]
        ).encode()
        transport = StubTransport([(200, listing), (204, b"")])
        client = docker_client.TaskDocker(transport)

        refs = client.list_tasks()
        self.assertEqual([r.container_id for r in refs], [cid])

        client.remove(cid)
        self.assertEqual(transport.requests[-1]["method"], "DELETE")

    def test_remove_allows_an_id_from_create(self):
        cid = container_id_64()
        transport = StubTransport(
            [(201, json.dumps({"Id": cid}).encode()), (204, b"")]
        )
        client = docker_client.TaskDocker(transport)
        created = client.create(make_spec())
        client.remove(created)
        self.assertEqual(transport.requests[-1]["method"], "DELETE")


# ── list_tasks: the managed-estate guard ──────────────────────────────────


class ListTasksTests(unittest.TestCase):
    def _row(self, task_id=None, container_id=None, extra_labels=None):
        labels = {
            template.LABEL_TASK: task_id or new_task_id(),
            template.LABEL_ROLE: template.ROLE_TASK,
        }
        if extra_labels:
            labels.update(extra_labels)
        return {
            "Id": container_id or container_id_64(),
            "Image": "pi-harness-task:abc1234",
            "Names": ["/pi-task-x"],
            "Status": "Up 2 minutes",
            "Labels": labels,
        }

    def test_our_containers_are_returned(self):
        row = self._row()
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        refs = client.list_tasks()
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0].container_id, row["Id"])

    def test_a_managed_container_is_dropped_even_if_docker_returns_it(self):
        """THE ESTATE GUARD.

        `managed=true` belongs to the existing docker-exec estate (F-01/F-02/F-03).
        Removing one would be catastrophic. The filter is applied at the Docker
        level AND re-checked here, so this does not depend on the server-side
        filter being right.
        """
        row = self._row(extra_labels={"managed": "true"})
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        self.assertEqual(client.list_tasks(), [])

    def test_managed_false_is_also_dropped(self):
        """The label's PRESENCE is the signal, whatever its value."""
        row = self._row(extra_labels={"managed": "false"})
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        self.assertEqual(client.list_tasks(), [])

    def test_a_row_with_a_bad_task_id_is_dropped(self):
        row = self._row()
        row["Labels"][template.LABEL_TASK] = "not-a-uuid"
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        self.assertEqual(client.list_tasks(), [])

    def test_a_row_with_a_missing_task_label_is_dropped(self):
        row = self._row()
        del row["Labels"][template.LABEL_TASK]
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        self.assertEqual(client.list_tasks(), [])

    def test_a_row_with_a_bad_container_id_is_dropped(self):
        row = self._row()
        row["Id"] = "short"
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        self.assertEqual(client.list_tasks(), [])

    def test_a_non_mapping_row_is_dropped(self):
        transport = StubTransport([(200, json.dumps([1, 2, "x"]).encode())])
        client = docker_client.TaskDocker(transport)
        self.assertEqual(client.list_tasks(), [])

    def test_an_empty_names_list_does_not_crash(self):
        row = self._row()
        row["Names"] = []
        transport = StubTransport([(200, json.dumps([row]).encode())])
        client = docker_client.TaskDocker(transport)
        refs = client.list_tasks()
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0].name, "")

    def test_the_filter_asks_for_our_role_label(self):
        """THE PROPERTY, NOT AN ENCODING (correction for run 439).

        The previous version asserted `pi-harness%2Erole` appeared in the path.
        It never does: `urlencode` uses `quote_plus`, and `.` is a safe character,
        so dots are not escaped. That asserted an encoding that cannot happen.

        What actually matters is that the filter we send names our role label, so
        Docker returns our containers and not the managed estate. Decode the query
        and check that.
        """
        transport = StubTransport([(200, b"[]")])
        client = docker_client.TaskDocker(transport)
        client.list_tasks()

        path = transport.requests[0]["path"]
        query = urllib.parse.urlparse(path).query
        params = urllib.parse.parse_qs(query)
        self.assertIn("filters", params)

        filters = json.loads(params["filters"][0])
        self.assertEqual(
            filters,
            {"label": [f"{template.LABEL_ROLE}={template.ROLE_TASK}"]},
            "the filter must ask for our role label",
        )


# ── preflight helpers ─────────────────────────────────────────────────────


class ImagePresentTests(unittest.TestCase):
    def test_present_image(self):
        transport = StubTransport([(200, b"{}")])
        client = docker_client.TaskDocker(transport)
        self.assertTrue(client.image_present("pi-harness-task:abc1234"))

    def test_missing_image_is_false_not_an_exception(self):
        transport = StubTransport([(404, b'{"message":"no such image"}')])
        client = docker_client.TaskDocker(transport)
        self.assertFalse(client.image_present("pi-harness-task:abc1234"))

    def test_empty_reference_is_refused(self):
        transport = StubTransport()
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.DockerError):
            client.image_present("")

    def test_reference_is_url_quoted(self):
        """A ':' or '/' in a tag must not escape the path segment."""
        transport = StubTransport([(200, b"{}")])
        client = docker_client.TaskDocker(transport)
        client.image_present("registry:5000/name:tag")
        path = transport.requests[0]["path"]
        self.assertNotIn("registry:5000", path)
        self.assertIn("registry%3A5000", path)


class PingTests(unittest.TestCase):
    def test_ping_true_on_success(self):
        transport = StubTransport([(200, b"[]")])
        client = docker_client.TaskDocker(transport)
        self.assertTrue(client.ping())

    def test_ping_false_on_refusal(self):
        transport = StubTransport([(403, b"")])
        client = docker_client.TaskDocker(transport)
        self.assertFalse(client.ping())


def _diagnostic_source() -> str:
    """The SOURCE of `_diagnostic`, comment-stripped.

    Asserting on source is a spelling check UNLESS the property genuinely lives
    in the code SHAPE - here it does: whether the body is rendered with `%r` or
    `%s` decides whether a Docker message can forge log lines, and no runtime
    value distinguishes them for a body containing no newline.

    Comments are stripped FIRST, because a guard in this project once failed on
    CORRECT input by matching the explanation of what not to do.
    """
    import inspect
    import re as _re

    src = inspect.getsource(docker_client._diagnostic)
    return _re.sub(r"#[^" + chr(10) + r"]*", "", src)

class RefusalDiagnosticTests(unittest.TestCase):
    """The refusal must be VISIBLE without leaking the request.

    WHY THIS EXISTS. `DockerRefused` is raised by four different calls and app.py
    records the TYPE NAME only, so a transcript reading "DockerRefused" could not
    distinguish a socket-proxy 403 from a daemon 404 from a name collision. The run
    that reached the task-container step for the first time died with exactly that
    word and nothing else.

    WHAT IS ASSERTED, AND THE DIRECTION THAT MATTERS MOST. Four of these guards
    point the OTHER way - that the diagnostic does NOT carry the request, does NOT
    reach the exception message, is NOT unbounded, and does NOT survive redaction.
    A test that only proved "some text is present" would pass for a diagnostic that
    printed the per-task token.
    """

    def _refused(self, status, body, *, call=None):
        transport = StubTransport([(status, body)])
        client = docker_client.TaskDocker(transport)
        with self.assertRaises(docker_client.DockerRefused) as ctx:
            (call or (lambda c: c.start(container_id_64())))(client)
        return ctx.exception, transport

    # -- it carries the fault -------------------------------------------

    def test_the_status_code_is_in_the_diagnostic(self):
        """A 403 and a 404 are different faults; the number is the finding."""
        exc, _ = self._refused(403, b'{"message": "forbidden: endpoint not allowlisted"}')
        self.assertIn("403", exc.diagnostic)
        self.assertIn("allowlisted", exc.diagnostic)

    def test_the_response_body_is_in_the_diagnostic(self):
        """Without the body a 404 says nothing about WHY."""
        exc, _ = self._refused(404, b'{"message": "network pi-harness_tasks not found"}')
        self.assertIn("pi-harness_tasks", exc.diagnostic)

    def test_an_empty_body_is_stated_not_silently_blank(self):
        """`body=` with nothing after it is indistinguishable from a bug in the
        diagnostic itself. Say which it was."""
        exc, _ = self._refused(500, b"")
        self.assertIn("status=500", exc.diagnostic)
        self.assertIn("empty", exc.diagnostic)

    # -- and ONLY the fault ---------------------------------------------

    def test_the_request_is_never_in_the_diagnostic(self):
        """THE ONE THAT MATTERS. The create body carries the per-task token in
        Env. A diagnostic that rendered the REQUEST would put it in the log."""
        exc, transport = self._refused(
            500, b"boom", call=lambda c: c.create(make_spec())
        )
        request_body = transport.last()["body"]
        self.assertIsNotNone(request_body, "the create must send a body for this to mean anything")
        token = json.loads(request_body.decode())["Env"]
        for entry in token:
            value = entry.split("=", 1)[1]
            if len(value) >= 8:  # the per-task token, not a short constant
                self.assertNotIn(value, exc.diagnostic)
        self.assertIn("boom", exc.diagnostic)

    def test_a_secret_shaped_value_is_redacted(self):
        """A Docker body is not EXPECTED to carry a credential - but "not
        expected" is not a control, and over-redacting costs one dispatch."""
        body = json.dumps(
            {"message": "env OPENCODE_API_KEY=canary-token-abc123 rejected"}
        ).encode()
        exc, _ = self._refused(500, body)
        self.assertNotIn("canary-token-abc123", exc.diagnostic)
        self.assertIn("redacted", exc.diagnostic)

    def test_a_bearer_value_is_redacted(self):
        exc, _ = self._refused(401, b"Authorization: Bearer canary-bearer-xyz")
        self.assertNotIn("canary-bearer-xyz", exc.diagnostic)

    def test_a_BASIC_value_is_redacted_too(self):
        """THE FIRST VERSION LEAKED THIS. It handled `bearer ` only, so
        `authorization=Basic <base64 user:pass>` was caught by the `authorization`
        name rule, which ate the single word `Basic` and left the credential - a
        redaction that looks applied and removed nothing. Found by probing the
        redactor with a list of shapes rather than by reading it.
        """
        exc, _ = self._refused(401, b"authorization=Basic canary-basic-abc")
        self.assertNotIn("canary-basic-abc", exc.diagnostic)

    def test_every_credential_name_shape_is_redacted(self):
        """A LIST, and every item is checked - the last item of a list is what an
        edit most often drops, which is how a pip-pin guard once skipped uvicorn.
        """
        shapes = (
            "OPENCODE_API_KEY=canary-1",
            "provider_key: canary-2",
            "admin_key=canary-3",
            "api_key: canary-4",
            "x-api-key=canary-5",
            "token: canary-6",
            "password=canary-7",
            "secret: canary-8",
            "Authorization: Bearer canary-9",
            "authorization=Basic canary-10",
        )
        for shape in shapes:
            with self.subTest(shape=shape.split("=")[0].split(":")[0]):
                exc, _ = self._refused(500, shape.encode())
                self.assertNotIn("canary-", exc.diagnostic, shape)

    def test_ordinary_text_is_not_redacted(self):
        """The other direction: over-redaction of every message would make the
        diagnostic useless and would pass the guards above."""
        exc, _ = self._refused(404, b"network pi-harness_tasks not found")
        self.assertIn("pi-harness_tasks not found", exc.diagnostic)
        self.assertNotIn("redacted", exc.diagnostic)

    def test_the_diagnostic_is_bounded(self):
        """A 100 KB HTML error page must not flood the log, and truncation must be
        MARKED so a reader is not misled into thinking it saw everything."""
        exc, _ = self._refused(500, b"X" * 5000)
        self.assertLessEqual(
            len(exc.diagnostic), docker_client.DIAG_BODY_MAX_BYTES + 100
        )
        self.assertIn("truncated", exc.diagnostic)

    def test_the_diagnostic_is_a_single_line(self):
        """A newline in a body would let it forge extra log lines - the run-549
        class, where a message contradicted its own evidence.

        THIS GUARD HAD A HOLE AND A MUTATION FOUND IT. The first version asserted
        only that no raw newline appeared, and DELETING the flattening line still
        passed - because the `%r` renderer had already escaped it. So the guard was
        watching a line that could not matter, and the real property (the renderer
        is `%r`, not `%s`) was untested.
        """
        body = b"line one" + bytes([10]) + b"line two" + bytes([13]) + b"line three"
        exc, _ = self._refused(500, body)
        self.assertNotIn(chr(10), exc.diagnostic)
        self.assertNotIn(chr(13), exc.diagnostic)
        self.assertIn("line one", exc.diagnostic)
        # The property behind the assertion: the RENDERER escapes. Replacing %r
        # with %s must redden this, and nothing else would notice.
        self.assertIn("%r", _diagnostic_source())

    def test_a_newline_in_the_body_cannot_forge_a_line(self):
        """The observable consequence, asserted directly."""
        exc, _ = self._refused(500, b"first" + bytes([10]) + b"second")
        self.assertEqual(len(exc.diagnostic.splitlines()), 1, exc.diagnostic)
        self.assertIn("first", exc.diagnostic)
        self.assertIn("second", exc.diagnostic)

    def test_the_exception_message_still_carries_no_body(self):
        """The message reaches exit_reason. It must stay status-and-path only.

        This is the guard that keeps the NEW diagnostic from undoing the OLD
        property, and it is deliberately checked against the same body that the
        diagnostic DOES print.
        """
        exc, _ = self._refused(500, b'{"message": "canary-in-the-body"}')
        self.assertIn("500", str(exc))
        self.assertNotIn("canary-in-the-body", str(exc))
        self.assertIn("canary-in-the-body", exc.diagnostic)

    def test_diagnostic_defaults_empty_so_a_foreign_raise_cannot_AttributeError(self):
        """A caller or a fake that raises DockerRefused directly never set the
        attribute. Handling a refusal must not raise while handling a refusal."""
        self.assertEqual(docker_client.DockerRefused("status 500").diagnostic, "")

    def test_the_diagnostic_is_absent_from_args(self):
        """`args` is what any generic str(exc)/repr path renders. The diagnostic
        must not be reachable that way, or "it is a separate attribute" is a
        claim rather than a property."""
        exc, _ = self._refused(500, b'{"message": "canary-in-args"}')
        self.assertNotIn("canary-in-args", repr(exc.args))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class ExitStatusIsReadFromTheALLOWLISTEDRouteTests(unittest.TestCase):
    """F-114b / F-142: the exit status, from `GET /containers/json`.

    WHY THIS ROUTE. `/containers/{id}/json` is NOT on the socket-proxy allowlist
    and `/containers/{id}/wait` BLOCKS when the code is not yet available, so
    neither can answer the question this needs answered. `/containers/json` is
    already permitted (`list_tasks` uses it) and never blocks.

    THE VALUES ARE MEASURED, not invented. Taken from the real daemon:
        State='running'  Status='Up Less than a second'
        State='exited'   Status='Exited (9) 2 minutes ago'
        State='exited'   Status='Exited (0) Less than a second ago'
    and an exit code appears NOWHERE else in a list row (no ExitCode key).
    """

    CID = "a" * 64

    def _docker(self, rows, status=200):
        """A transport answering one list call, recording its METHOD and PATH."""
        seen = []

        class T:
            def request(inner, method, path, body):
                seen.append((method, path))
                return status, json.dumps(rows).encode()

        return docker_client.TaskDocker(T()), seen

    def test_the_RUNNING_state_is_reported_as_running_not_as_zero(self):
        docker, seen = self._docker([{"Id": self.CID, "State": "running",
                                      "Status": "Up Less than a second"}])
        st = docker.exit_status(self.CID)
        self.assertIs(st.running, True)
        self.assertIsNone(st.exit_code)
        self.assertFalse(st.observed)

    def test_an_exit_of_9_is_read_from_the_Status_string(self):
        docker, _ = self._docker([{"Id": self.CID, "State": "exited",
                                   "Status": "Exited (9) 2 minutes ago"}])
        st = docker.exit_status(self.CID)
        self.assertIs(st.running, False)
        self.assertEqual(st.exit_code, 9)
        self.assertTrue(st.observed)

    def test_an_exit_of_0_is_OBSERVED_and_is_not_the_same_as_None(self):
        """The single most important distinction in this change."""
        docker, _ = self._docker([{"Id": self.CID, "State": "exited",
                                   "Status": "Exited (0) Less than a second ago"}])
        st = docker.exit_status(self.CID)
        self.assertEqual(st.exit_code, 0)
        self.assertTrue(st.observed)

    def test_an_ABSENT_container_is_not_reported_as_a_clean_exit(self):
        docker, _ = self._docker([])
        st = docker.exit_status(self.CID)
        self.assertFalse(st.observed)
        self.assertIn("absent", st.detail)

    def test_the_PATH_query_asks_for_ALL_containers_by_id(self):
        """THE QUERY, not just the path. `all=true` is load-bearing: without it an
        EXITED container is invisible, so the answer would be a permanent
        "absent" and the exit code would never be observed on the live stack.

        THIS GUARD EXISTS BECAUSE A MUTANT SURVIVED WITHOUT IT - and the first
        version of that mutant was itself wrong, editing the identical line in
        `list_tasks` instead (lesson 27: suspect the mutant first).
        """
        docker, seen = self._docker([{"Id": self.CID, "State": "exited",
                                      "Status": "Exited (0) 1 second ago"}])
        docker.exit_status(self.CID)
        query = urllib.parse.parse_qs(seen[0][1].split("?", 1)[1])
        self.assertEqual(query.get("all"), ["true"], "query was " + seen[0][1])
        # The filter must be an ID filter naming THIS container, so the daemon
        # does the narrowing and we do not enumerate the whole host.
        sent = json.loads(query["filters"][0])
        self.assertEqual(sent, {"id": [self.CID]})

    def test_an_EXITED_container_with_an_UNPARSEABLE_Status_is_NOT_observed(self):
        """The third state, and the one with no other coverage.

        `observed` must be False whenever the code is unknown, INCLUDING the
        case where the container has clearly exited but its Status string is not
        the documented form. Mutating `observed` to ignore the code survived the
        whole suite before this test existed, because every other case had a
        known code or an absent row.
        """
        docker, _ = self._docker([{"Id": self.CID, "State": "exited",
                                   "Status": "died somehow"}])
        st = docker.exit_status(self.CID)
        self.assertIs(st.running, False)
        self.assertIsNone(st.exit_code)
        self.assertFalse(st.observed)
        self.assertIn("unparseable", st.detail)

    def test_the_PATH_used_is_the_allowlisted_one(self):
        """THE JOIN, not the two ends: the route must be the permitted one."""
        docker, seen = self._docker([{"Id": self.CID, "State": "exited",
                                      "Status": "Exited (0) 1 second ago"}])
        docker.exit_status(self.CID)
        self.assertEqual(len(seen), 1)
        method, path = seen[0]
        self.assertEqual(method, "GET")
        self.assertEqual(path.split("?", 1)[0], "/containers/json")
        # `all=true` is load-bearing: without it an EXITED container is invisible
        # and the answer would be a permanent "absent".
        self.assertIn("all=true", path)

    def test_a_ROW_for_a_DIFFERENT_container_is_not_used(self):
        """The id filter is also a PREFIX match, so the Id is re-checked."""
        docker, _ = self._docker([{"Id": "b" * 64, "State": "exited",
                                   "Status": "Exited (0) 1 second ago"}])
        st = docker.exit_status(self.CID)
        self.assertFalse(st.observed)

    def test_a_container_id_that_is_not_hex_is_REFUSED(self):
        """H4: the id must never reach a path unvalidated, even here."""
        docker, seen = self._docker([])
        for bad in ("", "../x", "A" * 64, "a" * 63, None):
            with self.subTest(value=bad):
                with self.assertRaises(docker_client.InvalidContainerId):
                    docker.exit_status(bad)
        self.assertEqual(seen, [])


class ParseExitedStatusTests(unittest.TestCase):
    """Strict parsing of the ONE shape that carries an exit code."""

    def test_the_two_measured_shapes_parse(self):
        self.assertEqual(docker_client.parse_exited_status("Exited (9) 2 minutes ago"), 9)
        self.assertEqual(
            docker_client.parse_exited_status("Exited (0) Less than a second ago"), 0
        )

    def test_a_bare_Exited_report_parses(self):
        self.assertEqual(docker_client.parse_exited_status("Exited (9)"), 9)

    def test_a_large_killed_code_parses(self):
        self.assertEqual(
            docker_client.parse_exited_status("Exited (137) 1 second ago"), 137
        )

    def test_everything_else_is_None_not_a_number(self):
        for bad in (
            "Up 3 seconds",
            "Up Less than a second",
            "Restarting (1) 2 seconds ago",
            "Created",
            "Paused",
            "Exited (abc) 1 second ago",
            "Exited () 1 second ago",
            "Exited (1234) x",
            " Exited (9) leading space",
            # ANCHORED AT THE END TOO. Dropping the `(?: |\\Z)` tail let
            # 'Exited (9)x' parse as 9 - a MUTANT THAT SURVIVED until this
            # line existed. A trailing character means it is not the form.
            "Exited (9)x",
            "Exited (9)2 minutes ago",
            "",
            None,
            9,
            ["Exited (9)"],
        ):
            with self.subTest(value=bad):
                self.assertIsNone(docker_client.parse_exited_status(bad))


class ListAllContainersIsUNFILTEREDTests(unittest.TestCase):
    """D: the audit's raw view, and the ONE thing that makes it worth having.

    `list_tasks()` sends a `label` filter to the daemon and then drops anything
    carrying `managed`. The audit needs the opposite: the UNFILTERED list, so it
    can report containers the sweep can never reach. A guard on the filtered view
    would pass while the audit was blind in exactly the way it exists to measure.

    A MUTANT SURVIVED THE FIRST ROUND because nothing tested this route at all:
    re-adding the label filter left every audit test green, since those tests use
    a hand-built dict rather than the real client.
    """

    def _docker(self, rows, status=200):
        seen = []

        class T:
            def request(inner, method, path, body):
                seen.append((method, path, body))
                return status, json.dumps(rows).encode()

        return docker_client.TaskDocker(T()), seen

    def test_it_asks_for_ALL_containers_with_NO_label_filter(self):
        docker, seen = self._docker([{"Id": "a" * 64, "Image": "x", "Labels": {}}])
        docker.list_all_containers()
        self.assertEqual(len(seen), 1)
        method, path, _body = seen[0]
        self.assertEqual(method, "GET")
        self.assertTrue(path.startswith("/containers/json?"), path)
        self.assertIn("all=true", path)
        self.assertNotIn("filters", path,
                         "the raw view applies a filter, so it is not raw: the audit"
                         " would be blind to exactly the containers it exists to find")
        self.assertNotIn("label", path)

    def test_it_accepts_managed_and_roleless_rows_the_sweep_would_drop(self):
        rows = [
            {"Id": "b" * 64, "Image": "task:1", "Labels": {"managed": "true"}},
            {"Id": "c" * 64, "Image": "task:1", "Labels": {}},
        ]
        docker, _seen = self._docker(rows)
        got = docker.list_all_containers()
        self.assertEqual(len(got), 2,
                         "the raw view dropped a row; it must filter NOTHING")

    def test_a_non_list_response_yields_an_empty_list_not_an_exception(self):
        docker, _seen = self._docker({"not": "a list"})
        self.assertEqual(docker.list_all_containers(), [])

    def test_rows_that_are_not_mappings_are_skipped(self):
        docker, _seen = self._docker(["nonsense", 7, {"Id": "d" * 64}])
        got = docker.list_all_containers()
        self.assertEqual(len(got), 1)
