"""Tests for the repo-root compose.yaml. SECURITY-CRITICAL.

WHY A TEST FOR A YAML FILE
--------------------------
compose.yaml decides which ports are exposed, which credentials a container
receives, and whether a container is reachable by the existing docker-exec
service. Every one of those is a security property that a well-meaning edit can
remove in a single line while the file still "looks fine". A plain-text review
of a diff does not reliably catch a removed `cap_drop` or an added 0.0.0.0.

WHAT THIS DOES NOT DO
---------------------
It does not run `docker compose config`. The docker CLI is not available where
these tests run (verified: absent in the companion container and in
gitea-runner; docker-exec answers 403 because it is not managed=true and no
bypass was attempted). Syntax is therefore validated by a YAML parser plus
assertions on the SHAPE of the keys this project depends on. That is WEAKER than
a real `compose config` and is stated here rather than implied by a green tick.

MUTATION-CHECKED
----------------
Each property below was verified to be load-bearing by mutating a copy of
compose.yaml one property at a time and re-running this file: 10 of 10 mutations
were caught, each by the test named for it. A green suite on the unmodified file
would prove nothing on its own.
"""

import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
_REPO = os.path.dirname(_GATEWAY)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import yaml  # noqa: E402

COMPOSE_PATH = os.path.join(_REPO, "compose.yaml")


def mount_targets(service):
    """The container-side path of every volume mount on one service.

    A short spec is "source:target" and a long one "source:target:mode", so the
    target is the SECOND field. Returned sorted for stable assertions.
    """
    targets = []
    for vol in service.get("volumes") or []:
        parts = str(vol).split(":")
        if len(parts) >= 2:
            targets.append(parts[1])
    return sorted(targets)


def template_uid():
    """Read TASK_UID from template.py rather than restating 1000 here.

    A copy of the number in two files is how the compose file and the container
    template drift apart; importing it makes this test fail if they diverge.
    """
    import template

    return template.TASK_UID


class ComposeTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(COMPOSE_PATH, "r", encoding="utf-8") as fh:
            cls.raw_text = fh.read()
        cls.doc = yaml.safe_load(cls.raw_text)

    def services(self):
        return self.doc.get("services") or {}


class ParsesTests(ComposeTestBase):
    def test_it_is_a_mapping_with_services(self):
        self.assertIsInstance(self.doc, dict)
        self.assertIn("services", self.doc)
        self.assertTrue(self.services(), "compose.yaml declares no services")

    def test_the_project_name_is_set(self):
        """Otherwise the project name derives from the directory and a stray
        `docker compose up` in a copy elsewhere collides with this one."""
        self.assertEqual(self.doc.get("name"), "pi-harness")


class NoManagedLabelTests(ComposeTestBase):
    def test_no_service_carries_a_managed_label(self):
        """THE ESTATE GUARD.

        The managed label is what the existing docker-exec service authorises on
        (F-04). A container carrying it accepts arbitrary argv as any user. If
        this project's gateway or a task container ever acquired that label, the
        existing tool could exec into it. D-07 forbids it; this asserts it.
        """
        for name, svc in self.services().items():
            with self.subTest(service=name):
                labels = svc.get("labels") or {}
                if isinstance(labels, list):
                    keys = [str(x).split("=")[0] for x in labels]
                else:
                    keys = list(labels)
                self.assertNotIn(
                    "managed", keys, f"service {name} must never carry 'managed'"
                )

    def test_no_managed_key_appears_in_any_parsed_label_block(self):
        """Belt and braces against a spelling the test above did not anticipate.

        MY FIRST VERSION OF THIS TEST WAS WRONG and I am recording it rather than
        quietly fixing it: it substring-scanned the RAW FILE for a managed label,
        which also matched the prose of the header comment that EXPLAINS why no
        managed label is used. A test that fails on its own documentation is
        testing the wrong thing.

        It now walks the PARSED document and inspects only label blocks (mapping
        keys, or the `k=v` part of a list form). The comment may say what it
        likes; the structure is what is asserted.
        """
        for name, svc in self.services().items():
            labels = svc.get("labels") or {}
            if isinstance(labels, list):
                keys = [str(item).split("=")[0].strip() for item in labels]
            else:
                keys = [str(k).strip() for k in labels]
            with self.subTest(service=name):
                self.assertNotIn("managed", keys)

    def test_no_service_labels_render_the_managed_key(self):
        """Asserts on the rendered label block of each service.

        Scoped to each service's `labels`, so prose elsewhere in the file cannot
        trigger it and a real label cannot escape it.
        """
        for name, svc in self.services().items():
            with self.subTest(service=name):
                rendered = str(svc.get("labels") or "")
                self.assertNotIn("managed", rendered)


class NoDockerSocketTests(ComposeTestBase):
    """D-08, restated as a POSITIVE property once the proxy landed.

    The old assertion was "no service mounts docker.sock", which was correct
    while the proxy did not exist and became wrong the moment it did: the proxy
    MUST mount it, that is its entire job. Weakening this to "the gateway does
    not mount it" would pass while a second service quietly acquired the socket,
    so the property is asserted as an exact count AND an exact location.
    """

    def _socket_mounts(self):
        found = []
        for name, svc in self.services().items():
            for vol in svc.get("volumes") or []:
                if "docker.sock" in str(vol):
                    found.append((name, str(vol)))
        return found

    def test_exactly_one_service_mounts_the_docker_socket(self):
        mounts = self._socket_mounts()
        self.assertEqual(
            len(mounts), 1, f"the real Docker socket must be mounted once: {mounts}"
        )

    def test_the_service_holding_the_docker_socket_is_the_proxy(self):
        mounts = self._socket_mounts()
        self.assertEqual([m[0] for m in mounts], ["pi-socket-proxy"])

    def test_the_docker_socket_mount_is_read_only(self):
        """A writable mount is not needed: the proxy speaks HTTP to the socket
        and never writes to the inode."""
        for name, vol in self._socket_mounts():
            with self.subTest(service=name):
                self.assertTrue(
                    vol.endswith(":ro") or ",ro" in vol,
                    f"{vol} is not read-only",
                )

    def test_the_gateway_never_sees_the_real_docker_socket(self):
        gw = self.services()["gateway"]
        for vol in gw.get("volumes") or []:
            self.assertNotIn("/var/run/docker.sock", str(vol))

    def test_no_service_is_privileged(self):
        for name, svc in self.services().items():
            with self.subTest(service=name):
                self.assertFalse(
                    svc.get("privileged", False), f"service {name} is privileged"
                )


class NoSecretValueTests(ComposeTestBase):
    def test_every_credential_is_an_env_reference_not_a_literal(self):
        """Hard rule 2: never commit a real secret value.

        A literal here would be a committed credential. An interpolation WITH a
        default would silently fall back to something predictable, so the two
        secrets use the `${VAR:?}` form that makes compose REFUSE to start.
        """
        env = self.services()["gateway"].get("environment") or {}
        for key in ("PI_HARNESS_API_KEY", "PI_HARNESS_IMAGE"):
            with self.subTest(key=key):
                value = str(env[key])
                self.assertIn("${", value, f"{key} must be an env reference")
                self.assertIn(
                    ":?",
                    value,
                    f"{key} must use the :? form so compose refuses if unset",
                )

    def test_no_value_looks_like_a_bearer_token_or_key(self):
        """A crude scan for the shapes a pasted credential takes."""
        for marker in ("sk-", "ghp_", "Bearer ", "OPENCODE_API_KEY=", "GITEA_TOKEN="):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.raw_text)


class PortBindingTests(ComposeTestBase):
    def test_ports_bind_the_lan_ip_not_every_interface(self):
        """D-15. docker-exec binds all interfaces (F-05); that is the exposure
        this project declines to repeat."""
        ports = self.services()["gateway"].get("ports") or []
        self.assertTrue(ports, "the gateway publishes no port")
        for spec in ports:
            with self.subTest(port=spec):
                host_side = str(spec).split(":")[0]
                self.assertNotEqual(host_side, "0.0.0.0")
                self.assertFalse(
                    str(spec).startswith("8095"),
                    f"{spec} has no host IP, so it binds all interfaces",
                )

    def test_the_gateway_listens_on_an_address_the_published_port_can_reach(self):
        """Run 1006: the published port worked and the container still refused.

        gateway/Dockerfile bakes ENV PI_HARNESS_BIND_IP=127.0.0.1, so the gateway
        bound LOOPBACK INSIDE its container (/proc/net/tcp showed 0100007F:1F9F)
        while `ports:` correctly published the host address. docker-proxy then
        forwarded to the container IP, where nothing listened, and every consumer
        got ECONNREFUSED - including Open WebUI on the same host. healthcheck.py
        still reported `healthy` because it uses loopback.

        This asserts the PROPERTY that failed: the address the process binds must
        be one the published port can actually be forwarded to. A loopback bind
        inside a container is reachable only from inside it.
        """
        env = self.services()["gateway"]["environment"]
        self.assertIn(
            "PI_HARNESS_BIND_IP", env,
            "the gateway has no PI_HARNESS_BIND_IP, so the image default (loopback) "
            "applies and the published port forwards to nothing")
        value = str(env["PI_HARNESS_BIND_IP"])
        with self.subTest(value=value):
            self.assertFalse(
                value.startswith("127.") or value in ("localhost", "::1"),
                "a loopback listener inside the container is unreachable from a "
                "published port: %s" % value)

    def test_the_published_port_is_8095(self):
        ports = [str(p) for p in self.services()["gateway"]["ports"]]
        self.assertTrue(any(":8095:8095" in p for p in ports), ports)


class NetworkTests(ComposeTestBase):
    def test_the_task_network_is_internal(self):
        """A-8 is untested precisely because this network did not exist. Declared
        here `internal: true` means no default route off-host (D-07)."""
        tasks = (self.doc.get("networks") or {}).get("tasks") or {}
        self.assertTrue(tasks.get("internal"), "pi-harness_tasks must be internal")

    def test_the_task_network_is_named_explicitly(self):
        """A generated name depends on the project name, while a task container's
        NetworkMode comes from the constant in template.py. They must agree."""
        self.assertEqual(
            (self.doc["networks"]["tasks"]).get("name"), "pi-harness_tasks"
        )

    def test_the_gateway_is_not_on_the_internal_task_network(self):
        """The gateway must not be a peer a task container can reach."""
        nets = self.services()["gateway"].get("networks") or []
        self.assertNotIn("tasks", nets)


class HardeningTests(ComposeTestBase):
    def test_the_gateway_drops_all_capabilities(self):
        self.assertEqual(self.services()["gateway"].get("cap_drop"), ["ALL"])

    def test_the_gateway_has_no_new_privileges(self):
        opts = self.services()["gateway"].get("security_opt") or []
        self.assertIn("no-new-privileges:true", opts)

    def test_the_gateway_root_filesystem_is_read_only(self):
        self.assertTrue(self.services()["gateway"].get("read_only"))

    def test_the_gateway_does_not_restart_forever(self):
        """A crash-looping dev container hides a startup failure. "no" makes the
        failure visible in `docker compose ps`."""
        self.assertEqual(str(self.services()["gateway"].get("restart")), "no")


class RequiredEnvTests(ComposeTestBase):
    """Every variable the llmproxy REQUIRES must be set in compose.yaml.

    WHY: `compose up` had never run, so nobody noticed PI_LLM_UPSTREAM_BASE was
    missing from the pi-llm-proxy environment block. The first real `up` (run 571)
    surfaced it as
      pi-llm-proxy: refusing to start: PI_LLM_UPSTREAM_BASE is not set
    A MISSING key is invisible to a reader scanning for WRONG values, and the
    entrypoint enforcing it had never been executed under compose. That is exactly
    the gap this file exists to narrow, so the property is now asserted.
    """

    def test_the_upstream_base_is_set_for_the_llm_proxy(self):
        env = self.services()["pi-llm-proxy"]["environment"]
        self.assertIn(
            "PI_LLM_UPSTREAM_BASE", env,
            "pi-llm-proxy refuses to start without PI_LLM_UPSTREAM_BASE (run 571)",
        )

    def test_the_upstream_base_refuses_to_default(self):
        """`:?` not `${VAR:-default}`. A default would silently forward to the
        wrong provider; forgetting it must be compose's refusal."""
        value = str(self.services()["pi-llm-proxy"]["environment"]["PI_LLM_UPSTREAM_BASE"])
        self.assertIn(":?", value)
        self.assertNotIn(":-", value)

    def test_the_requirement_matches_what_the_code_enforces(self):
        """Ask the REAL code which variable it requires, so a new requirement in
        app.py fails HERE rather than at a live `up` three runs later."""
        import sys
        import os
        here = os.path.dirname(os.path.abspath(__file__))
        repo = os.path.dirname(os.path.dirname(here))
        if repo not in sys.path:
            sys.path.insert(0, repo)
        import llmproxy.app as appmod

        with self.assertRaises(Exception) as caught:
            appmod.ProxyConfig.from_env({})
        self.assertIn("PI_LLM_UPSTREAM_BASE", str(caught.exception))


class HonestyTests(ComposeTestBase):
    """The file must not READ as more proven than it is.

    HISTORY, because this class has now been rewritten twice and the reason
    matters. It first asserted the literal "cannot start", which was true while
    the gateway had no Dockerfile, no entrypoint and no proxies. Those closed.
    A test that keeps demanding "cannot start" after the blockers close would
    force the header to keep saying something FALSE - the exact failure it was
    written to prevent, inverted.

    So the claim moved with the truth. The blockers ARE closed on the artefacts;
    what remains unproven is that the topology has ever been RUN. That is a
    weaker claim and it is the one the header now makes.
    """

    def test_the_header_states_this_file_verbatim_HAS_NOW_been_run(self):
        """THE CLAIM FLIPPED, AND THE TEST FLIPS WITH IT (F-130).

        This originally asserted "never been run", which was TRUE for the life of
        the project and was the point of the header. compose-verbatim run 992
        (`90640a2`) ran this file verbatim and destroyed it cleanly, so the old
        assertion would now force the header to keep saying something FALSE - the
        exact inverted failure this test was written to prevent.

        So it now asserts the header records the run, AND still records the weaker
        structural distinction, because a green `compose-up-smoke` on a DERIVED
        file must never be read as proof of the real names.
        """
        lowered = self.raw_text.lower()
        self.assertNotIn(
            "never been run", lowered,
            "the header still claims this file has never been run, but "
            "compose-verbatim run 992 ran it and tore it down cleanly (F-130)")
        self.assertIn("has now been run", lowered)
        self.assertIn("compose-verbatim", lowered)
        self.assertIn("derived", lowered,
                      "the header no longer distinguishes a derived run from a "
                      "verbatim one, so a green smoke job could be over-read")

    def test_the_header_records_the_closed_blockers_rather_than_deleting_them(self):
        """Struck blockers must be RECORDED with what closed them, so the next
        reader can tell a served gap from a forgotten one."""
        lowered = self.raw_text.lower()
        for marker in ("closed", "dockerfile", "proxy", "pi_harness_docker_socket"):
            with self.subTest(marker=marker):
                self.assertIn(marker, lowered)

    def test_the_header_names_the_fifth_blocker(self):
        """The socket-volume ownership problem found while drafting, which no
        amount of reading the Python would have surfaced (D-29)."""
        lowered = self.raw_text.lower()
        self.assertIn("fifth blocker", lowered)
        self.assertIn("copy-up", lowered)

    def test_all_three_services_are_defined(self):
        """Was `test_only_the_gateway_is_defined_so_far`. The proxies are now
        real services rather than comments, so the assertion flips to an exact
        set: a fourth service appearing without review must fail here."""
        self.assertEqual(
            sorted(self.services()),
            ["gateway", "pi-llm-proxy", "pi-socket-proxy"],
        )


class SocketWiringTests(ComposeTestBase):
    """D-08/D-27/D-29: the socket DIRECTORY is shared, the socket is not."""

    def test_the_gateway_docker_socket_is_the_proxy_path(self):
        env = self.services()["gateway"]["environment"]
        value = str(env["PI_HARNESS_DOCKER_SOCKET"])
        self.assertEqual(value, "/run/pi-harness/docker.sock")
        self.assertNotEqual(
            value,
            "/var/run/docker.sock",
            "the gateway must never be pointed at the real daemon socket",
        )

    def test_the_gateway_socket_path_lives_under_a_shared_volume(self):
        env = self.services()["gateway"]["environment"]
        socket_path = str(env["PI_HARNESS_DOCKER_SOCKET"])
        mount = os.path.dirname(socket_path)
        gw_mounts = mount_targets(self.services()["gateway"])
        px_mounts = mount_targets(self.services()["pi-socket-proxy"])
        # A mount is "source:target[:mode]", so the TARGET is what must match the
        # directory holding the socket. Comparing the raw spec would fail on a
        # correct file, which is what the first version of this test did.
        self.assertIn(mount, gw_mounts, "gateway does not mount " + mount)
        self.assertIn(mount, px_mounts, "proxy does not mount " + mount)

    def test_the_gateway_and_the_proxy_share_a_uid(self):
        proxy_user = str(self.services()["pi-socket-proxy"].get("user", ""))
        self.assertEqual(proxy_user, "1000:1000")
        self.assertNotIn("user", self.services()["gateway"])
        self.assertEqual(template_uid(), 1000)

    def test_only_the_proxy_joins_the_docker_socket_group(self):
        proxy_groups = [str(g) for g in (self.services()["pi-socket-proxy"].get("group_add") or [])]
        self.assertEqual(proxy_groups, ["984"])
        self.assertNotIn("group_add", self.services()["gateway"])
        self.assertNotIn("group_add", self.services()["pi-llm-proxy"])

    def test_the_group_is_numeric_because_distroless_has_no_etc_group(self):
        for name, svc in self.services().items():
            for gid in svc.get("group_add") or []:
                with self.subTest(service=name, gid=gid):
                    self.assertTrue(str(gid).isdigit(), str(gid))


class DatabasePathTests(ComposeTestBase):
    """Blocker 4: read_only means an unmounted path is not writable."""

    def test_the_db_path_is_inside_a_mounted_volume(self):
        env = self.services()["gateway"]["environment"]
        db_dir = os.path.dirname(str(env["PI_HARNESS_DB_PATH"]))
        mounts = mount_targets(self.services()["gateway"])
        self.assertIn(db_dir, mounts, db_dir + " is not mounted")

    def test_the_db_volume_is_declared(self):
        mounts = [str(v) for v in self.services()["gateway"].get("volumes") or []]
        spec = [m for m in mounts if m.endswith("/var/lib/pi-harness/db")]
        self.assertEqual(len(spec), 1, str(mounts))
        self.assertIn(spec[0].split(":")[0], self.doc.get("volumes") or {})


class LlmProxyTests(ComposeTestBase):
    """D-06/D-28: key stays here, port stays unpublished, bind reaches tasks."""

    def test_the_llm_proxy_publishes_no_port(self):
        svc = self.services()["pi-llm-proxy"]
        self.assertNotIn("ports", svc, "the LLM proxy must not publish a port")

    def test_the_llm_proxy_documents_its_port_without_publishing_it(self):
        svc = self.services()["pi-llm-proxy"]
        self.assertEqual([str(p) for p in (svc.get("expose") or [])], ["8096"])

    def test_the_llm_proxy_bind_address_is_not_loopback(self):
        env = self.services()["pi-llm-proxy"]["environment"]
        host = str(env["PI_LLM_PROXY_BIND_HOST"])
        self.assertNotIn(host, ("127.0.0.1", "localhost", "::1"))

    def test_keys_arrive_as_file_paths_not_values(self):
        env = self.services()["pi-llm-proxy"]["environment"]
        for key in ("PI_LLM_PROVIDER_KEY_FILE", "PI_LLM_PROXY_ADMIN_KEY_FILE"):
            with self.subTest(key=key):
                self.assertIn(key, env)
                self.assertTrue(str(env[key]).startswith("/"))
        for forbidden in ("PI_LLM_PROVIDER_KEY", "PI_LLM_PROXY_ADMIN_KEY"):
            self.assertNotIn(forbidden, env, "a direct key variable is a value")

    def test_no_provider_key_value_is_present_anywhere(self):
        for marker in ("sk-", "Bearer ", "OPENCODE_API_KEY=", "PROVIDER_KEY="):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.raw_text)

    def test_the_llm_proxy_is_on_the_task_network_only_as_a_peer(self):
        nets = self.services()["pi-llm-proxy"].get("networks") or []
        self.assertIn("tasks", nets)
        self.assertIn("internal", nets)

    def test_the_gateway_is_not_a_peer_on_the_task_network(self):
        self.assertNotIn("tasks", self.services()["gateway"].get("networks") or [])


class ProxyHardeningTests(ComposeTestBase):
    def test_both_proxies_drop_all_capabilities(self):
        for name in ("pi-socket-proxy", "pi-llm-proxy"):
            with self.subTest(service=name):
                caps = [str(c) for c in self.services()[name].get("cap_drop") or []]
                self.assertEqual(caps, ["ALL"])

    def test_both_proxies_have_no_new_privileges(self):
        for name in ("pi-socket-proxy", "pi-llm-proxy"):
            with self.subTest(service=name):
                opts = [str(o) for o in self.services()[name].get("security_opt") or []]
                self.assertIn("no-new-privileges:true", opts)

    def test_both_proxies_have_a_read_only_root_filesystem(self):
        for name in ("pi-socket-proxy", "pi-llm-proxy"):
            with self.subTest(service=name):
                self.assertTrue(self.services()[name].get("read_only"), name)

    def test_no_service_is_privileged(self):
        for name, svc in self.services().items():
            with self.subTest(service=name):
                self.assertFalse(svc.get("privileged", False))


class VolumeDeclarationTests(ComposeTestBase):
    def test_every_mount_that_is_not_a_path_is_a_declared_volume(self):
        declared = set(self.doc.get("volumes") or {})
        for name, svc in self.services().items():
            for vol in svc.get("volumes") or []:
                source = str(vol).split(":")[0]
                if source.startswith("/"):
                    continue
                with self.subTest(service=name, volume=source):
                    self.assertIn(source, declared)

    #: THE EXACT SET of host paths any service may mount. Extended, never
    #: relaxed: the workspace became a SAME-PATH HOST BIND because the gateway
    #: and the daemon must resolve the same string (Finding 1), and a bind
    #: source is resolved on the HOST. That is a deliberate, reviewed addition.
    #:
    #: What must NOT change is the rule for the daemon socket: it may appear
    #: exactly once, read-only, on pi-socket-proxy. The tests after this one are
    #: the guard against this set quietly growing.
    ALLOWED_HOST_PATHS = frozenset([
        "/var/run/docker.sock",
        "/var/lib/pi-harness/workspaces",
    ])

    def test_the_only_host_paths_mounted_are_the_allowlisted_two(self):
        for name, svc in self.services().items():
            for vol in svc.get("volumes") or []:
                source = str(vol).split(":")[0]
                if not source.startswith("/"):
                    continue
                with self.subTest(service=name, volume=source):
                    self.assertIn(source, self.ALLOWED_HOST_PATHS)

    def test_the_workspace_bind_source_is_the_same_path_inside_and_out(self):
        """THE PROPERTY, not a spelling. The point of the same-path bind is that
        host and container sides name the SAME directory, so the daemon and the
        gateway agree. A one-ended change would silently reintroduce Finding 1
        while still passing an allowlist check."""
        mounts = [str(v) for v in self.services()["gateway"]["volumes"]]
        workspace = [
            m for m in mounts if m.split(":")[0] == "/var/lib/pi-harness/workspaces"
        ]
        self.assertEqual(len(workspace), 1, "the workspace mount must exist exactly once")
        parts = workspace[0].split(":")
        self.assertEqual(parts[0], parts[1], "host and container sides must match")

    def test_the_daemon_socket_is_still_read_only_and_on_the_proxy_only(self):
        """The property the old assertion protected, kept as its own test so
        extending the allowlist cannot weaken it."""
        holders = []
        for name, svc in self.services().items():
            for vol in svc.get("volumes") or []:
                text = str(vol)
                if text.split(":")[0] == "/var/run/docker.sock":
                    holders.append((name, text))
        self.assertEqual(len(holders), 1, "the daemon socket must be mounted exactly once")
        name, text = holders[0]
        self.assertEqual(name, "pi-socket-proxy")
        self.assertTrue(text.endswith(":ro"), "the daemon socket must be read-only")

    def test_no_service_gets_the_llmkeys_volume_but_the_llm_proxy(self):
        """H3. pi-harness-llmkeys holds provider_key; only pi-llm-proxy may see
        it. The gateway gets a SEPARATE admin-key volume instead."""
        for name, svc in self.services().items():
            for vol in svc.get("volumes") or []:
                source = str(vol).split(":")[0]
                if source == "pi-harness-llmkeys" and name != "pi-llm-proxy":
                    self.fail(
                        "service %r mounts pi-harness-llmkeys, which holds the real "
                        "provider key" % name
                    )


class ServiceAccountTests(ComposeTestBase):
    def test_no_service_explicitly_runs_as_root(self):
        for name, svc in self.services().items():
            user = str(svc.get("user", ""))
            with self.subTest(service=name):
                self.assertNotIn(user, ("root", "0", "0:0", "root:root"))

    def test_the_gateway_is_told_where_its_admin_key_file_is(self):
        """Two sources of truth: mounting the volume is useless unless the env
        var names the path INSIDE it. Mutation testing found this: deleting the
        variable left all 52 compose tests green, and the gateway would then
        refuse to start under compose with 'PI_LLM_PROXY_ADMIN_KEY_FILE is not
        set' - a refusal that reads like a config mistake rather than a broken
        compose file."""
        env = self.services()["gateway"]["environment"]
        self.assertIn("PI_LLM_PROXY_ADMIN_KEY_FILE", env)
        value = str(env["PI_LLM_PROXY_ADMIN_KEY_FILE"])
        self.assertTrue(value.startswith("/"), "must be an absolute PATH")
        # It must point INSIDE the admin-key volume's mount point, or the file
        # is not there and runtime refuses to start.
        mounts = [str(v) for v in self.services()["gateway"]["volumes"]]
        admin = [m for m in mounts if m.split(":")[0] == "pi-harness-proxy-adminkey"]
        self.assertEqual(len(admin), 1)
        container_dir = admin[0].split(":")[1]
        self.assertTrue(
            value.startswith(container_dir.rstrip("/") + "/"),
            "the key path %r is not inside the mounted volume %r"
            % (value, container_dir),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
