#!/bin/sh
# preflight.sh - prove this HOST can host a pi-harness deploy. SECURITY-CRITICAL.
#
# STATUS: Phase D/E. RUNS AS THE DEPLOY GATE. deploy.sh calls it with --strict
# before it creates anything (D-61), and deploy.yml dispatches deploy.sh.
#
# WHAT THIS SCRIPT IS, IN ONE SENTENCE
#   A READ-ONLY list of preconditions, each of which either holds or does not.
#   It creates NOTHING, deletes NOTHING, starts NOTHING and writes NOTHING.
#   That is deliberate and it is the whole reason it is the first Phase D/E file:
#   every check below can be exercised, and MADE TO FAIL, without touching a
#   production object or a real credential.
#
# WHY IT EXISTS AT ALL
#   Every precondition here is currently enforced somewhere it does not belong:
#
#   * The workspace directory must be pre-created 1000:1000 0755 (D-34). A BIND
#     source gets NO copy-up from the image (D-29), so Docker auto-creates a
#     missing one as root:root and the gateway, uid 1000, cannot create a task
#     directory in it. That failure looks like a Pi bug and has cost this project
#     several runs (run 412, F-102, F-128). compose-verbatim and compose-up-smoke
#     each do this BY HAND today, in two places, in two spellings.
#   * PI_HARNESS_API_KEY must be >= 16 chars or auth.require_key() turns every
#     request into a 503 (gateway/auth.py).
#   * PI_HARNESS_IMAGE must not be :latest or runtime.build_task_service REFUSES
#     to start (gateway/runtime.py).
#   * The socket path must be the PROXY socket, never /var/run/docker.sock (D-08).
#   * The admin key FILE must exist and must not be world-writable, or
#     llmproxy_registrar.read_admin_key_file REFUSES it at startup.
#   * PI_LLM_UPSTREAM_BASE must be https:// or llmproxy refuses to start.
#   * PI_HARNESS_BIND_IP must be a specific address, never 0.0.0.0 (D-15).
#
#   Each of those is a refusal in another language, discovered by starting the
#   stack and reading a container log. This script says them BEFORE anything is
#   created, in one place, with one exit code.
#
# WHAT THIS SCRIPT DELIBERATELY DOES NOT DO
#   * It does NOT refuse when production objects already exist. That is
#     deploy.sh's guard, and it must run at the moment of creation; duplicating
#     it here would give two implementations of one safety property. This script
#     REPORTS the inventory (one line) and leaves the decision where it belongs.
#   * It does NOT create the workspace directory. It reports the exact command.
#   * It does NOT read, and never prints, a secret VALUE (hard rule H2). Every
#     credential check prints the VARIABLE NAME and a verdict. There is a guard
#     for this: ci/test_preflight_script.py feeds this script sentinel values and
#     asserts not one of them appears in stdout or stderr.
#
# ARGUMENTS ARE FLAGS ONLY. No positional input, no eval, no path built from
# input (H4). This script is never reachable from a model-controlled value.
#
# POSIX sh, not bash: chosen so it runs on the deploy host whatever that is,
# and so it can be checked with several shells. No `local`, no arrays, no [[]],
# no pipes into `read`.
#
# EXIT CODES: 0 = every check passed. 1 = at least one FAIL. 2 = usage error.

set -eu

# The fixed workspace root. NOT configuration: template.WORKSPACE_RE is compiled
# from this constant, and runtime.build_task_service REFUSES any other
# PI_HARNESS_WORKSPACE_ROOT. Restated here because shell cannot import it; the
# value is asserted to agree with gateway/template.py by
# ci/test_preflight_script.py, so a drift is CAUGHT rather than assumed away.
TEMPLATE_WORKSPACE_ROOT="/var/lib/pi-harness/workspaces"
# gateway/auth.py MIN_KEY_LEN. Same deal: asserted by the test, not trusted.
MIN_API_KEY_LEN=16
# The real Docker socket. MUST NOT be the value of PI_HARNESS_DOCKER_SOCKET (D-08).
REAL_DOCKER_SOCKET="/var/run/docker.sock"

# STRICT IS THE DEFAULT (D-61). A WARN is an UNCLASSIFIED condition: either it
# is a real defect that nobody has promoted to a FAIL yet, or it is expected and
# must be spelled as a PASS. Neither belongs in a gate that exits 0, because a
# warning in a green log is exactly how F-137 and F-138 survived entire deploys.
STRICT=1
SKIP_DOCKER=0
checks_run=0
failures=0
warnings=0

usage() {
  cat <<'USAGE'
usage: scripts/preflight.sh [--tolerate-warnings] [--no-docker]

  --tolerate-warnings
                do NOT treat WARN as FAIL. STRICT IS THE DEFAULT (D-61): this
                script is a deploy GATE, so an unclassified warning must stop
                the run rather than scroll past. The flag exists for a human
                checking an incomplete host by hand, not for deploy.sh.
  --strict      accepted and REDUNDANT: strict is already the default. Kept so
                a caller that spells it out keeps working, and because being
                explicit at the call site is worth more than brevity.
  --no-docker   skip the checks that need a Docker CLI, and SAY SO loudly.
                Never silent: a check that did not run is printed as SKIP.
  -h, --help    this text

Read-only. Creates nothing. Prints variable NAMES, never secret values.
Exit 0 = all checks passed, 1 = at least one FAIL, 2 = usage error.
USAGE
}

# Gitea annotations only when actually in Actions, so hand-run output stays clean.
fail() {
  failures=$((failures + 1))
  echo "FAIL: $1"
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::error::$1"; fi
}

warn() {
  warnings=$((warnings + 1))
  echo "WARN: $1"
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning::$1"; fi
}

pass() {
  checks_run=$((checks_run + 1))
  echo "PASS: $1"
}

skip() {
  # A SKIP IS NEVER A PASS, and it is never quiet (D-45).
  echo "SKIP: $1"
}

# Values are never printed. Only presence, and for the key its LENGTH RELATIVE TO
# THE THRESHOLD - which is exactly what gateway/auth.py reports - never the value
# and never the observed length.
need_env() {
  name=$1
  if [ -z "$(printenv "$name" 2>/dev/null || true)" ]; then
    fail "$name is not set"; return 1
  fi
  return 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --strict) STRICT=1 ;;
    --tolerate-warnings) STRICT=0 ;;
    --no-docker) SKIP_DOCKER=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "preflight: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

echo "=== pi-harness preflight (read-only) ==="

# ── 1. the tooling itself ────────────────────────────────────────────────────
# A MISSING TOOL MUST FAIL HERE, LOUDLY. If `docker compose` is absent, every
# later assertion would be skipped while the script still looked successful - the
# run-565/570 class, and the exact way 11 guards passed on a workflow that could
# not start (lesson 20).
if [ "$SKIP_DOCKER" -eq 1 ]; then
  skip "Docker checks not run (--no-docker): CLI presence, daemon reachability,\n      compose plugin, proxy socket, volume inventory were NOT verified"
else
  if command -v docker >/dev/null 2>&1; then
    pass "the docker CLI is present"
  else
    fail "the docker CLI is not on PATH; nothing below that needs it can run"
  fi

  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    # Version printed so the LOG proves which compose was used, not just that
    # something succeeded.
    pass "the docker compose plugin is present ($(docker compose version 2>/dev/null | head -1))"
  else
    fail "the docker compose plugin is NOT available; a deploy would fail at up"
  fi

  if command -v docker >/dev/null 2>&1 && docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
    pass "the Docker daemon answers"
  else
    fail "the Docker daemon does not answer"
  fi
fi

# ── 2. the environment contract ──────────────────────────────────────────────
# Existence only. A missing variable is NAMED; a present one is never echoed.
if need_env PI_HARNESS_API_KEY; then
  api_key_len=${#PI_HARNESS_API_KEY}
  if [ "$api_key_len" -ge "$MIN_API_KEY_LEN" ]; then
    pass "PI_HARNESS_API_KEY is set and at least $MIN_API_KEY_LEN characters"
  else
    fail "PI_HARNESS_API_KEY is set but shorter than $MIN_API_KEY_LEN characters, so auth.require_key() answers 503 to every request"
  fi
fi

if need_env PI_HARNESS_IMAGE; then
  case "$PI_HARNESS_IMAGE" in
    *:latest|*/latest)
      fail "PI_HARNESS_IMAGE is :latest; runtime.build_task_service refuses a mutable task image" ;;
    *)
      case "$PI_HARNESS_IMAGE" in
        *:*) pass "PI_HARNESS_IMAGE is set to an immutable reference" ;;
        *)   fail "PI_HARNESS_IMAGE has no tag; a bare repo name resolves to :latest" ;;
      esac ;;
  esac
fi

if need_env PI_HARNESS_DOCKER_SOCKET; then
  # H3 / D-08. This is the single most important environment check in the file:
  # handing the gateway the real daemon socket instead of the proxy socket is a
  # privilege escalation that no later check would notice.
  if [ "$PI_HARNESS_DOCKER_SOCKET" = "$REAL_DOCKER_SOCKET" ]; then
    fail "PI_HARNESS_DOCKER_SOCKET is $REAL_DOCKER_SOCKET - that is the REAL daemon socket. D-08 requires the proxy socket path"
  else
    pass "PI_HARNESS_DOCKER_SOCKET is set and is NOT the real daemon socket (D-08)"
    # THIS VALUE IS A PATH INSIDE THE GATEWAY CONTAINER, NOT A HOST PATH.
    #
    # It was checked with `[ -S ... ]` against the HOST, which can never pass: the
    # path is a mount point in the pi-harness-sockets NAMED VOLUME, reached at
    # /run/pi-harness inside the gateway. On a first deploy it does not exist on the
    # host at all, and after a deploy it still does not - so that check made
    # deploy.sh impossible to run and would have blamed "pi-socket-proxy must be up"
    # forever. Its 18 mutations missed it because the fixture points this variable at
    # a real temp socket, which is exactly the kind of convenient fake D-39 warns
    # about.
    #
    # The authoritative test is the AUTHENTICATED readiness probe after `compose up`
    # (app.py answers 200 only when it can ping the daemon THROUGH this socket). That
    # runs in deploy.sh, in the container, where the path means something. Here the
    # host can only check the NAME, which is the part H3 actually cares about.
    if [ "$SKIP_DOCKER" -eq 0 ]; then
      if [ -e "$PI_HARNESS_DOCKER_SOCKET" ]; then
        # If the operator DID put a real socket on the host at this path, it must be
        # a socket - a regular file at a socket path is a misconfiguration.
        if [ -S "$PI_HARNESS_DOCKER_SOCKET" ]; then
          pass "the proxy socket exists on this host and is a socket"
        else
          fail "$PI_HARNESS_DOCKER_SOCKET exists on this host but is NOT a socket"
        fi
      else
        skip "the proxy socket path does not exist on this host - EXPECTED unless the stack is up. It is a container-internal path in the pi-harness-sockets volume; the authoritative check is the authenticated /v1/health/ready probe after compose up (deploy.sh)"
      fi
    fi
  fi
fi

if need_env PI_LLM_UPSTREAM_BASE; then
  case "$PI_LLM_UPSTREAM_BASE" in
    https://*) pass "PI_LLM_UPSTREAM_BASE is set and is https://" ;;
    *)         fail "PI_LLM_UPSTREAM_BASE must start with https://; the LLM proxy refuses anything else" ;;
  esac
fi

if need_env PI_HARNESS_BIND_IP; then
  case "$PI_HARNESS_BIND_IP" in
    0.0.0.0|::|\[::\])
      fail "PI_HARNESS_BIND_IP is a wildcard address; D-15 requires the specific LAN address" ;;
    *) pass "PI_HARNESS_BIND_IP is set and is not a wildcard address (D-15)" ;;
  esac
fi

# PI_HARNESS_WORKSPACE_ROOT is optional, but if set it must BE the template root.
if [ -n "$(printenv PI_HARNESS_WORKSPACE_ROOT 2>/dev/null || true)" ]; then
  if [ "$PI_HARNESS_WORKSPACE_ROOT" = "$TEMPLATE_WORKSPACE_ROOT" ]; then
    pass "PI_HARNESS_WORKSPACE_ROOT is set to the fixed template root"
  else
    fail "PI_HARNESS_WORKSPACE_ROOT is set to something other than $TEMPLATE_WORKSPACE_ROOT; runtime.build_task_service refuses any other root because template.WORKSPACE_RE is a fixed pattern"
  fi
fi

# ── 3. the admin key FILE (a path, never a value - D-19) ─────────────────────
if need_env PI_LLM_PROXY_ADMIN_KEY_FILE; then
  admin_key_file=$PI_LLM_PROXY_ADMIN_KEY_FILE
  if [ ! -e "$admin_key_file" ]; then
    # SAME CLASS AS THE PROXY SOCKET (F-133): this is a path INSIDE the gateway
    # container, a mount point of the pi-harness-proxy-adminkey volume (D-19 says
    # credentials arrive as FILES in named volumes, never on the host). On a first
    # deploy the file CANNOT exist here, so failing would make deploy impossible -
    # measured: preflight FAILED on it with only the values deploy.yml exports.
    #
    # The property that CAN be checked on the host is the one below: IF the path
    # exists and is a regular file, its mode must not be world-writable. The
    # authoritative check for the file that actually ships is deploy.sh, which
    # verifies 0400 1000:1000 INSIDE the volume after writing it.
    skip "PI_LLM_PROXY_ADMIN_KEY_FILE does not exist on this host - EXPECTED: it is a container path in the pi-harness-proxy-adminkey volume (D-19). deploy.sh verifies the written file 0400 1000:1000 in the volume"
  elif [ ! -f "$admin_key_file" ]; then
    fail "PI_LLM_PROXY_ADMIN_KEY_FILE points at something that is not a regular file"
  else
    pass "PI_LLM_PROXY_ADMIN_KEY_FILE exists and is a regular file"
    admin_mode=$(stat -c '%a' "$admin_key_file" 2>/dev/null || echo unknown)
    if [ "$admin_mode" = "unknown" ]; then
      warn "could not read the mode of PI_LLM_PROXY_ADMIN_KEY_FILE; the registrar's world-writable refusal is unverified"
    else
      # TEST THE PROPERTY, NOT A SPELLING (D-59). llmproxy_registrar refuses on
      # `mode & 0o002` and on nothing else - 0444 is the normal docker cp result
      # and MUST pass (D-19). Parsing the mode as octal and masking the bit is the
      # same test the registrar performs; a glob over mode strings would be a
      # different test that merely agreed with it for the cases I thought of.
      if [ $((0$admin_mode & 002)) -ne 0 ]; then
        fail "PI_LLM_PROXY_ADMIN_KEY_FILE has mode $admin_mode, which is WORLD-WRITABLE; llmproxy_registrar.read_admin_key_file refuses this at startup"
      else
        pass "PI_LLM_PROXY_ADMIN_KEY_FILE mode $admin_mode is not world-writable, so the registrar will accept it"
      fi
    fi
  fi
fi

# ── 4. the workspace bind source (D-34 / D-29) ───────────────────────────────
# THIS IS THE CHECK THIS SCRIPT EXISTS FOR. A BIND source gets no copy-up, so a
# missing one is created root:root by Docker and uid 1000 cannot write into it.
#
# Overridable ONLY so this check can be watched FAILING against a temp directory.
# Nothing in production sets this; the test asserts the default is used otherwise.
# THE WORKSPACE ROOT TO STAT. In a normal shell run that is the fixed template root.
# A CI job (or a container run with the host mounted at /host) CANNOT see the host
# path at its real location, so it points this at the SAME directory through the
# mount - e.g. /host/var/lib/pi-harness/workspaces. That is not a relaxation of the
# invariant: the pin below is on the REAL path, and the assertion is that the
# directory this variable names has the required ownership and mode.
#
# MEASURED (deploy run 998): deploy.yml prepared /var/lib/pi-harness/workspaces on the
# host as 1000:1000 755, and one second later this script reported it MISSING, because
# the script was running INSIDE the job container where that path does not exist.
ws_root=${PI_HARNESS_WORKSPACE_ROOT_OVERRIDE:-$TEMPLATE_WORKSPACE_ROOT}
# A CONTAINERISED CALLER CANNOT SEE THE HOST FILESYSTEM, and pretending otherwise
# cost two deploy runs (998 and 1000). In both, deploy.yml prepared the directory on
# the HOST and verified it 1000:1000 755 through a helper container, and preflight -
# running INSIDE the job container - reported it missing. There is no path preflight
# can stat from there: the host root is not mounted into the job.
#
# So the caller says so explicitly, and the check is SKIPPED WITH A REASON (D-45)
# rather than reported as a pass. The caller owns the verification instead, and
# deploy.yml does it through `docker run -v /:/host ... stat` before calling this.
if [ -n "${PI_HARNESS_WORKSPACE_CHECKED_BY_CALLER:-}" ]; then
  skip "the workspace bind source was NOT checked here: the caller states it is containerised and has already verified $ws_root on the host ($PI_HARNESS_WORKSPACE_CHECKED_BY_CALLER)"
elif [ ! -e "$ws_root" ]; then
  fail "the workspace bind source $ws_root does not exist. Docker would create it root:root and the gateway (uid 1000) could not create a task directory in it. Pre-create it: install -d -o 1000 -g 1000 -m 0755 $ws_root"
elif [ ! -d "$ws_root" ]; then
  fail "the workspace bind source $ws_root exists but is not a directory"
else
  ws_ids=$(stat -c '%u:%g %a' "$ws_root" 2>/dev/null || echo unknown)
  if [ "$ws_ids" = "1000:1000 755" ]; then
    pass "the workspace bind source exists with the required ownership and mode (1000:1000 755)"
  else
    # NAMES the observed ids. These are ids, not credentials.
    fail "the workspace bind source has ownership/mode $ws_ids, not 1000:1000 755. Fix: chown 1000:1000 $ws_root && chmod 0755 $ws_root"
  fi
fi

# ── 5. the provider-key volume, when a daemon is reachable ───────────────────
# The value lives in a named volume and is never on this host as a file, so this
# is a volume-presence check only. Reported as SKIP when Docker is unavailable
# rather than passed by default.
if [ "$SKIP_DOCKER" -eq 1 ]; then
  skip "the pi-harness-llmkeys volume was not checked (--no-docker)"
elif ! command -v docker >/dev/null 2>&1; then
  skip "the pi-harness-llmkeys volume was not checked (no docker CLI)"
elif docker volume inspect pi-harness-llmkeys >/dev/null 2>&1; then
  pass "the pi-harness-llmkeys volume exists"
else
  # NOT A WARNING, AND THAT IS THE POINT (D-61).
  # Absence here is the EXPECTED state on a host that has never been deployed:
  # the volume is a DEPLOY ARTEFACT, created and populated by deploy.sh, which
  # then verifies the written file 0400 1000:1000 INSIDE it. This script runs
  # BEFORE that step, so absence is the normal INPUT to a correct deploy and can
  # never be evidence of a broken host.
  # While this was a WARN, making strict the default refused every FIRST deploy:
  # measured on a scratch branch, 36 deploy tests failed with
  # `REFUSED: preflight FAILED` on a host where nothing was wrong. A gate that
  # blocks the one path it exists to protect is not a gate.
  # So it is a PASS that NAMES the caller which closes the condition, leaving
  # strict mode no warning of this class to promote.
  pass "the pi-harness-llmkeys volume does not exist yet, which is EXPECTED before a first deploy: deploy.sh creates it and then verifies the provider key 0400 1000:1000 INSIDE it"
fi

# ── 6. production-object inventory: REPORTED, NOT DECIDED ────────────────────
# Reported so an operator sees the truth in the same run, and explicitly NOT
# acted on. deploy.sh owns the refusal; two implementations of one safety
# property would be one more thing to keep in step.
if [ "$SKIP_DOCKER" -eq 0 ] && command -v docker >/dev/null 2>&1; then
  found=""
  for n in pi-harness_internal pi-harness_tasks; do
    if docker network ls --format '{{.Name}}' 2>/dev/null | grep -qx "$n"; then
      found="$found network:$n"
    fi
  done
  for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep '^pi-harness-' || true); do
    found="$found container:$c"
  done
  if [ -n "$found" ]; then
    echo "INFO: production objects already present:$found"
    echo "INFO: this script does not act on that. deploy.sh MUST refuse to continue."
  else
    echo "INFO: no pi-harness network or container exists on this host"
  fi
fi

# ── verdict ──────────────────────────────────────────────────────────────────
if [ "$STRICT" -eq 1 ] && [ "$warnings" -gt 0 ]; then
  echo "preflight FAILED: strict mode (the DEFAULT since D-61) turns $warnings warning(s) into a failure. Classify the WARN above as a FAIL or a PASS; --tolerate-warnings exists only for a hand run"
  exit 1
fi
if [ "$failures" -gt 0 ]; then
  echo "preflight FAILED: $failures check(s) failed, $checks_run passed, $warnings warning(s)"
  exit 1
fi
echo "preflight PASSED: $checks_run checks passed, $warnings warning(s)"
exit 0
