#!/bin/sh
# deploy.sh - bring the pi-harness stack up from a checked-out commit. SECURITY-CRITICAL.
#
# STATUS: Phase D/E, owner-approved 2026-11-10. Dispatched by .gitea/workflows/deploy.yml.
#
# WHAT THIS SCRIPT IS, IN ONE SENTENCE
#   Given a full 40-hex commit SHA that is ALREADY CHECKED OUT here, it builds the
#   four images tagged by that SHA, verifies every production precondition, REFUSES
#   if any production object already exists, brings the stack up, waits for an
#   AUTHENTICATED readiness answer, writes the rollback state file, and only then
#   reports success.
#
# ORDER IS THE SAFETY MODEL, and it is not negotiable:
#   1. validate the SHA (H4)              - before it can become a tag or a path
#   2. verify the checkout MATCHES it      - a deploy of the wrong tree is worse than none
#   3. preflight.sh                        - every host precondition, one implementation (D-61)
#   4. REFUSE if any production object exists  - before creating anything
#   5. build all four images               - a build failure leaves nothing half-started
#   6. compose up + HEALTH-VERIFY          - 200 from /v1/health/ready, not just running
#   7. write the state file                - LAST, and only after health passed
#
# WHY THE REFUSAL IS HERE AND NOT ONLY IN preflight.sh
#   preflight REPORTS the inventory (D-61); the refusal belongs at the moment of
#   creation. Compose's own `name:` values mean `up` would ADOPT a live stack, and a
#   later `down -v` would then destroy its volumes - the run-988/990 leak, which cost
#   production objects on the host. So this refuses on every object kind `down -v`
#   would touch: networks, volumes, containers, and THIS deploy's image tags.
#
# WHAT IT DOES NOT DO
#   * It does NOT pull, push, or reference a digest - there is no registry (D-62, and
#     a recorded SPEC R8 deviation, D-64). It builds on this host.
#   * It does NOT print, read aloud, or place a secret VALUE on a command line. The
#     readiness probe authenticates INSIDE the container from its own environment
#     (the gateway/healthcheck.py reasoning).
#   * It does NOT touch git. The caller checks out; this deploys what is on disk, and
#     VERIFIES it is the SHA it was told.
#   * It does NOT remove the workspace directory. The directory is a same-path host bind
#     whose PRE-EXISTENCE is required, unlike compose-verbatim, which created it and
#     therefore had to remove it.
#
# ARGUMENTS: flags only. The one value (`--sha`) must be 40 hex characters and is
# validated BEFORE it can reach a docker argument, an image tag, or a path (H4).
#
# POSIX sh. Checked with dash and bash. No `local`, no arrays, no [[ ]].
#
# EXIT CODES: 0 = deployed and health-verified. 1 = refused or failed. 2 = usage error.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

STATE_DEFAULT="/var/lib/pi-harness/deploy/state"
WORKSPACE_ROOT="/var/lib/pi-harness/workspaces"
GATEWAY_CONTAINER="pi-harness-gateway-1"

# The image repos ci.yml tags by SHA. ONE variable per service - a space-separated
# table word-splits per FIELD, which shipped a real defect in rollback.sh.
GATEWAY_REPO="pi-harness-gateway"
PROXY_REPO="pi-harness-proxy"
LLM_REPO="pi-harness-llmproxy"
TASK_REPO="pi-harness-task"
SERVICES="gateway proxy llm"
GATEWAY_PUBLISHED="pi-harness-gateway:dev"
PROXY_PUBLISHED="pi-harness-proxy:dev"
LLM_PUBLISHED="pi-llm-proxy:dev"

# The five volumes and two networks compose.yaml declares by NAME. Restated because
# shell cannot import YAML; ci/test_deploy_script.py asserts this list against
# compose.yaml, so a rename has to move BOTH (F-85: two sources of truth must be tied).
VOLUMES="pi-harness-repos pi-harness-db pi-harness-sockets pi-harness-llmkeys pi-harness-proxy-adminkey"
NETWORKS="pi-harness_internal pi-harness_tasks"

HEALTH_TIMEOUT_S=${DEPLOY_HEALTH_TIMEOUT_S:-180}
HEALTH_POLL_S=${DEPLOY_HEALTH_POLL_S:-5}

SHA=""
STATE_FILE="$STATE_DEFAULT"
SKIP_BUILD=0
DRY_RUN=0

usage() {
  cat <<'USAGE'
usage: scripts/deploy.sh --sha <full 40-hex commit SHA> [--state <path>] [--dry-run]

  --sha <sha>    REQUIRED. The full commit SHA already checked out here. Validated as
                 40 hex characters before it becomes an image tag.
  --state <path> where to write the rollback state file
                 (default /var/lib/pi-harness/deploy/state)
  --dry-run      do every check and print the plan; create NOTHING, write NOTHING
  -h, --help     this text

Refuses if any production object already exists, if the checkout is not the given
SHA, or if the stack does not answer an AUTHENTICATED readiness probe.
Prints no secret value. Exit 0 = deployed and health-verified, 1 = refused/failed,
2 = usage error.
USAGE
}

refuse() { echo "REFUSED: $1" >&2; exit 1; }
fail()   { echo "FAILED: $1" >&2; exit 1; }
step()   { echo; echo "== $1 =="; }

while [ $# -gt 0 ]; do
  case "$1" in
    --sha)
      [ $# -ge 2 ] || { echo "deploy: --sha needs a value" >&2; usage >&2; exit 2; }
      SHA=$2; shift 2 ;;
    --state)
      [ $# -ge 2 ] || { echo "deploy: --state needs a value" >&2; usage >&2; exit 2; }
      STATE_FILE=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "deploy: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# ── 1. the SHA, before it can reach an argument, a tag or a path (H4) ────────
[ -n "$SHA" ] || { echo "deploy: --sha is REQUIRED; there is no default" >&2; usage >&2; exit 2; }
SHA=$(printf '%s' "$SHA" | tr 'A-F' 'a-f')
case "$SHA" in
  ''|*[!0-9a-f]*) echo "deploy: --sha is not hexadecimal; refusing to build an image tag from it" >&2; exit 2 ;;
esac
[ ${#SHA} -eq 40 ] || { echo "deploy: --sha is ${#SHA} characters, not 40; a SHORT sha is not a safe identifier (lesson 13)" >&2; exit 2; }

case "$STATE_FILE" in
  /*) : ;;
  *) echo "deploy: --state must be absolute" >&2; exit 2 ;;
esac
case "$STATE_FILE" in
  *..*) echo "deploy: --state must not contain '..'" >&2; exit 2 ;;
esac

echo "=== pi-harness deploy ==="
echo "sha:   $SHA"
echo "repo:  $REPO_ROOT"
[ "$DRY_RUN" -eq 1 ] && echo "MODE:  --dry-run, nothing will be created"

# ── 2. the checkout must BE that SHA ────────────────────────────────────────
step "verify the checkout matches --sha"
[ -f "$REPO_ROOT/compose.yaml" ] || refuse "$REPO_ROOT/compose.yaml is missing; this is not a pi-harness checkout"
command -v git >/dev/null 2>&1 || fail "git is not on PATH, so the checkout cannot be verified against --sha"
head_sha=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)
[ -n "$head_sha" ] || fail "could not read HEAD in $REPO_ROOT"
if [ "$head_sha" != "$SHA" ]; then
  refuse "the checkout is $head_sha but --sha is $SHA. Deploying the wrong tree is worse than not deploying: check out $SHA first"
fi
# A DIRTY TREE is not the commit it claims to be. Ignored paths are allowed (the
# e2e marker is a tracked file, but build outputs and caches are not part of the image).
if [ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  refuse "the working tree has uncommitted changes to TRACKED files, so it is not $SHA. Commit or discard them first"
fi
echo "checkout VERIFIED at $SHA, tracked files clean"

# ── 3. export the environment contract for preflight ───────────
# PREFLIGHT IS REUSED, NOT RESTATED (D-61), so deploy.sh must supply every value
# preflight checks. Four of them are facts THIS script already owns, and demanding
# that the caller export them is the F-133 class: a precondition that cannot hold.
#
# MEASURED before this was added: with only the three values deploy.yml exports,
# preflight FAILED on PI_HARNESS_IMAGE, PI_HARNESS_DOCKER_SOCKET and
# PI_LLM_PROXY_ADMIN_KEY_FILE, and deploy refused before doing anything at all.
#
# A value the caller already set WINS, so an operator can still override any of them.
PI_HARNESS_IMAGE=${PI_HARNESS_IMAGE:-$TASK_REPO:$SHA}
export PI_HARNESS_IMAGE
# The IN-CONTAINER proxy socket path compose.yaml sets. Preflight only checks the
# NAME (F-133) and never stat()s it on the host, so this is safe on any host.
PI_HARNESS_DOCKER_SOCKET=${PI_HARNESS_DOCKER_SOCKET:-/run/pi-harness/docker.sock}
export PI_HARNESS_DOCKER_SOCKET
PI_LLM_PROXY_ADMIN_KEY_FILE=${PI_LLM_PROXY_ADMIN_KEY_FILE:-/run/secrets/proxy_admin_key}
export PI_LLM_PROXY_ADMIN_KEY_FILE
PI_HARNESS_WORKSPACE_ROOT=${PI_HARNESS_WORKSPACE_ROOT:-$WORKSPACE_ROOT}
export PI_HARNESS_WORKSPACE_ROOT

# ── 3. preflight, the ONE implementation (D-61) ─────────────────────────────
step "preflight"
[ -x "$REPO_ROOT/scripts/preflight.sh" ] || refuse "$REPO_ROOT/scripts/preflight.sh is missing or not executable, so no precondition was verified"
if ! "$REPO_ROOT/scripts/preflight.sh" --strict; then
  refuse "preflight FAILED, so NOTHING was created. Fix the FAIL lines above and re-run"
fi

# ── 4. REFUSE if any production object already exists ───────────────────────
step "refuse if any production object exists"
command -v docker >/dev/null 2>&1 || refuse "the docker CLI is not on PATH"

existing=""
for n in $NETWORKS; do
  if docker network ls --format '{{.Name}}' 2>/dev/null | grep -qx "$n"; then
    existing="$existing network:$n"
  fi
done
for v in $VOLUMES; do
  if docker volume ls --format '{{.Name}}' 2>/dev/null | grep -qx "$v"; then
    existing="$existing volume:$v"
  fi
done
for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep '^pi-harness-' || true); do
  existing="$existing container:$c"
 done
# THIS deploy's own tag would be overwritten by a rebuild, so it counts as existing if
# ANY container already references it - STOPPED ones included. A stale tag that nothing
# references at all is replaced safely and is therefore not a refusal.
#
# THIS USED TO SAY `docker ps` (RUNNING ONLY), and that was a guard with a blind spot:
# a STOPPED container of this SHA, or (worse) one of this SHA carrying `managed=true`,
# passed the check and would have been silently adopted by `compose up`. `ps -a` costs
# nothing and closes it. A mutation swapping the two (`ps` -> `ps -a`) went UNCAUGHT by
# all 64 tests, because the fixture returns the same text for both forms - which is the
# precise reason this comment exists rather than a bare edit.
for b in "$GATEWAY_REPO:$SHA" "$PROXY_REPO:$SHA" "$LLM_REPO:$SHA" "$TASK_REPO:$SHA"; do
  if docker ps -a --format '{{.Image}}' 2>/dev/null | grep -qx "$b"; then
    existing="$existing in-use-image:$b"
  fi
done

if [ -n "$existing" ]; then
  echo "::error::REFUSING to deploy: production objects already exist:$existing" >&2
  refuse "production objects already exist:$existing. Deploying would ADOPT them, and a later 'down -v' would destroy their data. Remove them deliberately (scripts/rollback.sh operates on a LIVE stack; this does not), then re-run. INVENTORY ABOVE ONLY - this script will not remove anything for you"
fi
echo "guard PASSED: no pi-harness object exists, so this deploy owns everything it creates"

# ── 5. build all four images, tagged by SHA ────────────────────────────────
step "build the four images at $SHA"
# The task image's build args come from task/pin.txt, the single source of truth (D-17).
pin() { sed -n "s/^$1=//p" "$REPO_ROOT/task/pin.txt"; }
NODE_BASE=$(pin NODE_BASE); PI_VERSION=$(pin PI_VERSION)
PI_TARBALL_URL=$(pin PI_TARBALL_URL); PI_TARBALL_SHA512=$(pin PI_TARBALL_SHA512)
# NO eval: an explicit test per name. `eval "val=\$$v"` would be one injection
# away from arbitrary execution, and the set is fixed anyway (H4).
[ -n "$NODE_BASE" ] || refuse "task/pin.txt is missing NODE_BASE, so the task image cannot be built reproducibly"
[ -n "$PI_VERSION" ] || refuse "task/pin.txt is missing PI_VERSION"
[ -n "$PI_TARBALL_URL" ] || refuse "task/pin.txt is missing PI_TARBALL_URL"
[ -n "$PI_TARBALL_SHA512" ] || refuse "task/pin.txt is missing PI_TARBALL_SHA512"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "would build: $GATEWAY_REPO:$SHA  $PROXY_REPO:$SHA  $LLM_REPO:$SHA  $TASK_REPO:$SHA"
  echo "would retag the compose.yaml names: $GATEWAY_PUBLISHED <- $GATEWAY_REPO:$SHA, $PROXY_PUBLISHED <- $PROXY_REPO:$SHA, $LLM_PUBLISHED <- $LLM_REPO:$SHA"
  echo "would provision the secret volumes from DEPLOY_PROVIDER_KEY / DEPLOY_ADMIN_KEY / DEPLOY_PROXY_ADMIN_KEY (by NAME only)"
  echo "would write state: $STATE_FILE"
  echo "dry run COMPLETE: nothing was created, built, tagged or written"
  exit 0
fi

build_one() {
  name=$1; tag=$2; ctx=$3
  echo "building $tag from $ctx"
  if ! docker build --platform linux/amd64 -f "$REPO_ROOT/$ctx/Dockerfile" -t "$tag" "$REPO_ROOT/$ctx" >"/tmp/build-$name.log" 2>&1; then
    tail -30 "/tmp/build-$name.log" >&2 || true
    fail "the $name image failed to build; nothing was started. Full log: /tmp/build-$name.log"
  fi
}

build_one gateway "$GATEWAY_REPO:$SHA" gateway
build_one proxy "$PROXY_REPO:$SHA" proxy
build_one llm "$LLM_REPO:$SHA" llmproxy

# The task image takes build args from pin.txt (a bare `docker build task/` would use
# the Dockerfile defaults and silently ignore the pins - run 556 proved that).
if ! docker build --platform linux/amd64 -f "$REPO_ROOT/task/Dockerfile" \
      -t "$TASK_REPO:$SHA" \
      --build-arg "NODE_BASE=$NODE_BASE" \
      --build-arg "PI_VERSION=$PI_VERSION" \
      --build-arg "PI_TARBALL_URL=$PI_TARBALL_URL" \
      --build-arg "PI_TARBALL_SHA512=$PI_TARBALL_SHA512" \
      "$REPO_ROOT/task" >/tmp/build-task.log 2>&1; then
  tail -30 /tmp/build-task.log >&2 || true
  fail "the task image failed to build; nothing was started"
fi
echo "four images built at $SHA"

# ── 6. provision the secret VOLUMES, if they are not already populated ─────
# THIS IS SECRET DELIVERY, so it is the most sensitive step in the file (H2/H5).
#
# WHY IT IS NEEDED AT ALL: pi-harness-llmkeys and pi-harness-proxy-adminkey are
# EMPTY on a first deploy, and the llmproxy entrypoint REFUSES to start on empty
# key files, naming the PATH (D-22). Without this step a first deploy cannot work.
#
# VALUES TRAVEL ON STDIN, never argv and never `-e`. A value in argv is visible in
# `ps` and in the container's stored config; stdin is not. Nothing here prints a
# value, and no value is ever written to a log.
#
# 0400 root-owned is not enough on its own: `docker cp`/`cat >` lands the file as
# whatever uid the writer is, and the proxies run as 1000, so each file is chowned
# 1000:1000 explicitly (the run-569 lesson: a root-owned 0400 key that uid 1000
# cannot read looks correct and fails at startup).
step "provision the secret volumes if empty"

# THE ADMIN-KEY JOIN. DEPLOY_ADMIN_KEY is what the LLM proxy VALIDATES against;
# DEPLOY_PROXY_ADMIN_KEY is what the GATEWAY PRESENTS to it. They live in two
# DIFFERENT volumes and two DIFFERENT secrets, so a rotation of one alone produces a
# stack that starts, passes its health check, and then fails at the first task when the
# proxy rejects the gateway's POST /v1/tokens. Neither repo test could catch that: the
# suite used two different sentinels, so it ASSERTED they may differ. Checked here, at
# the one moment both values are in hand, and checked only when BOTH are supplied -
# a re-deploy legitimately supplies neither (provisioning is skipped when the volumes
# are populated, and the join was already established by the deploy that wrote them).
if [ -n "${DEPLOY_ADMIN_KEY:-}" ] && [ -n "${DEPLOY_PROXY_ADMIN_KEY:-}" ]; then
  if [ "$DEPLOY_ADMIN_KEY" != "$DEPLOY_PROXY_ADMIN_KEY" ]; then
    # H2: the values are NEVER printed, and neither is a prefix, a length or a hash -
    # every one of those is a probeable oracle. The message names the two NAMES only.
    fail "DEPLOY_ADMIN_KEY and DEPLOY_PROXY_ADMIN_KEY are DIFFERENT values. They must be the SAME value: the LLM proxy validates with the first and the gateway presents the second, so a mismatch starts healthy and then fails at the first task with the proxy rejecting the token registration. Set both to one value. (Neither value is printed here.)"
  fi
  echo "admin-key join VERIFIED: DEPLOY_ADMIN_KEY and DEPLOY_PROXY_ADMIN_KEY are the same value (compared in-process, neither printed)"
fi

# Has the volume already got a non-empty file at this path? Then leave it alone: a
# re-deploy must not need the secrets again, and must not overwrite a rotated key.
vol_has_file() {
  vol=$1; path=$2; img=$3
  docker run --rm --user 0 -v "$vol:/run/secrets:ro" --entrypoint sh "$img" \
    -c "test -s /run/secrets/$path" >/dev/null 2>&1
}

# write_stdin <volume> <filename> <image> <env-var-name>
# Reads the value from the NAMED env var and pipes it in. H2: the NAME is printed,
# the VALUE never is.
write_stdin() {
  vol=$1; fname=$2; img=$3; var=$4
  # POSIX sh cannot indirect-expand portably, so a fixed case does it explicitly
  # and refuses an unknown name rather than guessing.
  case "$var" in
    DEPLOY_PROVIDER_KEY)      value=${DEPLOY_PROVIDER_KEY:-} ;;
    DEPLOY_ADMIN_KEY)         value=${DEPLOY_ADMIN_KEY:-} ;;
    DEPLOY_PROXY_ADMIN_KEY)   value=${DEPLOY_PROXY_ADMIN_KEY:-} ;;
    *) fail "internal: unknown secret variable name $var" ;;
  esac
  case "$value" in
    '') return 1 ;;
    *[![:print:]]*) fail "$var contains a non-printable character; refusing to write an unusable key file" ;;
  esac
  if [ ${#value} -lt 16 ]; then
    fail "$var is shorter than 16 characters, which no consumer here would accept"
  fi
  printf '%s' "$value" | docker run --rm -i --user 0 -v "$vol:/run/secrets" \
    --entrypoint sh "$img" -c \
    "umask 077; cat > "/run/secrets/$fname"; chown 1000:1000 "/run/secrets/$fname"; chmod 0400 "/run/secrets/$fname"" \
    || fail "could not write $fname into the $vol volume"
  # VERIFY rather than assume: the file must exist, be non-empty, 0400, uid 1000.
  mode=$(docker run --rm --user 0 -v "$vol:/run/secrets:ro" --entrypoint stat "$img" \
    -c '%a %u:%g %s' "/run/secrets/$fname" 2>/dev/null || echo MISSING)
  case "$mode" in
    "400 1000:1000 "*) : ;;
    *) fail "$fname in $vol verified as '$mode', expected '400 1000:1000 <size>'" ;;
  esac
  echo "wrote $fname into $vol (0400 1000:1000), value from $var, not printed"
  unset value
  return 0
}

provisioned=""
if vol_has_file pi-harness-proxy-adminkey proxy_admin_key "$GATEWAY_REPO:$SHA"; then
  echo "pi-harness-proxy-adminkey already holds proxy_admin_key; left untouched"
else
  write_stdin pi-harness-proxy-adminkey proxy_admin_key "$GATEWAY_REPO:$SHA" DEPLOY_PROXY_ADMIN_KEY \
    || refuse "pi-harness-proxy-adminkey is EMPTY and DEPLOY_PROXY_ADMIN_KEY is not set. A first deploy must supply it; the gateway cannot register per-task tokens without it (H3 keeps it in its own volume, apart from the provider key)"
  provisioned="$provisioned proxy_adminkey"
fi

if vol_has_file pi-harness-llmkeys provider_key "$LLM_REPO:$SHA"; then
  echo "pi-harness-llmkeys already holds provider_key; left untouched"
else
  write_stdin pi-harness-llmkeys provider_key "$LLM_REPO:$SHA" DEPLOY_PROVIDER_KEY \
    || refuse "pi-harness-llmkeys is EMPTY and DEPLOY_PROVIDER_KEY is not set. The LLM proxy refuses to start without a provider key (D-22)"
  provisioned="$provisioned provider_key"
fi

if vol_has_file pi-harness-llmkeys admin_key "$LLM_REPO:$SHA"; then
  echo "pi-harness-llmkeys already holds admin_key; left untouched"
else
  write_stdin pi-harness-llmkeys admin_key "$LLM_REPO:$SHA" DEPLOY_ADMIN_KEY \
    || refuse "pi-harness-llmkeys is EMPTY and DEPLOY_ADMIN_KEY is not set. The proxy's admin routes refuse to start without it"
  provisioned="$provisioned admin_key"
fi

if [ -n "$provisioned" ]; then
  echo "secret volumes provisioned from CI secrets:$provisioned (no value was printed or placed on a command line)"
fi

# ── 7. point the compose names at this SHA, up, and HEALTH-VERIFY ───────────
step "compose up and health-verify"
PI_HARNESS_IMAGE="$TASK_REPO:$SHA"
export PI_HARNESS_IMAGE
# compose.yaml names fixed :dev tags. Retag them, so what runs is provably the SHA.
docker tag "$GATEWAY_REPO:$SHA" "$GATEWAY_PUBLISHED"
docker tag "$PROXY_REPO:$SHA" "$PROXY_PUBLISHED"
docker tag "$LLM_REPO:$SHA" "$LLM_PUBLISHED"
echo "retagged the compose.yaml names at $SHA"

# --no-build: everything is built and tagged above, so compose must not build again.
if ! docker compose -f "$REPO_ROOT/compose.yaml" up -d --no-build; then
  fail "docker compose up FAILED. The stack may be PARTIALLY started; run scripts/preflight.sh and inspect. No state file was written, so rollback has no record of this attempt"
fi
echo "compose up exited 0"

# HEALTH IS AUTHENTICATED, and it is the only authoritative test that the gateway can
# actually reach the daemon THROUGH the proxy socket. A running container is not enough:
# app.py answers 200 from /v1/health/ready only when it would ACCEPT A TASK.
attempt=0
if [ "$HEALTH_POLL_S" -gt 0 ]; then
  max_attempts=$(( HEALTH_TIMEOUT_S / HEALTH_POLL_S + 1 ))
else
  max_attempts=1
fi
[ "$max_attempts" -lt 1 ] && max_attempts=1
hs=unknown
while [ "$attempt" -lt "$max_attempts" ]; do
  attempt=$((attempt + 1))
  waited=$(( (attempt - 1) * HEALTH_POLL_S ))
  hs=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$GATEWAY_CONTAINER" 2>/dev/null || echo unknown)
  case "$hs" in
    healthy)
      if docker exec "$GATEWAY_CONTAINER" python3 -c 'import os,urllib.request as u; req=u.Request("http://127.0.0.1:8095/v1/health/ready", headers={"X-API-Key": os.environ["PI_HARNESS_API_KEY"]}); print("ready", u.urlopen(req, timeout=10).status)'; then
        echo "health VERIFIED after ${waited}s: the gateway would accept a task"
        ready=1
        break
      fi
      fail "the container is healthy but /v1/health/ready did not answer, so it would NOT accept a task. No state file was written" ;;
    unhealthy)
      echo "--- gateway logs (tail) ---" >&2
      docker logs --tail 40 "$GATEWAY_CONTAINER" 2>&1 || true
      fail "the gateway reported UNHEALTHY at ${waited}s. A container that reports unhealthy is a FAILED deploy, not a slow one. No state file was written" ;;
  esac
  [ "$attempt" -lt "$max_attempts" ] && sleep "$HEALTH_POLL_S" || true
done

if [ "${ready:-0}" -ne 1 ]; then
  echo "--- gateway logs (tail) ---" >&2
  docker logs --tail 40 "$GATEWAY_CONTAINER" 2>&1 >&2 || true
  echo "--- pi-llm-proxy logs (tail) ---" >&2
  docker logs --tail 20 pi-harness-pi-llm-proxy-1 2>&1 >&2 || true
  fail "the gateway did not become READY within ${HEALTH_TIMEOUT_S}s (last health: $hs). The stack may be up but non-functional. No state file was written, so rollback will refuse rather than guess"
fi

# ── 8. write the rollback state file - LAST, only after health passed ───────
step "record the deploy for rollback"
# F-138: THIS PATH IS A **HOST** PATH, AND `mkdir` HERE IS NOT THE HOST.
#
# The previous version did `mkdir -p` plus a redirected write in its OWN filesystem,
# read the file back, and printed `state recorded:`. Every step was true and the
# record was still ON THE JOB CONTAINER, which is destroyed when the job ends - so
# `scripts/rollback.sh` refused for a state that had just been "written". It checked
# the WRITE, never the LOCATION. Same class as F-133/134/135 and F-137: assert the
# JOIN, and reach a host path through a host mount in BOTH directions.
#
# The write is therefore done by a helper container that mounts ONE specific host
# directory - never `-v /:/host`, which hands a container the whole host filesystem
# and is exactly what D-66 refused. Two mounts, both narrow:
#   * `$parent_dir` (the directory ABOVE the state dir) on the host, so `mkdir -p`
#     works whether or not the deploy dir exists yet;
#   * a scratch docker volume, so the record is built and then RENAMED into place.
#     The rename is within ONE mount, so it is atomic and cannot tear.
#
# The image is the gateway image THIS deploy just built, so this adds no registry
# dependency and cannot fail on a pull.
HOST_STATE_IMAGE="${GATEWAY_REPO}:${SHA}"
DEPLOY_STAGING_VOL="pi-harness-deploy-staging"

state_dir=$(dirname -- "$STATE_FILE")
parent_dir=$(dirname -- "$state_dir")
state_base=$(basename -- "$STATE_FILE")

# ONE helper invocation runs the whole read/decide/write/verify sequence, so the
# "previous" value is read from the SAME view of the host that it is written back
# to. Reading it here in the job shell would repeat the very bug being fixed.
docker volume create "$DEPLOY_STAGING_VOL" >/dev/null 2>&1   || fail "could not create the staging volume, so the deploy could not be recorded"

cleanup_staging() {
  docker volume rm "$DEPLOY_STAGING_VOL" >/dev/null 2>&1 || true
}
trap cleanup_staging EXIT HUP INT TERM

# THE WHOLE RECORD OPERATION RUNS IN ONE HELPER, MOUNTING ONE HOST DIRECTORY.
#
# PREVIOUS comes from what was deployed BEFORE this run, read from the HOST copy.
# On a FIRST deploy there is nothing and 'none' is the honest value: rollback.sh
# refuses to roll back to it. The value is validated as a 40-hex sha here so a
# corrupted record can never become a rollback target.
#
# The record carries NO secret: a commit sha, a timestamp, and FORMAT=1.
record_script=$(cat <<'RECORD_EOF'
set -eu
want_sha=$1
state_dir=$2
state_base=$3
stage=/staging

previously=none
if [ -f "$state_dir/$state_base" ] && [ ! -L "$state_dir/$state_base" ]; then
  prior=$(sed -n 's/^DEPLOYED_SHA=//p' "$state_dir/$state_base" 2>/dev/null || true)
  case "$prior" in
    ''|*[!0-9a-f]*) : ;;
    *) [ ${#prior} -eq 40 ] && previously=$prior ;;
  esac
fi

umask 022
mkdir -p "$state_dir"
chmod 0755 "$state_dir"
{
  echo "FORMAT=1"
  echo "DEPLOYED_SHA=$want_sha"
  echo "PREVIOUS_SHA=$previously"
  echo "UPDATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$stage/.state.$$"
chmod 0644 "$stage/.state.$$"
mv -f "$stage/.state.$$" "$state_dir/$state_base"
chmod 0644 "$state_dir/$state_base"

# READ IT BACK THROUGH THE HOST PATH ONLY. The staged file is already gone, so a
# success here cannot be satisfied by the staging copy.
got_fmt=$(sed -n 's/^FORMAT=//p' "$state_dir/$state_base" 2>/dev/null || true)
got_sha=$(sed -n 's/^DEPLOYED_SHA=//p' "$state_dir/$state_base" 2>/dev/null || true)
got_prev=$(sed -n 's/^PREVIOUS_SHA=//p' "$state_dir/$state_base" 2>/dev/null || true)
if [ "$got_fmt" != "1" ] || [ "$got_sha" != "$want_sha" ] || [ "$got_prev" != "$previously" ]; then
  echo "MISMATCH FORMAT=$got_fmt DEPLOYED_SHA=$got_sha PREVIOUS_SHA=$got_prev wanted 1/$want_sha/$previously" >&2
  exit 3
fi
echo "$previously"
RECORD_EOF
)

recorded_prev=$(docker run --rm --user 0     -v "$DEPLOY_STAGING_VOL:/staging"     -v "$parent_dir:$parent_dir"     --entrypoint sh "$HOST_STATE_IMAGE"     -c "$record_script" record "$SHA" "$state_dir" "$state_base")   || fail "could not write and verify the rollback record at $STATE_FILE ON THE HOST. The stack is UP but unrecorded, so rollback will REFUSE rather than guess"

previously=$recorded_prev

# 3. AN INDEPENDENT READ-BACK. The verification inside the writer cannot see a
#    helper that reported success without writing: measured, not hypothesised -
#    the FAKE_RECORD_DROP mutation did exactly that and the deploy still exited 0.
#    This second invocation mounts ONLY the host directory, read-only, and NEVER
#    the staging volume, so it can only observe a file that reached the host.
readback=$(docker run --rm --user 0     -v "$parent_dir:$parent_dir:ro"     --entrypoint sh "$HOST_STATE_IMAGE"     -c 'set -eu; f=$1; fmt=$(sed -n "s/^FORMAT=//p" "$f" 2>/dev/null || true); sha=$(sed -n "s/^DEPLOYED_SHA=//p" "$f" 2>/dev/null || true); prev=$(sed -n "s/^PREVIOUS_SHA=//p" "$f" 2>/dev/null || true); printf "%s %s %s" "$fmt" "$sha" "$prev"' readback "$state_dir/$state_base")   || fail "could not read the rollback record back FROM THE HOST at $STATE_FILE. The stack is UP but unrecorded, so rollback will REFUSE rather than guess"

rb_fmt=$(printf '%s' "$readback" | cut -d' ' -f1)
rb_sha=$(printf '%s' "$readback" | cut -d' ' -f2)
rb_prev=$(printf '%s' "$readback" | cut -d' ' -f3)
if [ "$rb_fmt" != "1" ] || [ "$rb_sha" != "$SHA" ] || [ "$rb_prev" != "$previously" ]; then
  fail "the rollback record read back FROM THE HOST as 'FORMAT=$rb_fmt DEPLOYED_SHA=$rb_sha PREVIOUS_SHA=$rb_prev', wanted '1 $SHA $previously'. The stack is UP but unrecorded, so rollback will REFUSE rather than guess"
fi

trap - EXIT HUP INT TERM
cleanup_staging
echo "state recorded ON THE HOST at $STATE_FILE: DEPLOYED_SHA=$SHA PREVIOUS_SHA=$previously"
echo "deploy COMPLETE: $SHA is up and health-verified"
exit 0
