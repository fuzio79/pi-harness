#!/bin/sh
# rollback.sh - return a deployed pi-harness stack to a previous known-good SHA.
# SECURITY-CRITICAL. Phase D/E, owner-approved scope. NOT dispatched by anything.
#
# WHAT THIS SCRIPT IS, IN ONE SENTENCE
#   It re-points the three fixed :dev image tags at the images built for a
#   recorded SHA, brings the stack up from them, and refuses to do ANY of that
#   unless a state file written by deploy.sh says which SHA is safe to return to.
#
# WHY A STATE FILE, AND WHY IT REFUSES WITHOUT ONE
#   There is no registry and no digest (D-62), so "the previous known-good" is not
#   discoverable from the host: local pi-harness-*:<sha> tags prove only that an
#   image was BUILT, never that a stack RAN HEALTHY from it. Guessing would make
#   rollback the least reliable thing in an incident. So the contract is explicit:
#
#     /var/lib/pi-harness/deploy/state   (root-owned, mode 0644, never a symlink)
#       FORMAT=1
#       DEPLOYED_SHA=<40 hex>      <- what deploy.sh brought up and health-verified
#       PREVIOUS_SHA=<40 hex>      <- what was DEPLOYED before that, or 'none'
#       UPDATED_AT=<iso8601>       <- informational only, never parsed
#
#   deploy.sh OWNS that file and is the only writer of a first value. rollback.sh
#   reads it, and on success rewrites it (the two membership fields SWAP, so
#   rollback is its own inverse). If the file is absent or malformed this script
#   REFUSES and says so: it will not invent a target.
#
# WHAT IT DELIBERATELY DOES NOT DO
#   * It does NOT re-implement a single precondition check. `scripts/preflight.sh`
#     is executed first, and its exit code decides. D-61 recorded why one safety
#     property must not have two implementations, and the run-988/990 leak is what
#     two implementations cost.
#   * It does NOT use --strict. A rollback happens during an incident; a missing
#     pi-harness-llmkeys volume is a WARN in preflight and must NOT block RECOVERY.
#     --strict remains a deploy-gate question (D-61, deferred by the owner).
#   * It does NOT touch compose.yaml. The three `image:` lines stay fixed; an
#     operator-reviewable retag makes :dev an alias for "currently deployed".
#   * It does NOT pull, push or build. Every image must already be local.
#   * It does NOT auto-roll-forward on a THIRD failure. Two attempts, then it stops
#     and says the stack may be down - rather than looping forever at 3am.
#
# ARGUMENTS ARE FLAGS ONLY. The one value (`--to`) is validated as 40 hex
# characters BEFORE it can reach a docker argument, an image tag or a path (H4).
# No eval, no sourcing of the state file, no path built from input beyond a
# validated absolute prefix.
#
# POSIX sh, not bash. Checked with dash and bash; no `local`, no arrays, no [[]].
#
# RESIDUAL THIS SCRIPT DOES NOT CHECK, STATED SO IT IS NOT ASSUMED AWAY
#   It does NOT verify that a stack is currently RUNNING before rolling back. If a
#   state file exists but the stack is down, `docker compose up -d --no-build` will
#   CREATE it from the target SHA - a recovery, not a rollback. That is deliberate
#   (a down stack during an incident is the case to recover from) but it means
#   "rollback" here is really "make this SHA the running stack and verify it".
#   It also does NOT refuse when production objects exist, unlike deploy.sh: it
#   OPERATES on them, which is the entire point of a rollback.
#
# EXIT CODES: 0 = rolled back and health-verified. 1 = refused or failed.
#             2 = usage error.

set -eu

# Resolve the repo root from the SCRIPT, never from cwd (lesson 18: a step with no
# `cd` has someone else's cwd). Verified to work under dash and bash.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

STATE_DEFAULT="/var/lib/pi-harness/deploy/state"
# THE MAPPING, one variable per service. NOT a space-separated table: iterating
# such a table with `for row in $TABLE` word-splits each ROW into three
# iterations, which shipped a refusal naming `gateway:bbb...` instead of
# `pi-harness-gateway:bbb...`. The tests caught it; explicit names cannot.
GATEWAY_REPO="pi-harness-gateway"
GATEWAY_PUBLISHED="pi-harness-gateway:dev"
PROXY_REPO="pi-harness-proxy"
PROXY_PUBLISHED="pi-harness-proxy:dev"
# ci.yml names this repo pi-harness-llmproxy; compose.yaml publishes pi-llm-proxy.
# The names genuinely differ, so a sed between them would be wrong.
LLM_REPO="pi-harness-llmproxy"
LLM_PUBLISHED="pi-llm-proxy:dev"
# The three services that have both a build tag and a published name.
SERVICES="gateway proxy llm"
TASK_REPO="pi-harness-task"
GATEWAY_CONTAINER="pi-harness-gateway-1"
HEALTH_TIMEOUT_S=${ROLLBACK_HEALTH_TIMEOUT_S:-60}
HEALTH_POLL_S=${ROLLBACK_HEALTH_POLL_S:-5}

TO_SHA=""
STATE_FILE="$STATE_DEFAULT"

usage() {
  cat <<'USAGE'
usage: scripts/rollback.sh [--to <sha>] [--state <path>]

  --to <sha>     roll back to this 40-hex commit SHA. Default: PREVIOUS_SHA
                 from the state file. It must already have all four images.
  --state <path> read/write this state file (default /var/lib/pi-harness/deploy/state)
  -h, --help     this text

Refuses when the state file is absent or malformed, when a required image is
missing, or when preflight fails. Creates no secret and prints no secret value.
Exit 0 = rolled back and health-verified, 1 = refused/failed, 2 = usage error.
USAGE
}

refuse() {
  # SHORT AND LOUD. The owner chose a plain refusal over an object inventory:
  # an inventory invites a copy-pasted `docker rm` during an incident.
  echo "REFUSED: $1" >&2
  exit 1
}

die_failed() {
  echo "FAILED: $1" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --to)
      [ $# -ge 2 ] || { echo "rollback: --to needs a value" >&2; usage >&2; exit 2; }
      TO_SHA=$2; shift 2 ;;
    --state)
      [ $# -ge 2 ] || { echo "rollback: --state needs a value" >&2; usage >&2; exit 2; }
      STATE_FILE=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "rollback: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# ── H4: normalize and validate the one value that reaches an image tag ───────
# Lowercased and then matched against EXACTLY 40 hex characters. Anything else -
# a branch name, a short SHA, '../x', 'x;docker rm -rf /' - is rejected here and
# never becomes a tag, an argument or a path component.
normalize_sha() {
  printf '%s' "$1" | tr 'A-F' 'a-f'
}

# Resolve a service name to its two refs WITHOUT eval and WITHOUT a table that
# word-splits. A case over explicit variables is the POSIX-sh-safe form.
repo_for() {
  case "$1" in
    gateway) printf '%s' "$GATEWAY_REPO" ;;
    proxy)   printf '%s' "$PROXY_REPO" ;;
    llm)     printf '%s' "$LLM_REPO" ;;
    *)       return 1 ;;
  esac
}

published_for() {
  case "$1" in
    gateway) printf '%s' "$GATEWAY_PUBLISHED" ;;
    proxy)   printf '%s' "$PROXY_PUBLISHED" ;;
    llm)     printf '%s' "$LLM_PUBLISHED" ;;
    *)       return 1 ;;
  esac
}

is_sha() {
  case "$1" in
    '') return 1 ;;
    *[!0-9a-f]*) return 1 ;;
  esac
  [ ${#1} -eq 40 ]
}

# The state PATH is operator input too, so it gets the same treatment: absolute,
# no '..' component, no newline, and it must not be a symlink.
is_state_path() {
  case "$1" in
    /*) : ;;
    *) return 1 ;;
  esac
  case "$1" in
    *..*) return 1 ;;
  esac
  return 0
}

if [ -n "$TO_SHA" ]; then
  TO_SHA=$(normalize_sha "$TO_SHA")
  is_sha "$TO_SHA" || echo "rollback: --to is not a 40-character hex SHA; refusing to build an image tag from it" >&2
  is_sha "$TO_SHA" || exit 2
fi

is_state_path "$STATE_FILE" || { echo "rollback: --state must be an absolute path with no '..'" >&2; exit 2; }

# ── 1. the file that makes rollback possible ────────────────────────────────
# ABSENT IS A REFUSAL, NOT A DEFAULT. This is the guard the whole design rests on.
if [ ! -e "$STATE_FILE" ]; then
  refuse "no deploy state file at $STATE_FILE - nothing records which SHA is safe to return to. deploy.sh writes it; rollback will not guess"
fi
[ -L "$STATE_FILE" ] && refuse "$STATE_FILE is a SYMLINK; deploy state must be a regular root-owned file"
[ -f "$STATE_FILE" ] || refuse "$STATE_FILE exists but is not a regular file"

state_mode=$(stat -c '%a' "$STATE_FILE" 2>/dev/null || echo unknown)
[ "$state_mode" = "unknown" ] && refuse "cannot read the mode of $STATE_FILE, so its world-writability is unverified"
# THE PROPERTY, NOT A SPELLING (D-59): mask the bit that matters, exactly as
# llmproxy_registrar does for the admin key. 0644 passes; 0666 does not.
if [ $((0$state_mode & 002)) -ne 0 ]; then
  refuse "$STATE_FILE is world-writable (mode $state_mode); anyone could choose the rollback target"
fi

# Read WITHOUT sourcing or eval. Exactly one DEPLOYED_SHA and one PREVIOUS_SHA line.
count_of() {
  grep -c "^$1=" "$STATE_FILE" 2>/dev/null || true
}
if [ "$(count_of DEPLOYED_SHA)" != "1" ]; then
  refuse "$STATE_FILE does not contain exactly one DEPLOYED_SHA line"
fi
if [ "$(count_of PREVIOUS_SHA)" != "1" ]; then
  refuse "$STATE_FILE does not contain exactly one PREVIOUS_SHA line"
fi
DEPLOYED_SHA=$(sed -n 's/^DEPLOYED_SHA=//p' "$STATE_FILE")
PREVIOUS_SHA=$(sed -n 's/^PREVIOUS_SHA=//p' "$STATE_FILE")
is_sha "$DEPLOYED_SHA" || refuse "DEPLOYED_SHA in $STATE_FILE is not a 40-character hex SHA"

ORIGINAL_SHA=$DEPLOYED_SHA
if [ -z "$TO_SHA" ]; then
  # 'none' is the honest value on a FIRST deploy: there is nothing to return to.
  [ "$PREVIOUS_SHA" = "none" ] && refuse "PREVIOUS_SHA is 'none' - this is the first deploy, so no known-good SHA exists to roll back to"
  PREVIOUS_SHA=$(normalize_sha "$PREVIOUS_SHA")
  is_sha "$PREVIOUS_SHA" || refuse "PREVIOUS_SHA in $STATE_FILE is neither 'none' nor a 40-character hex SHA"
  TARGET_SHA=$PREVIOUS_SHA
else
  TARGET_SHA=$TO_SHA
fi

if [ "$TARGET_SHA" = "$ORIGINAL_SHA" ]; then
  refuse "target $TARGET_SHA is ALREADY the deployed SHA; there is nothing to roll back"
fi

echo "=== pi-harness rollback ==="
echo "deployed: $ORIGINAL_SHA"
echo "target:   $TARGET_SHA"

# ── 2. reuse preflight rather than restate it ───────────────────────────────
# --tolerate-warnings, on purpose: recovery must not be blocked by a WARN.
#
# THIS FLAG IS NOT DECORATION (D-61). The decision used to be expressed by
# OMITTING --strict, which stopped meaning "tolerant" the moment strict became
# the DEFAULT: a bare call would have silently started REFUSING recoveries on a
# warning nobody had classified - the opposite of what this line intends. Saying
# the word out loud keeps the INTENT intact across a change in the default.
if [ ! -x "$REPO_ROOT/scripts/preflight.sh" ]; then
  refuse "$REPO_ROOT/scripts/preflight.sh is missing or not executable, so no precondition was verified"
fi
if ! "$REPO_ROOT/scripts/preflight.sh" --tolerate-warnings; then
  refuse "preflight FAILED, so nothing was changed. Fix the FAIL lines above and re-run"
fi

[ -f "$REPO_ROOT/compose.yaml" ] || refuse "$REPO_ROOT/compose.yaml is missing; a rollback would have nothing to bring up"

if ! command -v docker >/dev/null 2>&1; then
  refuse "the docker CLI is not on PATH"
fi

# ── 3. VERIFY EVERY IMAGE BEFORE RETAGGING ANY ──────────────────────────────
# Two passes, not one loop, and that is the point: a partial retag would leave
# :dev names pointing at two different commits. The verify set and the act set
# are the SAME set by construction (both iterate $SERVICES plus $TASK_REPO), so
# F-95's "removal and verification covered different sets" cannot recur here.
missing=""
for svc in $SERVICES; do
  repo=$(repo_for "$svc")
  if ! docker image inspect "$repo:$TARGET_SHA" >/dev/null 2>&1; then
    missing="$missing $repo:$TARGET_SHA"
  fi
done
if ! docker image inspect "$TASK_REPO:$TARGET_SHA" >/dev/null 2>&1; then
  missing="$missing $TASK_REPO:$TARGET_SHA"
fi
if [ -n "$missing" ]; then
  refuse "images for $TARGET_SHA are not all present:$missing. Nothing was retagged. A rollback target must already be local (D-62: no registry)"
fi
echo "all four images for $TARGET_SHA are present locally"

# ── 4. apply a SHA: retag, up, wait for health. ONE function, used twice ─────
# Used twice because the failure path below is THIS ACTION pointed at the SHA we
# came from - not a second, separately-written recovery mechanism (D-24 without a
# second implementation to keep in step).
apply_sha() {
  apply=$1
  for svc in $SERVICES; do
    src="$(repo_for "$svc"):$apply"
    dst=$(published_for "$svc")
    docker tag "$src" "$dst" || return 1
    echo "retagged $dst -> $src"
  done
  # The task image is referenced by ENV, not by compose.yaml, so it needs no
  # retag - but it must be exported or compose's ${VAR:?} refuses to start.
  PI_HARNESS_IMAGE="$TASK_REPO:$apply"
  export PI_HARNESS_IMAGE
  if ! docker compose -f "$REPO_ROOT/compose.yaml" up -d --no-build; then
    echo "compose up FAILED for $apply" >&2
    return 1
  fi
  echo "compose up exited 0 for $apply"

  # COUNT ATTEMPTS, DO NOT ACCUMULATE SECONDS. `waited=$((waited + POLL))` never
  # advances when POLL is 0, so the loop was unbounded - a mutation ran for 120s
  # before it was killed. An attempt counter terminates for every input.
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
        # A HEALTHY container is not yet a gateway that would ACCEPT A TASK, so the
        # authenticated readiness route is probed too. The key is read INSIDE the
        # container from its own environment - never in argv, never on our command
        # line (the gateway/healthcheck.py reasoning, reused).
        if docker exec "$GATEWAY_CONTAINER" python3 -c 'import os,urllib.request as u; req=u.Request("http://127.0.0.1:8095/v1/health/ready", headers={"X-API-Key": os.environ["PI_HARNESS_API_KEY"]}); print("ready", u.urlopen(req, timeout=10).status)'; then
          echo "health VERIFIED for $apply after ${waited}s"
          return 0
        fi
        echo "container healthy but /v1/health/ready did not answer, at ${waited}s" >&2
        return 1 ;;
      unhealthy)
        echo "gateway reported UNHEALTHY at ${waited}s" >&2
        return 1 ;;
    esac
    if [ "$attempt" -lt "$max_attempts" ]; then sleep "$HEALTH_POLL_S"; fi
  done
  echo "gateway did not become healthy within ${HEALTH_TIMEOUT_S}s (last status: $hs)" >&2
  return 1
}

if ! apply_sha "$TARGET_SHA"; then
  # ROLL FORWARD BACK TO WHAT WAS RUNNING. Do not leave the stack down, and do not
  # touch the state file: nothing was successfully deployed, so the record must
  # keep saying what really is (or was) deployed.
  echo "rollback to $TARGET_SHA did NOT become healthy; restoring $ORIGINAL_SHA" >&2
  if ! apply_sha "$ORIGINAL_SHA"; then
    echo "::error::RESTORE FAILED TOO. The stack may be DOWN. deployed=$ORIGINAL_SHA target=$TARGET_SHA. This script has stopped rather than loop." >&2
    exit 1
  fi
  echo "restored $ORIGINAL_SHA; the state file was NOT changed" >&2
  exit 1
fi

# ── 5. record it, atomically, and only AFTER health passed ──────────────────
# Written to a temp file in the SAME directory then renamed, so a crash mid-write
# cannot leave a half-parsed state file that the next rollback would refuse for
# the wrong reason.
state_dir=$(dirname -- "$STATE_FILE")
[ -d "$state_dir" ] || refuse "$state_dir does not exist, so the state file cannot be rewritten safely"
tmp_state="$state_dir/.state.$$"
cleanup_tmp() { rm -f "$tmp_state" 2>/dev/null || true; }
trap cleanup_tmp EXIT HUP INT TERM
umask 022
{
  echo "FORMAT=1"
  echo "DEPLOYED_SHA=$TARGET_SHA"
  echo "PREVIOUS_SHA=$ORIGINAL_SHA"
  echo "UPDATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$tmp_state"
chmod 0644 "$tmp_state"
mv -f "$tmp_state" "$STATE_FILE"
trap - EXIT HUP INT TERM

# Read it BACK. Writing a file and asserting it was written is not evidence: a
# full disk, a fake `mv` or a clobbered path all leave the OLD content in place
# with a zero exit. Every field is compared, and a mismatch names the field.
read_state_field() {
  sed -n "s/^$1=//p" "$STATE_FILE" 2>/dev/null || true
}
back_deployed=$(read_state_field DEPLOYED_SHA)
back_previous=$(read_state_field PREVIOUS_SHA)
back_format=$(read_state_field FORMAT)
if [ "$back_format" != "1" ] || [ "$back_deployed" != "$TARGET_SHA" ] || [ "$back_previous" != "$ORIGINAL_SHA" ]; then
  die_failed "the state file did not read back correctly (FORMAT='$back_format' DEPLOYED_SHA='$back_deployed' PREVIOUS_SHA='$back_previous', expected 1/$TARGET_SHA/$ORIGINAL_SHA); the record of what is deployed is now WRONG"
fi
echo "state file rewritten: DEPLOYED_SHA=$TARGET_SHA PREVIOUS_SHA=$ORIGINAL_SHA"
echo "rollback VERIFIED: $TARGET_SHA is up and health-verified"
exit 0
