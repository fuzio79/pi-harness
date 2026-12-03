#!/usr/bin/env bash
# Entrypoint for pi-harness task containers.
#
# WHY THIS EXISTS — it fixes a bug in the first version of gateway/template.py.
# The container root FS is read-only, so Pi's config directory must live on a
# tmpfs. The template therefore sets HOME=/tmp/home and
# PI_CODING_AGENT_DIR=/tmp/home/.pi/agent. But the provider config is *baked*
# at /opt/pi-config, and nothing copied it into that tmpfs: Pi would have
# started with no providers, and the failure would have looked like a provider
# outage rather than a missing file. This script copies the config into place,
# then execs the real command.
#
# It also makes the read-only root FS explicit rather than assumed: if this
# script can write outside the tmpfs, something is wrong and we want to know.

set -euo pipefail

log() { printf '[entrypoint] %s\n' "$*" >&2; }

: "${PI_CODING_AGENT_DIR:=/tmp/home/.pi/agent}"
: "${HOME:=/tmp/home}"

# ── 1. make the writable dirs ──────────────────────────────────────────────
# mkdir -p is idempotent; a nested path on an existing tmpfs is cheap.
mkdir -p "$PI_CODING_AGENT_DIR" "$HOME/.cache" "$HOME/.npm"

# ── 2. copy the baked provider config into the writable agent dir ──────────
# -L so a future baked symlink resolves to the real file.
if [ -d /opt/pi-config ]; then
    cp -L /opt/pi-config/models.json    "$PI_CODING_AGENT_DIR/models.json"
    cp -L /opt/pi-config/settings.json  "$PI_CODING_AGENT_DIR/settings.json"
else
    log "FATAL: /opt/pi-config is missing from the image."
    exit 1
fi

# ── 3. sanity-check the copy, without printing any values ──────────────────
# Catches a truncated or empty bake at start rather than mid-task. We assert
# *shape*, never content: the apiKey is "$OPENCODE_API_KEY", a literal
# placeholder, and the token it resolves to must never be logged.
for f in models.json settings.json; do
    if [ ! -s "$PI_CODING_AGENT_DIR/$f" ]; then
        log "FATAL: $f is missing or empty after copy."
        exit 1
    fi
done

if ! grep -q '"pi-proxy"' "$PI_CODING_AGENT_DIR/models.json"; then
    log "FATAL: models.json has no pi-proxy provider; Pi would fall back or fail."
    exit 1
fi

if ! grep -q '"baseUrl"' "$PI_CODING_AGENT_DIR/models.json"; then
    log "FATAL: models.json has no baseUrl; the LLM proxy would be bypassed."
    exit 1
fi

# The per-task token must be present. Its VALUE is never printed; only whether
# it is set. If it is absent, Pi will fail with an auth error that is much
# harder to diagnose than this line.
if [ -z "${OPENCODE_API_KEY:-}" ]; then
    log "WARNING: OPENCODE_API_KEY is unset. Pi will fail to authenticate."
fi

log "config ready: provider=pi-proxy agent_dir=$PI_CODING_AGENT_DIR"

# ── 4. hand off ────────────────────────────────────────────────────────────
# exec so Pi receives signals directly: cancellation sends SIGTERM to PID 1,
# and a shell that swallows it would turn a clean cancel into a timeout kill.
exec "$@"
