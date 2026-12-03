# syntax=docker/dockerfile:1
#
# Task image for pi-harness. SECURITY-CRITICAL — needs review by a human or a
# different model.
#
# Design constraints this image satisfies:
#   1. Pi is pinned to an exact version AND an exact tarball with an integrity
#      check. The existing sandbox image does `npm install -g <name>`, which
#      resolves `latest` and silently changes the agent on every rebuild
#      (finding F-09). Here a version bump is a one-line diff in pin.txt and a
#      build failure if the installed version disagrees.
#   2. It contains NO credentials of any kind. The only secret it ever sees is a
#      per-task proxy token injected at container-create time.
#   3. It runs as a non-root user. The gateway template also asserts this, so a
#      mistake here fails the task rather than silently running as root.
#   4. It installs no extensions, MCP servers, skills or prompt templates. The
#      template passes --no-* flags as well; this image simply has nothing for
#      them to find, which is the cheaper half of the same control.

# pinned 2026-11-05: library/node 26.9.0-bookworm-slim, amd64 child.
# The exact patch tag is used rather than the 26-bookworm-slim alias because the
# alias does NOT currently resolve to this patch digest (checked: alias
# sha256:add5c17c... vs 26.9.0 sha256:582460f6...), so naming the patch is the
# only form that can be verified against a tag. Index: sha256:582460f6...;
# amd64 ONLY (D-32): no arm64 child is recorded, because nothing here builds
# or runs one. See DECISIONS D-31/D-32.
ARG NODE_BASE=node:26.9.0-bookworm-slim@sha256:1778ed6290208f56fdb5203b01d7975d0a16cc1549d806c2e44cb99bc96aa377
FROM ${NODE_BASE}

# Build inputs. Injected so the build and CI read one source of truth.
ARG PI_VERSION
ARG PI_TARBALL_URL
ARG PI_TARBALL_SHA512

# ── fail closed on unfilled pins ───────────────────────────────────────────
# Without this, an unfilled placeholder would produce an image that *looks*
# fine. Failing the build is the whole point of a pin check.
RUN set -eu; \
    for v in PI_VERSION PI_TARBALL_URL PI_TARBALL_SHA512; do \
        eval "value=\${$v:-}"; \
        if [ -z "$value" ] || [ "$value" = "FILL_ME_IN" ]; then \
            echo "ERROR: build arg $v is unset or still a placeholder." >&2; \
            echo "Set it from task/pin.txt. Refusing to build an unverified image." >&2; \
            exit 1; \
        fi; \
    done; \
    echo "Pins supplied: Pi $PI_VERSION"

# ── runtime dependencies ───────────────────────────────────────────────────
# bash/ripgrep/git: Pi's bash tool and search tools need them.
# ca-certificates: needed only if the LLM proxy is ever served over TLS.
# No compilers, no build toolchains: less to exploit, smaller image.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git ripgrep python3 \
 && rm -rf /var/lib/apt/lists/*

# ── install Pi: exact tarball + integrity check ────────────────────────────
# ENCODING MATTERS HERE. npm publishes `dist.integrity` as base64
# ("sha512-<base64>"), but `sha512sum` reads and writes HEX. The first version
# of this step piped base64 into `sha512sum -c` and failed with
# "no properly formatted checksum lines found" (CI run 407).
#
# So: convert the expected base64 to hex, and compare against the hex that
# sha512sum already produces. Both sides are hex, no extra tooling required.
RUN set -eu; \
    curl -fsSL "$PI_TARBALL_URL" -o /tmp/pi.tgz; \
    expected_hex="$(printf '%s' "$PI_TARBALL_SHA512" | base64 -d | od -An -v -tx1 | tr -d ' \n')"; \
    actual_hex="$(sha512sum /tmp/pi.tgz | cut -d' ' -f1)"; \
    if [ "${#expected_hex}" -ne 128 ]; then \
        echo "ERROR: decoded integrity is ${#expected_hex} hex chars, expected 128." >&2; \
        echo "PI_TARBALL_SHA512 should be the base64 digest (no 'sha512-' prefix)." >&2; \
        exit 1; \
    fi; \
    if [ "$expected_hex" != "$actual_hex" ]; then \
        echo "ERROR: tarball integrity mismatch." >&2; \
        echo "  expected $expected_hex" >&2; \
        echo "  actual   $actual_hex" >&2; \
        echo "The download is corrupt, or the artefact changed under the same version." >&2; \
        exit 1; \
    fi; \
    echo "tarball integrity OK (sha512 verified)"

RUN set -eu; \
    npm install -g --ignore-scripts /tmp/pi.tgz; \
    rm -f /tmp/pi.tgz

# ── assert the installed version matches the pin ───────────────────────────
# Runs at build time, so a bad tarball or a moved tag fails the build rather
# than being discovered by a user. `--version` makes no model call.
RUN set -eu; \
    installed="$(pi --version)"; \
    echo "pi --version -> $installed (expected $PI_VERSION)"; \
    if [ "$installed" != "$PI_VERSION" ]; then \
        echo "ERROR: installed Pi is '$installed' but pin.txt expects '$PI_VERSION'." >&2; \
        exit 1; \
    fi

# ── provider config ────────────────────────────────────────────────────────
# Baked at /opt/pi-config (immutable, on the read-only root FS). The entrypoint
# copies it into the writable agent dir at start, because the container root FS
# is read-only and Pi needs a writable config directory.
COPY models.json settings.json /opt/pi-config/

# ── non-root user ──────────────────────────────────────────────────────────
# node:24-bookworm-slim ALREADY ships a non-root user at exactly 1000:1000 (the
# `node` user). The first version of this file ran `groupadd -g 1000` and failed
# with exit 4, "GID '1000' already exists" (CI run 408). Creating a second user
# at the same IDs was never possible; reusing the existing one is also better —
# it is the image's own user, not an addition on top.
#
# UID/GID 1000 must match gateway/template.py (TASK_UID/TASK_GID). If the base
# image ever changes these IDs, this build fails loudly rather than producing an
# image whose bind-mounted workspace is unwritable.
RUN set -eu; \
    uid="$(id -u node)"; gid="$(id -g node)"; \
    echo "base image node user: uid=$uid gid=$gid"; \
    if [ "$uid" != "1000" ] || [ "$gid" != "1000" ]; then \
        echo "ERROR: expected the node user at 1000:1000 to match the gateway" >&2; \
        echo "template's TASK_UID/TASK_GID, got $uid:$gid." >&2; \
        echo "Update TASK_UID/TASK_GID in gateway/template.py and this check together." >&2; \
        exit 1; \
    fi

COPY --chmod=0755 entrypoint.sh /usr/local/bin/pi-entrypoint.sh

USER 1000:1000
WORKDIR /workspace

# Declared for documentation; the gateway always passes an explicit command.
ENTRYPOINT ["/usr/local/bin/pi-entrypoint.sh"]
CMD ["pi", "--version"]
