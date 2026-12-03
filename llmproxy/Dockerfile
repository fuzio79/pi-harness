# syntax=docker/dockerfile:1
#
# pi-llm-proxy image. SECURITY-CRITICAL - needs review by a human or a
# different model.
#
# BUILD CONTEXT IS ./llmproxy, NOT THE REPO ROOT - matching gateway/Dockerfile's
# convention, so every COPY source below is a bare filename.
#
# ── WHY python:3.12-slim AND NOT DISTROLESS - MEASURED, NOT PREFERRED ──
#
# The question was asked and answered from the registry, not from taste. The
# options, measured this session:
#
#   distroless/python3-debian12:nonroot  Python 3.11, User 65532, no shell
#   distroless/python3-debian13:nonroot  Python 3.13, User 65532, no shell
#   python:3.12-slim                     Python 3.12, we create uid 1000
#
# Distroless would buy "no shell", which matters here because this image holds
# the real provider key. It costs TWO things that were judged worse:
#
#   1. THE PYTHON VERSION WOULD NOT BE THE TESTED ONE. All 780 tests run on
#      CPython 3.12.16 (run 546). Shipping 3.11 or 3.13 means "green in CI" and
#      "present in the image" are different interpreters - the same drift this
#      project keeps correcting for dependencies. An untested interpreter on the
#      credential path is a correctness risk; a shell is a defence-in-depth one.
#   2. THE UID. Distroless nonroot is 65532; the owner's instruction is
#      1000:1000. Bending that to 65532 would contradict a confirmed decision.
#
# SO THE SHELL IS A KNOWN, STATED COST. This image is NOT distroless and DOES
# have a shell. `proxy/Dockerfile` is distroless because a static Go binary needs
# no interpreter at all, so that property comes free there and does not here.
# The mitigations are structural rather than aspirational: non-root, one port,
# no docs route, no OpenAPI route, no unauthenticated surface, and a token store
# that holds digests rather than tokens.
#
# ── BASE PINNED BY DIGEST ──────────────────────────────────────────────────────
# Fetched from the registry this session, not copied from a blog:
#   library/python:3.12-slim
#     index sha256:4840d514c583a4d3d8cad3940e68dee6f0f6f3635c12fcd0a3d74c21a5b93a54
#     amd64 sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177
# The amd64 CHILD is pinned, because an index digest resolves per-platform and
# the runner is amd64 - pinning the index would let the base differ by host.
#
# KNOWN GAP, unchanged from gateway/Dockerfile and NOT silently copied: the pip
# dependencies are unpinned, so a rebuild can pull a newer fastapi. Digest
# pinning removes one source of drift, not both. Recorded in DECISIONS D-24.

ARG PYTHON_BASE=python:3.12.16-slim@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177
FROM ${PYTHON_BASE}

# Runtime dependencies. ca-certificates is REQUIRED: the upstream must be https
# (__main__ refuses plain http), so TLS verification needs a trust store.
# No compilers - nothing here compiles anything, so a toolchain is only
# something to exploit.
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates; \
    rm -rf /var/lib/apt/lists/*

# Kept deliberately equal to ci.yml's pip list for the modules this image runs.
# uvicorn is named explicitly because it is a fastapi EXTRA, not a fastapi
# dependency - `pip install fastapi` alone does not provide it (run-65/68 class
# of failure, three occurrences).
RUN set -eu; \
    pip install --no-cache-dir --quiet \
        fastapi \
        httpx \
        pydantic \
        starlette \
        uvicorn

WORKDIR /app

# llmproxy/ IS A NAMESPACE PACKAGE - no __init__.py, deliberately.
# Adding one is MEASURED to break 7 gateway tests (FACTS F-39).
# `python3 -m llmproxy` works without it; that was executed this session, and
# it is why the entrypoint is __main__.py rather than main.py.
#
# No tests/ and no __pycache__: a test suite in a runtime image is dead weight
# and one more surface.
COPY __main__.py app.py tokens.py /app/llmproxy/

# ── non-root at 1000:1000, ASSERTED ────────────────────────────────────────
# Created explicitly because python:3.12-slim ships no UID 1000 user.
#
# The check after creation is not decoration. If the UID were silently different
# the only symptom would be a permissions error at read time that reads as a
# code bug. Failing the BUILD names the real cause.
#
# Note this UID has no functional role here, unlike the gateway's: the gateway
# must be 1000 because it writes the workspace that the task container (also
# 1000) then bind-mounts. The proxy shares no volume with anything. 1000 is kept
# for one convention across the estate, per the owner's instruction.
# ── WHY THE NAME IS `pi-proxy` AND NOT `proxy` ───────────────────────
# MEASURED, at the cost of one red run (547, job 976):
#
#   #12 0.087 groupadd: group 'proxy' already exists
#
# python:3.12-slim is Debian-based and ALREADY HAS a `proxy` group and user
# (uid/gid 13, from the base Debian system). `groupadd --gid 1000 proxy`
# therefore fails, and with `set -eu` the whole build stops. The name was a
# guess; the base image answered it.
#
# SO THE SCRIPT BELOW IS IDEMPOTENT RATHER THAN ASSUMING AN EMPTY NAMESPACE.
# It checks for the uid/gid FIRST and only creates what is missing, so:
#   * a base that already ships 1000:1000 is reused, not duplicated;
#   * a base that ships `proxy` at uid 13 does not collide, because we never
#     name it;
#   * the assertion still runs, so a base that cannot give us 1000:1000 fails
#     the BUILD with a named cause instead of a permissions bug at read time.
RUN set -eu; \
    if ! getent group 1000 >/dev/null 2>&1; then \
        groupadd --gid 1000 pi-proxy; \
    fi; \
    if ! getent passwd 1000 >/dev/null 2>&1; then \
        useradd --uid 1000 --gid 1000 --create-home \
                --shell /usr/sbin/nologin pi-proxy; \
    fi; \
    uid="$(getent passwd 1000 | cut -d: -f3)"; \
    gid="$(getent group 1000 | cut -d: -f3)"; \
    echo "uid 1000 -> uid=$uid gid=$gid"; \
    if [ "$uid" != "1000" ] || [ "$gid" != "1000" ]; then \
        echo "ERROR: expected uid/gid 1000:1000 (owner decision, matches gateway)" >&2; \
        echo "got $uid:$gid - the base image does not allow it" >&2; \
        exit 1; \
    fi

USER 1000:1000

# ── runtime configuration, names only - NO SECRETS ───────────────────────
# PI_LLM_UPSTREAM_BASE, PI_LLM_PROVIDER_KEY* and PI_LLM_PROXY_ADMIN_KEY* are
# deliberately left UNSET. `__main__.main()` refuses to start on a missing one,
# and a default here would turn that loud refusal into a subtly wrong proxy that
# holds a real provider key.
#
# The bind address defaults to LOOPBACK, never 0.0.0.0 (D-15/D-23). The task
# network is how tasks reach this port; a wildcard bind inside a container is
# exposure nobody asked for. compose publishes 8096 on the LAN address instead.
ENV PI_LLM_PROXY_BIND_HOST=127.0.0.1 \
    PI_LLM_PROXY_BIND_PORT=8096 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Declared for documentation only; compose does the publishing.
EXPOSE 8096

# Exec form, so nothing in this line is expanded by a shell.
# `__main__` is reached through the package, which is why -m is used.
ENTRYPOINT ["python3", "-m", "llmproxy"]
