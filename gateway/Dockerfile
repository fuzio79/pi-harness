# syntax=docker/dockerfile:1
#
# Gateway image for pi-harness. SECURITY-CRITICAL - needs review by a human or a
# different model.
#
# BUILD CONTEXT IS ./gateway, NOT THE REPO ROOT.
# compose.yaml says `context: ./gateway` / `dockerfile: Dockerfile`, so every
# path in a COPY below is relative to the `gateway/` directory. Writing
# `COPY gateway/app.py` here would resolve to gateway/gateway/app.py and fail.
# The first version of this file made exactly that mistake; it is called out so
# the next edit does not reintroduce it.
#
# This closes one of the two start-up blockers compose.yaml's header names
# ("gateway/Dockerfile does not exist"). It does NOT make `compose up` work -
# see "WHAT THIS DOES NOT FIX" below, which lists what still blocks a start.
#
# ── WHAT THIS IMAGE CONTAINS, AND WHY ──────────────────────────────────────
#
# 1. The python dependencies are the SAME set the CI test job installs, no more:
#    fastapi, httpx, pydantic, starlette, uvicorn. Kept equal on purpose, so
#    "green in CI" and "present in the image" cannot drift. Anything else would
#    be an untested addition to a security-critical image.
#
# 2. `git` IS a runtime dependency, not a build one. `preflight.clone()` runs
#    `git clone` and `diff.py` runs `git diff`/`ls-files`, both OUTSIDE the task
#    container (D-10). Without git in this image the gateway can create no
#    workspace and produce no diff - it would start and then fail every task.
#
# 3. ca-certificates is always needed, and a local CA chain may be. The clone
#    source may be a host signed by a PRIVATE CA that is NOT in the Debian bundle,
#    and preflight is deliberately strict about TLS (it uses the trust store
#    rather than disabling verification).
#
#    THAT SECOND HALF WAS A REAL DEFECT, AND READING THE FILE DID NOT SHOW IT
#    (F-99). Every CI job pins ci/nuc-ca-chain.pem on its own git config line, so
#    CI cloned fine; nothing gave that chain to the process that actually clones
#    FOR A TASK, which is this image. preflight.clone_env() builds git
#    environment from nothing and carries no CA, so the gateway trusted only the
#    Debian bundle and every task clone would have failed with:
#        server verification failed: certificate signer not trusted
#    The symptom is a preflight clone check failing, which reads as a network
#    fault rather than a missing trust root.
#
# 4. NO task image, no Pi, no npm. The gateway never runs the agent; it asks
#    Docker for a container from PI_HARNESS_IMAGE. Putting Pi in here would
#    duplicate the pinned artefact and blur which image the security review of
#    task/Dockerfile covers.
#
# 5. NO credentials of any kind, baked or defaulted. PI_HARNESS_API_KEY and
#    PI_HARNESS_GIT_TOKEN arrive as environment at run time. Nothing here
#    supplies a default for them, so an unset value stays unset and
#    `runtime.require()` refuses to start rather than inventing one.
#
# ── UID/GID 1000 IS NOT COSMETIC ───────────────────────────────────────────
#
# The gateway runs as 1000:1000 to MATCH gateway/template.py's TASK_UID/TASK_GID
# (which task/Dockerfile asserts against the `node` user). The reason is the
# workspace handoff: `workspaces.prepare()` extracts the repo into
# `<WORKSPACE_ROOT>/<task_id>/src` as the gateway's UID, and that same directory
# is bind-mounted into the task container, which runs as 1000. If the gateway
# ran as any other UID, the task would get a workspace it may not be able to
# read or edit, and `edit` mode would fail in a way that looks like a Pi bug.
#
# ── WHAT THIS DOES NOT FIX ─────────────────────────────────────────────────
#
# `compose up` still cannot start, for reasons outside this file:
#
#   a. pi-socket-proxy (D-08) and pi-llm-proxy (D-06) have no images yet.
#      `proxy/` is Phase E. Named as comments in compose.yaml.
#
#   b. PI_HARNESS_DOCKER_SOCKET is not set in compose.yaml's `environment:`
#      block, and `runtime.require()` demands it. The gateway would refuse to
#      start - correct fail-closed behaviour, but it has to be added.
#
#   c. THE DATABASE PATH CONFLICT - found while writing this file, NOT fixed
#      here. compose.yaml sets `read_only: true` and mounts named volumes at
#      `/var/lib/pi-harness/workspaces` and `/var/lib/pi-harness/repos`, but NOT
#      at `/var/lib/pi-harness` itself. `store.TaskStore._conn()` calls
#      `os.makedirs(dirname(db_path))` then `sqlite3.connect(db_path)` on
#      `runtime.DEFAULT_DB_PATH` = `/var/lib/pi-harness/tasks.db`. On a
#      read-only root FS with no volume there, that raises at start-up and the
#      process never serves. The fix is a compose change (a third named volume
#      plus PI_HARNESS_DB_PATH pointing into it), so it belongs with
#      compose.yaml's review.
#      THIS IMAGE does its half: it creates /var/lib/pi-harness/db owned by
#      1000, and defaults PI_HARNESS_DB_PATH into it. So compose only has to
#      mount a volume at that path.
#
# ── NOT PINNED: A KNOWN GAP, NOT AN OVERSIGHT ──────────────────────────────
#
# The python dependencies are unpinned, for the same reason ci.yml's pip install
# is unpinned: pinning belongs with the image/digest work (D-17/D-23), not with
# this change. Stated plainly: a rebuild can pull a newer fastapi, so the image
# is not reproducible. That is worse for a security-critical image than for a
# test job, and it is recorded rather than glossed.
#
# The base image is tag-pinned (`python:3.12-slim`) but not digest-pinned, the
# same limitation. task/Dockerfile pins its artefact by SHA512; this one has no
# equivalent yet because the wheels are not pinned either.

# pinned 2026-11-05, amd64 child, matching llmproxy/Dockerfile's convention.
# 3.12.16 is the NEWEST 3.12 patch (tag list checked) and 3.12.16-slim resolves to
# the same digest as 3.12-slim, so this cannot be mistaken for lagging behind
# (D-31).
ARG PYTHON_BASE=python:3.12.16-slim@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177
FROM ${PYTHON_BASE}

# ── runtime dependencies ───────────────────────────────────────────────────
# git: preflight.clone() and diff.py, both OUTSIDE any task container (D-10).
# ca-certificates: the trust store preflight validates against.
# No compilers: nothing here compiles anything, so a toolchain is only
# something to exploit.
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        git; \
    rm -rf /var/lib/apt/lists/*; \
    # Fail the build if git is missing or unusable, so a broken base image or a
    # typo in the package list is caught HERE rather than by every task failing
    # at clone time.
    git --version

# THE CHAIN IS OPTIONAL, AND MUST NOT BE A BARE `COPY`.
#
# `COPY` of a file that is not in the build context FAILS THE BUILD. The chain is
# `export-ignore`d in .gitattributes - it is a trust anchor for a PRIVATE
# namespace and means nothing off-site - so a checkout of the PUBLIC snapshot does
# not contain it, and a bare COPY turns that into
#     COPY failed: file not found in build context
# for every stranger who clones the public repo. pi-agent-runner's
# pi-sandbox.Dockerfile records the same trap and avoids it the same way.
#
# So the chain is staged CONDITIONALLY: present => trust the private CA (the
# private-deployment case); absent => build against the public root store only
# (the public-clone case). The install below asserts the merge in the first case
# and is SKIPPED, loudly, in the second.
#
# The build context is copied to a scratch directory solely to test for the file,
# and that directory is removed in the SAME layer, so nothing extra survives into
# the image. This is a build-time input, never a runtime one.
COPY . /tmp/buildctx
RUN set -eu; \
    CERT=/usr/local/share/ca-certificates/private-ca-chain.crt; \
    if [ -f /tmp/buildctx/nuc-ca-chain.pem ]; then \
        cp /tmp/buildctx/nuc-ca-chain.pem "$CERT"; \
    fi; \
    rm -rf /tmp/buildctx; \
    if [ ! -f "$CERT" ]; then \
        echo "no private CA in the build context; public root store only"; \
    fi
# The install is ASSERTED where it applies and SKIPPED where it cannot. Same
# reasoning as above, one level down: update-ca-certificates silently IGNORES a
# file it cannot read, so without this count a broken staging step would leave the
# image building happily and every task clone failing at run time with
#     certificate signer not trusted
#
# THE ASSERTION COUNTS CERTIFICATES, IT DOES NOT GREP A NAME: the certs directory
# lists HASH links rather than subjects, and update-ca-certificates does not
# necessarily record an intermediate in the bundle header. Counting is the
# PROPERTY - an install that took raises the count by exactly the number of
# certificates in the chain.
RUN set -eu; \
    CERT=/usr/local/share/ca-certificates/private-ca-chain.crt; \
    if [ -f "$CERT" ]; then \
        test -s "$CERT"; \
        before="$(grep -c 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt)"; \
        want="$(grep -c 'BEGIN CERTIFICATE' "$CERT")"; \
        update-ca-certificates; \
        after="$(grep -c 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt)"; \
        echo "trust store certificates: before=$before after=$after chain=$want"; \
        if [ "$after" -ne "$((before + want))" ]; then \
            echo "the private CA was NOT merged into the trust store (expected $((before + want)), got $after) - every task clone would fail" >&2; \
            exit 1; \
        fi; \
        echo "private CA merged into the system trust store; the clone path trusts it"; \
    else \
        echo "no private CA staged; nothing to merge; system trust store unchanged"; \
    fi

# ── python dependencies ────────────────────────────────────────────────────
# Kept deliberately equal to ci.yml's pip list. If a module gains an import CI
# does not install, CI's AST guard names it; if this list gains a package CI
# does not install, the image becomes the only place it exists and the guard
# cannot see it. That equality is the thing to preserve when editing either.
#
# uvicorn is named explicitly although runtime.py is its only importer: it is a
# fastapi EXTRA, not a fastapi dependency, so `pip install fastapi` alone does
# not provide it (the same trap recorded in ci.yml).
RUN set -eu; \
    pip install --no-cache-dir --quiet \
        fastapi \
        httpx \
        pydantic \
        starlette \
        uvicorn

# ── the application ────────────────────────────────────────────────────────
# Flat module layout: app.py does `import allowlist`, `import store` etc., so the
# working directory must BE the module directory.
#
# Paths are relative to the BUILD CONTEXT (./gateway), so they are bare names -
# see the header. No `tests/` and no `__pycache__`: a test suite in a runtime
# image is dead weight and one more surface.
WORKDIR /app

COPY allowlist.py \
     app.py \
     auth.py \
     diff.py \
     docker_client.py \
     healthcheck.py \
     llmproxy_registrar.py \
     pi_rpc.py \
     preflight.py \
     reconcile.py \
     runtime.py \
     sessions.py \
     store.py \
     template.py \
     workspaces.py \
     /app/

# ── non-root user at 1000:1000 ─────────────────────────────────────────────
# Created explicitly because python:3.12-slim ships no UID 1000 user (unlike
# task/Dockerfile's node base). See the UID note in the header.
#
# The check after creation is not decoration. If the UID were silently different
# from 1000, the only symptom would be tasks failing to write their workspace,
# which reads as an agent bug. Failing the build names the real cause.
RUN set -eu; \
    groupadd --gid 1000 gateway; \
    useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin gateway; \
    uid="$(id -u gateway)"; gid="$(id -g gateway)"; \
    echo "gateway user: uid=$uid gid=$gid"; \
    if [ "$uid" != "1000" ] || [ "$gid" != "1000" ]; then \
        echo "ERROR: expected the gateway user at 1000:1000 to match" >&2; \
        echo "template.py's TASK_UID/TASK_GID, got $uid:$gid." >&2; \
        echo "A different UID makes the bind-mounted workspace unusable by the task." >&2; \
        exit 1; \
    fi

# ── writable state lives on volumes, never on the root FS ──────────────────
# The root FS is read-only in compose (read_only: true), so these are only ever
# volume mount points at run time. Creating them here gives the image a correct
# layout for a plain `docker run` and gives a volume mount a directory to land on
# with the right ownership.
#
# /var/lib/pi-harness/db is the one that matters for start-up - gap (c) in the
# header. `store.TaskStore` must be pointed into it, which the ENV below does.
RUN set -eu; \
    mkdir -p \
        /var/lib/pi-harness/workspaces \
        /var/lib/pi-harness/repos \
        /var/lib/pi-harness/db; \
    chown -R 1000:1000 /var/lib/pi-harness; \
    # Prove the layout is what the store needs, so a later edit cannot quietly
    # change it: the failure this prevents is a read-only-FS crash at start-up.
    test -d /var/lib/pi-harness/db

USER 1000:1000

# ── runtime configuration, names only ──────────────────────────────────────
# Defaults for the three settings that are NOT credentials. Every credential
# (PI_HARNESS_API_KEY, PI_HARNESS_GIT_TOKEN) and every deployment-specific value
# (PI_HARNESS_IMAGE, PI_HARNESS_DOCKER_SOCKET) is deliberately left UNSET:
# `runtime.require()` refuses to start on a missing one, and a default here
# would turn that loud refusal into a subtly wrong gateway. D-08 explains why
# PI_HARNESS_DOCKER_SOCKET in particular must never default - a default of
# /var/run/docker.sock would hand over the whole daemon.
#
# PI_HARNESS_BIND_IP defaults to loopback HERE, and that default is CORRECT for
# running this image by hand: nothing is published, so nothing should listen on
# an interface. It is WRONG under compose, and run 1006 proved it - compose
# published the host address while the process bound 127.0.0.1 INSIDE the
# container (/proc/net/tcp: 0100007F:1F9F), so docker-proxy forwarded to the
# container IP and every consumer got ECONNREFUSED. compose.yaml now sets
# PI_HARNESS_BIND_IP=0.0.0.0 in the gateway environment block to override this
# default, and test_compose asserts it. D-15 is untouched: it forbids a
# WILDCARD HOST BIND, which is the `ports:` side and is still the LAN IP.
ENV PI_HARNESS_BIND_IP=127.0.0.1 \
    PI_HARNESS_DB_PATH=/var/lib/pi-harness/db/tasks.db \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# ── healthcheck ────────────────────────────────────────────────────────────
# The probe lives in healthcheck.py, not in a one-liner here, for a reason that
# is about credentials rather than tidiness:
#
#   GET /v1/health/ready requires X-API-Key - every route does, by design
#   (D-01). So the probe must authenticate, and the only safe way to do that is
#   to read the key from os.environ INSIDE a process. A shell-form
#   `CMD curl -H "X-API-Key: $VAR"` would expand the key into a command line
#   (visible in ps and /proc/<pid>/cmdline, and the header text sits in
#   Config.Healthcheck.Test); the exec form would not expand it at all and would
#   get 401 forever. healthcheck.py avoids both and prints only a status.
#
# Exec form, absolute interpreter path, and the script is COPYed above. No shell
# is involved, so nothing in this line is expanded by anything.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python3", "/app/healthcheck.py"]

# Declared for documentation. `python -m runtime` is the entrypoint runtime.py
# names, and it reads PI_HARNESS_BIND_IP for host/port so the port is not
# duplicated here.
ENTRYPOINT ["python3", "-m", "runtime"]
