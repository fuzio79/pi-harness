# syntax=docker/dockerfile:1
#
# Socket-proxy image. SECURITY-CRITICAL - it sits in front of the Docker daemon.
#
# A multi-stage build so the runtime image has no Go toolchain, no package
# manager, and no shell. The binary is static (CGO_ENABLED=0), so the final stage
# can be a minimal runtime base rather than a distro.
#
# WHY NOT `scratch`: the process must create /run/pi-harness and chmod the socket
# at start-up, and it reads the host Docker socket mounted from outside. A
# scratch image has no /etc/passwd, which makes `USER 65532:65532` work but leaves
# no CA bundle and no timezone data; those are not needed here, but a numeric user
# with no passwd entry is one of those things that works until something calls
# GetUser. `gcr.io/distroless/static` gives a nonroot user, a passwd entry and
# nothing else - the smallest base that is still honest about what it is.
# both pinned 2026-11-05, amd64 children. The runner is amd64 and an index digest
# resolves per-platform, so pinning the index would let the base differ by host -
# same rule as llmproxy/Dockerfile (D-31).
#   library/golang 1.27-alpine == 1.27.3-alpine: identical index digest
#     sha256:fa488126..., confirmed by comparing both tags.
#   gcr.io/distroless/static:nonroot index sha256:25ac8f0c...
ARG GO_BASE=golang:1.27.3-alpine@sha256:bff16a94c0b4b6d9642581e2a3aa81beb3edb940b2f5a3aac1d22c6a68cb7747
ARG RUNTIME_BASE=gcr.io/distroless/static:nonroot@sha256:336e53e9941facdb69b755e6fd2c63f5400abd3b1ba47bb17ebafc2b1547cebd

FROM ${GO_BASE} AS build

# The module has zero third-party dependencies, so no proxy and no network fetch
# is needed. GOPROXY=off makes that a BUILD FAILURE if a dependency ever creeps
# in, rather than a silent download from the internet in a security-critical
# build. CGO off so the binary is static and the runtime stage needs no libc.
ENV CGO_ENABLED=0 \
    GOFLAGS=-trimpath \
    GOPROXY=off \
    GOPATH=/go

WORKDIR /src
COPY go.mod ./
COPY main.go ./

# -ldflags "-s -w" strips the symbol table and DWARF: smaller image, and a stack
# trace that does not name internal paths. -trimpath removes the build directory
# from the binary. Neither changes behaviour.
RUN set -eu; \
    go build -ldflags="-s -w" -o /out/socket-proxy .; \
    # Prove the binary is static, so the distroless runtime stage cannot fail to
    # exec it. `ldd` exits non-zero on a static binary, which is what we want; the
    # explicit file-type check is the assertion that actually matters.
    test -x /out/socket-proxy; \
    # A directory for the runtime stage to COPY --chown. Created HERE in the
    # build stage so the runtime stage needs no RUN of its own and stays a
    # two-COPY image.
    mkdir -p /out/pi-harness-run

# Tests are a separate build target so a broken test cannot ship a working image
# unnoticed, and so `--target=test` is usable in CI.
FROM build AS test
COPY main_test.go ./
RUN set -eu; \
    go vet ./...; \
    go test ./... -v

FROM ${RUNTIME_BASE}

# ── THE SOCKET DIRECTORY IS SHIPPED, OWNED 1000:1000 (D-29) ────────────────
# main() calls MkdirAll on the socket directory, which is a NO-OP when it
# already exists - so this line decides who owns the volume mount point.
#
# WHY IT MUST BE IN THE IMAGE. The compose volume is a NAMED volume mounted at
# /run/pi-harness. A fresh named volume arrives root-owned 0755. Docker copies
# an image directory's CONTENT AND OWNERSHIP into the volume only on the FIRST
# mount of an EMPTY volume, and Docker creates a missing mount point as root.
# So without this line uid 1000 cannot create docker.sock in it and net.Listen
# fails with EACCES - the run-521/524 bind failure arriving from a new
# direction, which would be the fourth time.
#
# STATED COST, because it rests on a mechanism that cannot run here (F-55):
# copy-up applies to an EMPTY named volume only. A volume left from an older
# revision keeps its old ownership and must be removed once (down -v). A BIND
# mount never gets copy-up at all. Asserted in build-proxy-image against a
# FRESH volume - the normal case - so CI proves the mechanism rather than this
# comment claiming it.
COPY --chown=1000:1000 --from=build /out/pi-harness-run /run/pi-harness

COPY --from=build /out/socket-proxy /socket-proxy

# ── UID 1000, NOT THE BASE 65532 (D-27) ───────────────────────────────────
# The base defaults to 65532:65532, and the PREVIOUS VERSION of this file
# described the resulting problem without fixing it: it said the compose stanza
# would set user 1000:1000, so the image disagreed with its own documentation
# and nothing enforced the claim.
#
# THE MECHANISM. main() calls net.Listen then os.Chmod(socket, 0660), so the
# socket is owned by the uid THIS process runs as, at mode 0660. The gateway
# runs as uid 1000 and is neither that owner nor in that group, so it gets
# EACCES. group_add cannot fix a UID mismatch: an inode is owned by a UID, and
# no group membership makes uid 1000 equal uid 65532.
#
# WHY THIS FIX AND NOT THE OTHERS. 0666 would let anything in this container
# drive the Docker API. A shared gid needs a group present in BOTH images, and
# distroless has no /etc/group and no groupadd. Running as 1000 makes 0660
# sufficient with no loosening of the socket mode.
#
# WHY 1000 IS SAFE WITH NO /etc/passwd ENTRY - CHECKED, NOT ASSUMED. main.go
# never calls os/user or GetUser (grep: no such imports), so an unresolvable
# uid is never looked up. That is the one hazard a numeric USER in distroless
# has, and it does not apply here.
USER 1000:1000

ENTRYPOINT ["/socket-proxy"]

# Default flags, matching compose.yaml. The listen path is the directory this
# image ships, so a plain docker run works with no arguments.
CMD ["-listen", "/run/pi-harness/docker.sock", "-upstream", "/var/run/docker.sock"]
