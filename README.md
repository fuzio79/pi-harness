# pi-harness

A gateway that runs the [Pi](https://pi.dev) coding agent in disposable, unprivileged
Docker task containers, exposed to Open WebUI through a narrow, authenticated API.

An LLM can send three scalars - a repo id, a task string, and a mode. Those are turned
into a locked-down container, the agent works, and a diff comes back. The model never
reaches a filesystem path, a Docker argument, a shell, a URL or a label.

```
Open WebUI  --X-API-Key-->  gateway  --mints a short-lived token-->  LLM proxy
                               |
                               | creates, per task:
                               v
                        task container  (non-root, cap_drop ALL,
                                         read-only rootfs, no socket,
                                         internal network only)
```

---

## Why this exists, and what it is not

Running a coding agent means giving a model write access and a shell. The usual answers
are "trust it" or "run it on your laptop". This is the third answer: one narrow API, a
container per task with nothing mounted that matters, no provider credential inside it,
and a diff computed outside it because the container's `.git` is untrusted.

**It is not** a general sandboxing library, and it does not try to be safe for arbitrary
code from an untrusted author. It is safe for *model-directed* work on repos you
allowlist. Everything the agent can reach, and why, is written down in the source as
numbered decisions (`D-nn`) and verified facts (`F-nn`).

---

## The security boundary, in one paragraph

The Open WebUI model can send exactly three scalars: `repo_id` (an enum, resolved
server-side against an in-code allowlist), `task` (a length-capped string), and `mode`
(`inspect` or `edit`). Those never reach a filesystem path, a Docker argument, a shell, a
URL, or a label. The gateway turns them into a container create request using a frozen
template: non-root, `cap_drop: ALL`, `no-new-privileges`, read-only root filesystem,
tmpfs scratch, CPU/memory/PID limits, a wall-clock timeout, a per-task workspace, no
Docker socket, and no real provider credential - only a short-lived per-task token for
the LLM proxy. The task container sits on an `internal: true` network whose only
reachable peer is that proxy. Pi's output comes back fenced, truncated, and labelled as
untrusted data.

---

## Quick start

Requirements: Docker (amd64) and Docker Compose v2.

```sh
# 1. Set the two values compose refuses to start without. Use a real shell so the
#    single quotes survive:
export PI_HARNESS_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PI_HARNESS_IMAGE="pi-harness-task:dev"    # build it first: see "Run it yourself"
export PI_LLM_UPSTREAM_BASE="https://your-provider.example/v1"

# 2. compose.yaml mounts three secret FILES from named volumes, so a first run must
#    create them. A short recipe is in "Run it yourself" below.

# 3. Start
docker compose up -d --build
curl -fsS -H "X-API-Key: $PI_HARNESS_API_KEY" http://127.0.0.1:8095/v1/health/ready
```

### Required environment

`compose.yaml` uses `${VAR:?message}` for these, so Compose REFUSES to start rather than
bringing up a gateway that answers 503 to everything.

| Variable | What it is |
|---|---|
| `PI_HARNESS_API_KEY` | The key Open WebUI sends as `X-API-Key`. **>= 16 chars**, or auth refuses. |
| `PI_HARNESS_IMAGE` | An immutable task-image ref. `:latest` is refused on purpose. |
| `PI_HARNESS_BIND_IP` | The **host** address to publish on. Defaults to `127.0.0.1`. |
| `PI_HARNESS_GITEA_HOST` | Host the repo URLs are built against. Defaults to `github.com`. |

### Publish the ports

The default bind is **loopback**, so nothing is reachable off-host until you say so.
Open WebUI usually reaches services by host address, so set it explicitly:

```sh
PI_HARNESS_BIND_IP=192.0.2.10 docker compose up -d
```

Binding a specific address (rather than `0.0.0.0`) is deliberate: a wrong address FAILS
the bind, which fails closed.

### Putting it behind TLS

Put a reverse proxy in front. The gateway speaks plain HTTP and expects that; do not
expose port 8095 directly to anything you do not control.

---

## Run it yourself

This section is for running pi-harness on **your own** machine, away from the original
operator's host. Everything below is derived from the files in this repo; it has not been
exercised on a clean third-party host, and the honest state is recorded at the end.

### What you need

- Docker Engine with the Compose v2 plugin, on **amd64**.
- An LLM provider that speaks the OpenAI chat-completions API over HTTPS.
- About 1 GB of disk for the four images.

### 1. Build the task image

`PI_HARNESS_IMAGE` must be an **immutable** reference - `:latest` is refused on purpose,
so a rebuild cannot silently change what a task runs. Build it under your own tag:

```sh
docker build -t pi-harness-task:dev task/
```

Every base image in this repo is pinned by digest and pulled from a public registry, so
this build needs no credentials.

### 2. Create the three secret files

`compose.yaml` does **not** take the provider key or the admin key as environment
variables. It mounts them as files from two named volumes, so the gateway never sees the
provider credential and the sockets/proxy credentials stay apart:

| Volume | File | Value |
|---|---|---|
| `pi-harness-llmkeys` | `provider_key` | your real provider API key |
| `pi-harness-llmkeys` | `admin_key` | `>= 32` random chars, must differ from the provider key |
| `pi-harness-proxy-adminkey` | `proxy_admin_key` | **the same value as `admin_key`** |

The two admin keys must be identical: the proxy validates what the gateway presents. Files
must be `0400` and owned by uid `1000`, because the services run as a non-root user and a
root-owned key is unreadable to them.

```sh
PROVIDER_KEY='sk-...'          # your provider key
export ADMIN_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

write_key() {  # write_key <volume> <filename> <value>
  docker run --rm -i -v "$1:/run/secrets" alpine sh -c \
    "umask 077; cat > /run/secrets/$2; chown 1000:1000 /run/secrets/$2; chmod 0400 /run/secrets/$2" <<EOF
$3
EOF
}

docker volume create pi-harness-llmkeys >/dev/null
docker volume create pi-harness-proxy-adminkey >/dev/null
write_key pi-harness-llmkeys provider_key "$PROVIDER_KEY"
write_key pi-harness-llmkeys admin_key "$ADMIN_KEY"
write_key pi-harness-proxy-adminkey proxy_admin_key "$ADMIN_KEY"
```

Verify before starting - each must print `0400` and `1000:1000`:

```sh
docker run --rm -v pi-harness-llmkeys:/s alpine sh -c 'ls -l /s'
docker run --rm -v pi-harness-proxy-adminkey:/s alpine sh -c 'ls -l /s'
```

### 3. Set the environment and start

```sh
export PI_HARNESS_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export PI_HARNESS_IMAGE="pi-harness-task:dev"
export PI_LLM_UPSTREAM_BASE="https://your-provider.example/v1"   # NO trailing slash

docker compose up -d --build
```

`PI_LLM_UPSTREAM_BASE` must have **no trailing slash**: the proxy appends
`/v1/chat/completions` itself, so a trailing slash produces a double slash and a 404 from
most providers.

### 4. Confirm it is actually up

A healthy container is not the same as a working stack. The readiness route is the one
that checks the pieces it depends on:

```sh
curl -fsS -H "X-API-Key: $PI_HARNESS_API_KEY" http://127.0.0.1:8095/v1/health/ready
```

Without the header you should get `401`. That is the security boundary working, not a bug.

### 5. Tell it which repositories it may clone

Nothing is addressable until you add it. `gateway/allowlist.py` is the only place an
opaque `repo_id` becomes a real repo URL, and it is an **in-code constant**, not a runtime
setting - widening it takes a code diff a human reviews. As published it contains a single
entry pointing at `LLM/pi-harness` itself, so a fresh install can clone that one repo and
nothing else.

Add your repo to the allowlist (see `gateway/allowlist.py` for the shape), and point
`PI_HARNESS_GITEA_HOST` at the host those URLs are built against. It defaults to
`github.com`. If your git host has a private CA, inject that CA into the gateway image the
way `gateway/Dockerfile` does - there is no environment variable that disables
verification, deliberately.

### 6. Connect Open WebUI

`owui/pi-harness-openwebui-tool.py` is an Open WebUI tool. Paste it into
*Workspace → Tools*, then set its two valves:

| Valve | Value |
|---|---|
| `GATEWAY_URL` | `http://<host>:8095` |
| `API_KEY` | the same `PI_HARNESS_API_KEY` you exported above |

If the two disagree the stack still looks healthy - the gateway is fine on loopback while
every Open WebUI call gets `401`. That failure mode is silent, so set both from one value.

### About the scripts in `scripts/`

`deploy.sh`, `preflight.sh` and `rollback.sh` are the original operator's deployment
tooling. They assume a Gitea remote, a CI-dispatched context, and an internal certificate
authority; they are published because they contain the operational reasoning (including
the credential-file handling above), **not** as a supported installer for your host.

### What is not verified here

Stated plainly, because a stranger deserves to know which claims are measured:

- The component tests (1047 Python, the Go proxy suite) pass, and they run against the
tree exactly as published.
- The files, environment variables, mount paths and permissions described above were read
  out of `compose.yaml`, `gateway/Dockerfile`, `llmproxy/Dockerfile` and `scripts/deploy.sh`.
- **This walkthrough has not been executed end-to-end on a clean third-party host.** The
  original deployment ran on the author's own infrastructure. If a step fails for you, the
  failure is more likely a missing detail here than a broken fact above - please open an
  issue with the error.

---

## Repository layout

```
gateway/     FastAPI gateway: auth, allowlist, template, RPC, diff, preflight, store
proxy/       Docker socket-proxy: the ONLY container that sees the socket
llmproxy/    LLM proxy: per-task token, provider passthrough
task/        Task image: Pi pinned, non-root, no credentials
scripts/     preflight.sh, deploy.sh, rollback.sh
```

| Path | What it is |
|---|---|
| `gateway/allowlist.py` | The only place an opaque `repo_id` becomes an addressable repo. |
| `gateway/template.py` | The frozen container template. Every limit lives here. |
| `gateway/diff.py` | Diffing, done in the gateway because the container's `.git` is untrusted. |
| `proxy/main.go` | The socket-proxy allowlist. Small on purpose, because it is the whole surface. |
| `owui/pi-harness-openwebui-tool.py` | The Open WebUI tool. Two files: the tool and its tests. |

---

## The design rules this code follows

These are not aspirations; several are enforced by tests, and the ones that are not say
so in their docstrings.

1. **Model-controlled input never reaches a path, a Docker argument, a shell, a URL or a
   label.** It is a lookup key, and `resolve()` returns the frozen object from the mapping.
2. **No real provider credential inside a task container.** Only a short-lived token that
   is useless outside that task.
3. **No Docker socket** in the gateway, the proxy or a task container. The one container
   that holds it exposes an allowlist, not the API.
4. **No claim is verified without quoted evidence.** Where a fact about Docker or Pi is
   *not* measured, the source says so instead of implying otherwise.
5. **Failing closed beats failing loud.** A missing key, a bad bind address, an image
   tagged `:latest` - each is a refusal at startup, not a degraded run.

---

## Tests

```sh
python -m pytest gateway/tests owui llmproxy/tests
(cd proxy && go test ./...)
```

The suite is stdlib `unittest`-style and runs under `pytest`. It needs the pinned
dependencies in `gateway/`'s documented list (fastapi, httpx, pydantic, starlette,
pyyaml, uvicorn, requests). There are no Docker or network requirements: every test that
would need them uses a fake, and says what it therefore does not prove.

---

## Security notes for anyone deploying this

* **Rotate the API key.** It is a shared secret; there is no per-user identity in this
  version, so concurrency is bounded globally, not per user.
* **The workspace directory must pre-exist** as uid 1000:1000, mode 0755. Docker creates a
  missing bind source as `root:root`, and the gateway cannot then write into it. This
  failure looks like a Pi bug and is not.
* **Everything is amd64.** Base images are pinned to amd64 digests, so another
  architecture needs different pins rather than a silent substitution.

---

## License

MIT. See `LICENSE`.
