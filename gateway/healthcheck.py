"""
Container healthcheck for the gateway. Run as `python3 /app/healthcheck.py`.

WHY THIS IS A FILE AND NOT A `HEALTHCHECK CMD [...]` ONE-LINER
--------------------------------------------------------------
The obvious form was:

    HEALTHCHECK CMD curl -s -H "X-API-Key: $PI_HARNESS_API_KEY" .../health/ready

That form is WRONG HERE, and the reason is specific rather than stylistic:

  * `HEALTHCHECK CMD <string>` runs through a shell, so `$PI_HARNESS_API_KEY`
    is expanded at run time - and the *stored* Healthcheck.Test in
    `docker inspect` contains the literal string with the header in it. Anyone
    who can inspect the container sees the header name and value placement, and
    the value is expanded from the environment into a shell command line, i.e.
    into argv where `ps` and /proc/<pid>/cmdline can read it.
  * The exec form `HEALTHCHECK CMD ["curl", "-H", "X-API-Key: $VAR", ...]` is
    safe from expansion but then never sends the key at all, because exec form
    does no variable substitution - so the probe would always get 401 and the
    container would be permanently unhealthy.

Reading the key from `os.environ` INSIDE this process avoids both: the value
never appears in argv, in the stored test, or in `ps`. This file prints only a
status code / short reason, never the key and never a response body.

WHY THE PROBE MUST AUTHENTICATE
-------------------------------
`GET /v1/health/ready` is behind `Depends(require_key)` like every other route in
app.py, deliberately (an unauthenticated readiness route is one more open
surface, D-01). So an unauthenticated probe cannot distinguish "healthy" from
"401", and would report a running-but-misconfigured gateway as fine. An
authenticating probe makes 200 mean "this gateway would actually accept a task".

WHAT 200 MEANS / WHAT IT DOES NOT MEAN
--------------------------------------
app.py returns 200 only when: the API key is configured, the task image is
configured, and - when a Docker client is wired - the daemon answers `ping()`.
Anything else is 503. So a passing probe means "able to serve a task", not
merely "the process is up".

It does NOT prove a task image is PULLED. That needs a daemon image call on
every probe, and it belongs to preflight at request time (preflight.run does it
once per task). Stated so this check is not mistaken for more than it is.

Exit codes: 0 = healthy (HTTP 200). 1 = anything else. Short fixed reason to
stdout so `docker inspect` shows something useful without a body and without the
key.
"""

from __future__ import annotations

import os
import sys
import urllib.error
import urllib.request

#: The gateway binds loopback inside its own container (D-15: never 0.0.0.0), so
#: the probe talks to loopback too. Not configurable: a healthcheck that
#: probed a different address than the server binds would be testing something
#: other than this container.
URL = "http://127.0.0.1:8095/v1/health/ready"

#: The key's NAME only. The value is read from the environment below and is
#: never printed, formatted, or written to argv.
ENV_API_KEY = "PI_HARNESS_API_KEY"

TIMEOUT_S = 4.0


def main() -> int:
    key = os.environ.get(ENV_API_KEY, "")

    request = urllib.request.Request(URL)
    # Only set the header when a key exists. Sending an empty header would look
    # like a malformed credential rather than an absent one, and the server's
    # own `auth.verify` treats those differently on purpose.
    if key:
        request.add_header("X-API-Key", key)

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        # A 503 here is the gateway reporting itself unready - that is a real
        # answer, not a failure to reach it, so report it distinctly.
        print(f"unhealthy: HTTP {exc.code}")
        return 1
    except Exception as exc:  # noqa: BLE001 - any transport failure is unhealthy
        # Type name only. A urllib error string can carry the URL; the URL is
        # loopback and harmless, but the habit of not echoing exception text is
        # kept uniform with the rest of the project.
        print(f"unhealthy: {type(exc).__name__}")
        return 1

    if status == 200:
        print("healthy")
        return 0

    print(f"unhealthy: HTTP {status}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
