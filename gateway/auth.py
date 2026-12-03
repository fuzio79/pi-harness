"""
API key verification and concurrency bounding. SECURITY-CRITICAL — needs review.

WHAT THIS FILE GUARANTEES
-------------------------
1. A request is authenticated only if its key matches the configured key under a
   constant-time comparison of BYTES.
2. A missing key is refused before any comparison happens.
3. An EMPTY or absent configured key refuses everything. There is no
   "authentication disabled" mode.
4. Concurrency is bounded per identity and globally, so a caller cannot exhaust
   the gateway or the host.
5. The key never appears in an exception message, a log line, or a return value.

WHY BYTES AND NOT str
---------------------
`hmac.compare_digest` on `str` raises `TypeError` for non-ASCII input:

    >>> hmac.compare_digest("k", "\u00e9")
    TypeError: comparing strings with non-ASCII characters is not supported

A comparison that RAISES is not a constant-time comparison — it is a crash on an
attacker-chosen codepoint, which is both a denial of service and an oracle (the
TypeError proves the key contained non-ASCII). Encoding both sides to UTF-8 first
removes that class entirely. This is why `_as_bytes` is not decoration.

WHY EMPTY-KEY REFUSES RATHER THAN DISABLING AUTH
------------------------------------------------
`LLM/docker-exe` (F-04) can be fully unauthenticated when `ALLOW_NO_AUTH=1` is set
and no key is configured. That is a documented finding in this estate, not a
pattern to copy. Here, "no key configured" means the gateway is misconfigured, and
the only safe response to misconfiguration is to refuse. A test asserts that an
empty expected key rejects a request whose provided key is also empty — the case a
naive `if not expected: return True` would wave through.

ON "PER-USER" CONCURRENCY — AN HONEST LIMITATION
------------------------------------------------
Milestone 1 has exactly ONE shared tool key (PLAN.md), so there is exactly one
identity and "per-user" degenerates to a global cap. `identity` is a parameter
anyway so that a second key becomes a second bucket with no redesign — but this
module does not and cannot provide isolation that one key does not have. The
limiter is keyed by a caller-supplied identity, which in m1 is always the same
string; that is stated in the code rather than implied by the name.

THREAT NOTE
-----------
Attacker can reach the port (D-15 puts it on the LAN IP). What they can do: send
requests with a wrong key, and learn only that they were refused. What they cannot
do: distinguish "wrong key" from "no key" from "gateway has no key configured"
(all produce the same fixed message), observe comparison timing that depends on
the key, or exceed the concurrency bound.
"""

from __future__ import annotations

import hmac
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Dict, Iterator, Optional

#: Every authentication failure produces exactly this. One message, no variants.
#:
#: WHY: distinguishing "missing key" from "wrong key" from "no key configured"
#: hands an attacker a free oracle. The operator-facing detail belongs in
#: preflight (`preflight.py` reports a missing key at startup), never in an HTTP
#: response.
AUTH_FAILED = "unauthorized"

#: Minimum configured-key length. A short key is a configuration error, not a
#: reason to accept it. 16 is not a security proof — it is a tripwire for
#: placeholders like "changeme" or "test".
MIN_KEY_LEN = 16


class AuthError(Exception):
    """Base class for authentication problems. Never carries the key."""


class Unauthorized(AuthError):
    """The request is not authenticated. Message is always AUTH_FAILED."""

    def __init__(self) -> None:
        super().__init__(AUTH_FAILED)


class Misconfigured(AuthError):
    """The gateway has no usable key. Refuse everything rather than open up.

    This is raised at startup by `assert_configured`, and by `verify` if the
    configured key is somehow empty at request time. The message names the
    ENVIRONMENT VARIABLE, never a value.
    """


class TooManyTasks(AuthError):
    """Concurrency bound reached. The caller should map this to 429."""


def _as_bytes(value: object) -> Optional[bytes]:
    """Encode a candidate key to bytes, or return None if it is not a str.

    Bytes rather than str so `hmac.compare_digest` cannot raise on non-ASCII.
    A non-str is not a key at all — returned as None so the caller takes the
    same refusal path as a missing key rather than a different exception.
    """
    if not isinstance(value, str):
        return None
    try:
        return value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        # A lone surrogate. Not a valid key; treat as absent.
        return None


def verify(provided: object, expected: object) -> bool:
    """Constant-time check that `provided` matches `expected`.

    Returns True only when:
      * `expected` is a str of at least MIN_KEY_LEN characters, AND
      * `provided` is a str, AND
      * the two are equal under compare_digest.

    Raises Misconfigured when `expected` is unusable, because that is an operator
    error and silently returning False would look like a wrong key at the client
    and a working gateway in the logs.

    Order matters and is tested:
      1. `expected` unusable -> Misconfigured (never a comparison)
      2. `provided` absent/not a str -> False (never a comparison)
      3. compare_digest on bytes
    """
    expected_b = _as_bytes(expected)
    if expected_b is None or len(expected_b) < MIN_KEY_LEN:
        raise Misconfigured(
            "no usable API key configured (set PI_HARNESS_API_KEY to a value of "
            f"at least {MIN_KEY_LEN} characters); refusing all requests"
        )

    provided_b = _as_bytes(provided)
    if provided_b is None:
        # Missing or wrong-typed. Refused WITHOUT comparing, so the two cases
        # take visibly different paths and neither leaks timing about the key.
        return False

    return hmac.compare_digest(provided_b, expected_b)


def assert_configured(expected: object) -> None:
    """Startup check. Raises Misconfigured if the key is absent or too short.

    Separate from `verify` so that preflight can fail the process at boot rather
    than the first request failing mysteriously. Never prints the value.
    """
    expected_b = _as_bytes(expected)
    if expected_b is None:
        raise Misconfigured("PI_HARNESS_API_KEY is not set")
    if len(expected_b) < MIN_KEY_LEN:
        raise Misconfigured(
            f"PI_HARNESS_API_KEY is shorter than {MIN_KEY_LEN} characters"
        )


@dataclass
class _Bucket:
    """In-flight count for one identity."""

    in_flight: int = 0


@dataclass
class ConcurrencyLimiter:
    """Bounds simultaneous tasks, per identity and globally.

    Thread-safe by a single lock around the bookkeeping. The work being bounded
    (spawning a container) is far slower than the lock, so a coarse lock is the
    right trade: correctness over shaving microseconds.

    RELEASED BY CONTEXT MANAGER. `acquire()` returns a lease that must be used as
    a context manager. If a caller acquires without releasing — e.g. an exception
    between acquire and release — the identity is permanently wedged. The
    contextmanager form makes that impossible to do by accident.
    """

    per_identity: int = 1
    global_limit: int = 2
    _buckets: Dict[str, _Bucket] = field(default_factory=dict, repr=False)
    _total: int = field(default=0, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _can_acquire(self, identity: str) -> Optional[str]:
        """Return None if allowed, else a fixed refusal reason. Caller holds lock."""
        if self._total >= self.global_limit:
            return "global concurrency limit reached"
        bucket = self._buckets.get(identity)
        if bucket is not None and bucket.in_flight >= self.per_identity:
            return "per-identity concurrency limit reached"
        return None

    @contextmanager
    def acquire(self, identity: str) -> Iterator[None]:
        """Hold a slot for the duration of the block.

        Raises TooManyTasks if either bound is already reached. The reason text
        names which bound, because that is an operator-facing distinction and
        does not leak anything about the caller's key.
        """
        if not isinstance(identity, str) or not identity:
            # A caller that cannot name an identity gets no slot. This cannot be
            # reached from the HTTP layer (identity is derived from the token),
            # but a future caller should not be able to bypass the bound by
            # passing None.
            raise TooManyTasks("no identity supplied")

        with self._lock:
            reason = self._can_acquire(identity)
            if reason is not None:
                raise TooManyTasks(reason)
            bucket = self._buckets.setdefault(identity, _Bucket())
            bucket.in_flight += 1
            self._total += 1

        try:
            yield
        finally:
            with self._lock:
                bucket.in_flight -= 1
                self._total -= 1
                if bucket.in_flight <= 0:
                    # Drop empty buckets so a long-lived gateway does not
                    # accumulate one entry per identity ever seen.
                    self._buckets.pop(identity, None)
                    if bucket.in_flight < 0:
                        # Defensive: a negative count means the bookkeeping is
                        # wrong, and silently continuing would inflate capacity.
                        self._total = 0

    def snapshot(self) -> Dict[str, int]:
        """Current counts, for /health/ready. No identity names in the response."""
        with self._lock:
            return {
                "in_flight": self._total,
                "global_limit": self.global_limit,
                "per_identity_limit": self.per_identity,
            }


class RateWindow:
    """A fixed-window counter, for bounding task submissions per identity.

    Kept deliberately simple: this is a courtesy limit to stop a runaway chat
    loop from spawning hundreds of containers, not a security control. The real
    bounds are `ConcurrencyLimiter` and the per-task resource limits in the
    container template.

    MONOTONIC CLOCK, INJECTABLE. A wall clock can step backwards on NTP
    correction and produce a window that never expires or expires instantly;
    `time.monotonic` cannot. The clock is a constructor argument so tests do not
    sleep.
    """

    def __init__(self, limit: int, window_s: float, *, clock=time.monotonic) -> None:
        self.limit = limit
        self.window_s = window_s
        self._clock = clock
        self._counts: Dict[str, int] = {}
        self._window_start: Optional[float] = None
        self._lock = threading.Lock()

    def allow(self, identity: str) -> bool:
        """Count one request for `identity`. False when the window is full."""
        with self._lock:
            now = self._clock()
            if self._window_start is None or now - self._window_start >= self.window_s:
                self._window_start = now
                self._counts = {}

            current = self._counts.get(identity, 0)
            if current >= self.limit:
                return False
            self._counts[identity] = current + 1
            return True
