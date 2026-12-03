"""Tests for gateway/auth.py — SECURITY-CRITICAL.

No network, no Docker, no real key. Every credential here is an obvious canary.

WHAT THESE TESTS ARE FOR
------------------------
Three claims, each of which has a plausible wrong implementation that these tests
break:

  1. A missing key is refused BEFORE any comparison. A naive `verify` that calls
     compare_digest(p or "", expected) would still return False, so "returns
     False" does not distinguish the implementations. The distinguishing test
     supplies a non-str that would make `compare_digest` raise if it were
     reached, and asserts the refusal is a clean False rather than a TypeError.

  2. An empty/absent configured key refuses everything. The naive
     `if not expected: return True` (which is what an "auth can be disabled"
     design collapses to) is caught by the empty-vs-empty test below.

  3. Non-ASCII input does not raise. `hmac.compare_digest("k", "\u00e9")` raises
     TypeError; a comparison that raises is not constant-time, and the TypeError
     is itself an oracle. Bytes-only comparison removes it.

CANARIES: every key below is fake and contains the word `canary` so that a leak
into a message is unmistakable.

CORRECTION OF RECORD (run 430)
------------------------------
`test_concurrent_threads_never_exceed_the_bound` failed in CI with
`10 not less than or equal to 2`, and **the limiter was correct — the test was
wrong.**

It counted TOTAL admissions into the critical section over the life of the test.
A slot bound constrains SIMULTANEOUS holdings, and the critical section was a
microsecond busy-loop, so ten threads admitted and released one after another and
all ten counted. The number "10" was the number of times the loop was entered, not
the number of holders, and nothing about it contradicted a bound of 2.

This is the mirror image of the run-418/419/424 problem. Those were tests that
could not fail; this one failed for a reason unrelated to the property it claimed
to check. Both are the same underlying error: the assertion did not actually
constrain the behaviour named in the test.

The replacement measures the real invariant — the maximum number of SIMULTANEOUS
holders — by incrementing a counter on entry and decrementing on exit, holding the
slot long enough that overlap is real, and asserting `max_seen <= bound`. It does
not assert a total count, because a total count is not the property.
"""

import os
import sys
import threading
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import auth  # noqa: E402

#: Long enough to pass MIN_KEY_LEN. Obviously fake.
KEY = "canary-key-0123456789abcdef"
WRONG = "canary-key-ffffffffffffffffff"


class VerifyAcceptsTests(unittest.TestCase):
    def test_the_right_key_is_accepted(self):
        self.assertTrue(auth.verify(KEY, KEY))

    def test_a_different_ascii_key_is_refused(self):
        self.assertFalse(auth.verify(WRONG, KEY))

    def test_a_prefix_is_refused(self):
        self.assertFalse(auth.verify(KEY[:10], KEY))

    def test_an_extension_is_refused(self):
        self.assertFalse(auth.verify(KEY + "x", KEY))

    def test_surrounding_whitespace_is_not_trimmed(self):
        for probe in (" " + KEY, KEY + " ", "\t" + KEY, KEY + "\n"):
            with self.subTest(probe=repr(probe)):
                self.assertFalse(auth.verify(probe, KEY))

    def test_case_sensitive(self):
        self.assertFalse(auth.verify(KEY.upper(), KEY))


class VerifyRefusesMissingTests(unittest.TestCase):
    def test_none_is_refused(self):
        self.assertFalse(auth.verify(None, KEY))

    def test_empty_string_is_refused(self):
        self.assertFalse(auth.verify("", KEY))

    def test_non_str_is_refused_without_raising(self):
        """The distinguishing test for "refused before comparison".

        `hmac.compare_digest` raises TypeError on a non-bytes-like argument. If
        the implementation passed `provided` straight through, this test would
        fail with TypeError instead of returning False — which is exactly the
        information we want: whether the type guard is real or decorative.
        """
        for probe in (0, 1, [], {}, set(), object(), b"canary-bytes-key-0000"):
            with self.subTest(probe=type(probe).__name__):
                self.assertFalse(auth.verify(probe, KEY))


class VerifyNonAsciiTests(unittest.TestCase):
    """`hmac.compare_digest` on str raises for non-ASCII. Bytes do not."""

    def test_non_ascii_provided_does_not_raise(self):
        for probe in ("k\u00e9y", "\u00e9", "canary-key-0123456789abcd\u00e9f", "\u043a\u043b\u044e\u0447"):
            with self.subTest(probe=repr(probe)):
                # Must return a bool, not raise. Either answer is acceptable
                # here; a TypeError is not.
                self.assertFalse(auth.verify(probe, KEY))

    def test_non_ascii_expected_is_comparable(self):
        """A non-ASCII configured key must still verify against itself.

        Refusing non-ASCII keys outright would be defensible, but it must be a
        deliberate refusal (Misconfigured) rather than an accidental TypeError.
        Here the key is long enough and non-ASCII, and it verifies.
        """
        non_ascii = "canary-k\u00e9y-0123456789abcdef"
        self.assertTrue(auth.verify(non_ascii, non_ascii))

    def test_lone_surrogate_is_treated_as_absent(self):
        """A lone surrogate cannot encode to UTF-8.

        It must be refused as an absent key, not surface as a 500.
        """
        with self.assertRaises(UnicodeEncodeError):
            "\ud800".encode("utf-8")
        self.assertFalse(auth.verify("\ud800", KEY))


class VerifyMisconfiguredTests(unittest.TestCase):
    def test_absent_expected_raises_misconfigured(self):
        for expected in (None, "", 0, [], object()):
            with self.subTest(expected=type(expected).__name__):
                with self.assertRaises(auth.Misconfigured):
                    auth.verify(KEY, expected)

    def test_short_expected_raises_misconfigured(self):
        with self.assertRaises(auth.Misconfigured):
            auth.verify("short", "short")
        with self.assertRaises(auth.Misconfigured):
            auth.verify("x" * (auth.MIN_KEY_LEN - 1), "x" * (auth.MIN_KEY_LEN - 1))

    def test_exactly_min_length_is_accepted(self):
        """The boundary. Off-by-one here would reject a valid key."""
        key = "c" * auth.MIN_KEY_LEN
        self.assertTrue(auth.verify(key, key))

    def test_empty_expected_and_empty_provided_is_refused(self):
        """THE "auth disabled" CASE.

        `if not expected: return True` is how an auth-disable switch gets
        introduced by accident. Here it must raise, not return True.
        """
        with self.assertRaises(auth.Misconfigured):
            auth.verify("", "")

    def test_misconfigured_beats_a_present_key(self):
        """Order: unusable expected is diagnosed even when a key was supplied.

        Returning False would look like "wrong key" at the client and a working
        gateway in the logs — the operator would never learn the key is unset.
        """
        with self.assertRaises(auth.Misconfigured):
            auth.verify("perfectly-good-provided-key-0000", None)


class NoEchoTests(unittest.TestCase):
    def test_misconfigured_message_names_the_env_var_not_a_value(self):
        try:
            auth.verify(KEY, None)
        except auth.Misconfigured as exc:
            message = str(exc)
        else:
            self.fail("verify() accepted an absent expected key")

        self.assertIn("PI_HARNESS_API_KEY", message)
        self.assertNotIn(KEY, message)

    def test_misconfigured_for_a_short_key_does_not_echo_it(self):
        short = "canary-short"
        try:
            auth.verify("whatever", short)
        except auth.Misconfigured as exc:
            message = str(exc)
        else:
            self.fail("verify() accepted a short key")

        self.assertNotIn(short, message)
        self.assertIn("PI_HARNESS_API_KEY", message)

    def test_unauthorized_message_is_the_fixed_string(self):
        exc = auth.Unauthorized()
        self.assertEqual(str(exc), auth.AUTH_FAILED)
        self.assertNotIn("canary", str(exc))

    def test_no_auth_disable_switch_exists(self):
        """F-04 records that docker-exec can run fully unauthenticated.

        That is a finding in this estate, not a pattern. If this module ever
        grows an equivalent switch, this test should fail first.
        """
        for name in dir(auth):
            if name.startswith("_"):
                continue
            self.assertNotIn(
                "NO_AUTH",
                name.upper(),
                f"an auth-disable switch appeared: {name}",
            )


class AssertConfiguredTests(unittest.TestCase):
    def test_a_good_key_passes(self):
        auth.assert_configured(KEY)  # must not raise

    def test_absent_key_is_fatal(self):
        with self.assertRaises(auth.Misconfigured):
            auth.assert_configured(None)

    def test_short_key_is_fatal(self):
        with self.assertRaises(auth.Misconfigured):
            auth.assert_configured("short")

    def test_non_str_key_is_fatal(self):
        with self.assertRaises(auth.Misconfigured):
            auth.assert_configured(b"canary-bytes-key-0000")


class ConcurrencyLimiterTests(unittest.TestCase):
    def _limiter(self, per_identity=1, global_limit=2):
        return auth.ConcurrencyLimiter(
            per_identity=per_identity, global_limit=global_limit
        )

    def test_one_task_per_identity(self):
        limiter = self._limiter(per_identity=1, global_limit=10)
        with limiter.acquire("alice"):
            with self.assertRaises(auth.TooManyTasks):
                with limiter.acquire("alice"):
                    self.fail("second slot for the same identity should be refused")

    def test_a_different_identity_gets_its_own_slot(self):
        limiter = self._limiter(per_identity=1, global_limit=10)
        with limiter.acquire("alice"):
            with limiter.acquire("bob"):
                self.assertEqual(limiter.snapshot()["in_flight"], 2)

    def test_the_global_limit_is_enforced(self):
        limiter = self._limiter(per_identity=5, global_limit=2)
        with limiter.acquire("a"):
            with limiter.acquire("b"):
                with self.assertRaises(auth.TooManyTasks) as ctx:
                    with limiter.acquire("c"):
                        self.fail("global limit should have refused")
                self.assertIn("global", str(ctx.exception).lower())

    def test_the_per_identity_reason_names_that_bound(self):
        """The two refusals are distinguishable, and that is deliberate.

        Which bound was hit is operator-facing and says nothing about the
        caller's key, so it is safe to report.
        """
        limiter = self._limiter(per_identity=1, global_limit=10)
        with limiter.acquire("alice"):
            with self.assertRaises(auth.TooManyTasks) as ctx:
                with limiter.acquire("alice"):
                    pass
        self.assertIn("identity", str(ctx.exception).lower())

    def test_release_on_normal_exit(self):
        limiter = self._limiter(per_identity=1, global_limit=1)
        with limiter.acquire("alice"):
            pass
        self.assertEqual(limiter.snapshot()["in_flight"], 0)
        # Re-acquirable.
        with limiter.acquire("alice"):
            pass

    def test_release_on_exception_inside_the_block(self):
        """An exception between acquire and release must not wedge the identity.

        This is why acquire() is a context manager rather than a paired API.
        """
        limiter = self._limiter(per_identity=1, global_limit=1)
        with self.assertRaises(RuntimeError):
            with limiter.acquire("alice"):
                raise RuntimeError("boom")
        self.assertEqual(limiter.snapshot()["in_flight"], 0)
        with limiter.acquire("alice"):
            pass

    def test_empty_buckets_are_dropped(self):
        """A long-lived gateway must not accumulate one entry per identity."""
        limiter = self._limiter(per_identity=1, global_limit=10)
        for identity in ("a", "b", "c"):
            with limiter.acquire(identity):
                pass
        self.assertEqual(limiter._buckets, {})

    def test_missing_identity_is_refused(self):
        limiter = self._limiter()
        for probe in (None, ""):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(auth.TooManyTasks):
                    with limiter.acquire(probe):  # type: ignore[arg-type]
                        self.fail("a slot was granted without an identity")

    def test_snapshot_reports_limits_not_identities(self):
        limiter = self._limiter(per_identity=3, global_limit=7)
        snap = limiter.snapshot()
        self.assertEqual(snap["global_limit"], 7)
        self.assertEqual(snap["per_identity_limit"], 3)
        self.assertEqual(snap["in_flight"], 0)
        self.assertNotIn("alice", snap)

    def test_simultaneous_holders_never_exceed_the_bound(self):
        """THE INVARIANT: at most `bound` holders AT THE SAME TIME.

        Run 430's version of this test counted total admissions over the life of
        the test and failed with "10 not less than or equal to 2" — while the
        limiter was correct. See the module docstring's correction note.

        This version measures what the bound actually constrains: a counter is
        incremented on entry and decremented on exit, `max_seen` tracks the high
        water mark, and the assertion is on `max_seen` only. Total admissions are
        deliberately NOT asserted — a thread may legitimately acquire after
        another has released.
        """
        bound = 2
        limiter = self._limiter(per_identity=bound, global_limit=bound)
        start = threading.Barrier(10)

        lock = threading.Lock()
        holders = 0
        max_seen = 0
        admitted = []

        def worker():
            start.wait()
            try:
                with limiter.acquire("shared"):
                    with lock:
                        nonlocal holders, max_seen
                        holders += 1
                        max_seen = max(max_seen, holders)
                        admitted.append(1)
                    # Hold long enough that a concurrent holder would overlap.
                    time.sleep(0.02)
                    with lock:
                        holders -= 1
            except auth.TooManyTasks:
                pass

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertLessEqual(
            max_seen, bound, f"{max_seen} threads held a slot at once, bound is {bound}"
        )
        self.assertGreaterEqual(len(admitted), 1, "nobody was admitted at all")
        self.assertEqual(limiter.snapshot()["in_flight"], 0)
        self.assertEqual(holders, 0)


class RateWindowTests(unittest.TestCase):
    class _Clock:
        def __init__(self):
            self.now = 0.0

        def __call__(self):
            return self.now

    def test_allows_up_to_the_limit(self):
        clock = self._Clock()
        w = auth.RateWindow(limit=2, window_s=10, clock=clock)
        self.assertTrue(w.allow("a"))
        self.assertTrue(w.allow("a"))
        self.assertFalse(w.allow("a"))

    def test_resets_after_the_window(self):
        clock = self._Clock()
        w = auth.RateWindow(limit=2, window_s=10, clock=clock)
        self.assertTrue(w.allow("a"))
        self.assertTrue(w.allow("a"))
        self.assertFalse(w.allow("a"))
        clock.now = 10.0
        self.assertTrue(w.allow("a"))

    def test_identities_are_counted_separately(self):
        clock = self._Clock()
        w = auth.RateWindow(limit=1, window_s=10, clock=clock)
        self.assertTrue(w.allow("a"))
        self.assertFalse(w.allow("a"))
        self.assertTrue(w.allow("b"))

    def test_uses_the_injected_clock_not_the_wall_clock(self):
        """If it used time.time() this would fail: the clock never advances."""
        clock = self._Clock()
        w = auth.RateWindow(limit=1, window_s=1, clock=clock)
        self.assertTrue(w.allow("a"))
        self.assertFalse(w.allow("a"))
        clock.now = 2.0
        self.assertTrue(w.allow("a"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
