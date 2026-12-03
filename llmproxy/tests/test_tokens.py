"""Tests for llmproxy/tokens.py — no network, no sleeping, no real secrets.

WHY THE CLASSES ARE NAMED Test* AND DO NOT SUBCLASS unittest.TestCase
--------------------------------------------------------------------
This file cost a CI round trip to get collected, and the reason is recorded here
so the next person does not "tidy" it back.

The sibling suite `owui/test_pi_harness_tool.py` uses `class ConfigTests(
unittest.TestCase)`. Those collect fine despite not starting with `Test`,
because pytest collects `unittest.TestCase` subclasses by a SEPARATE path that
ignores the `python_classes` pattern. There is no `pytest.ini`, `pyproject.toml`,
`setup.cfg` or `tox.ini` in this repo, so `python_classes` is pytest's default
`Test*`.

Consequence: a PLAIN class named `MintTests` is invisible to collection. The file
matched `python_files` (`test_*.py`), pytest imported it, found zero matching
classes, and reported nothing — no warning, no error. Run 535 collected 643
items and passed 642, byte-identical to run 531 where `llmproxy/tests` was not in
the command at all. That is what "silently not collected" looks like.

FIX: `Test` prefix, staying a PLAIN class. Deliberately NOT `unittest.TestCase`,
because `@pytest.mark.parametrize` does not apply to unittest.TestCase methods —
adopting the owui base class would silently disable every parametrised case here.
If you add `unittest.TestCase`, you must also rewrite the parametrised tests.

Every test asserts on STATE (a return value, a length, a membership) rather than
on log text, per hard rule 13. Where a test could pass for the wrong reason, it
says so and pins the reason.
"""

import importlib.util
import pathlib
import sys

import pytest

# The module lives at llmproxy/tokens.py with no package __init__, so it is
# loaded by path — the same technique owui/test_pi_harness_tool.py uses for a
# non-importable layout.
_MODULE_PATH = pathlib.Path(__file__).resolve().parents[1] / "tokens.py"


def _load():
    spec = importlib.util.spec_from_file_location("llmproxy_tokens", _MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["llmproxy_tokens"] = module
    spec.loader.exec_module(module)
    return module


tokens = _load()
TokenStore = tokens.TokenStore
TokenError = tokens.TokenError
Grant = tokens.Grant


class FakeClock:
    """A clock that only moves when told to.

    A TTL test that sleeps is slow; one that reads the wall clock is flaky.
    Not named Test* — it is a helper, not a test case.
    """

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ── mint ─────────────────────────────────────────────────────────────────────


class TestMint:
    def test_mint_returns_a_token_and_a_grant(self):
        store = TokenStore(clock=FakeClock())
        raw, grant = store.mint("task-1")
        assert isinstance(raw, str) and raw
        assert isinstance(grant, Grant)
        assert grant.task_id == "task-1"

    def test_the_raw_token_is_not_the_stored_digest(self):
        # If this ever passed trivially — e.g. because digest were the token —
        # the whole reason for storing digests would be gone.
        store = TokenStore(clock=FakeClock())
        raw, grant = store.mint("task-1")
        assert raw != grant.digest
        assert len(grant.digest) == 64
        assert raw not in grant.digest

    def test_tokens_are_unique_across_mints(self):
        store = TokenStore(clock=FakeClock())
        seen = {store.mint(f"task-{i}")[0] for i in range(50)}
        assert len(seen) == 50

    def test_the_token_is_url_safe(self):
        # It goes into an HTTP header, so it must not need escaping.
        store = TokenStore(clock=FakeClock())
        raw, _ = store.mint("task-1")
        allowed = set(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        )
        assert set(raw).issubset(allowed)

    def test_mint_records_issue_and_expiry_from_the_injected_clock(self):
        clock = FakeClock(start=500)
        store = TokenStore(clock=clock, ttl_s=60)
        _, grant = store.mint("task-1")
        assert grant.issued_at == 500
        assert grant.expires_at == 560

    def test_a_second_mint_for_the_same_task_is_refused(self):
        # Two live tokens for one task would mean a cancellation could revoke
        # one and leave the other usable.
        store = TokenStore(clock=FakeClock())
        store.mint("task-1")
        with pytest.raises(TokenError):
            store.mint("task-1")
        assert len(store) == 1

    def test_mint_refuses_an_empty_task_id(self):
        store = TokenStore(clock=FakeClock())
        with pytest.raises(TokenError):
            store.mint("")
        assert len(store) == 0

    def test_mint_refuses_a_non_string_task_id(self):
        store = TokenStore(clock=FakeClock())
        with pytest.raises(TokenError):
            store.mint(None)  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad", ["a\x00b", "a\nb", "a\rb"])
    def test_mint_refuses_a_control_character_in_the_task_id(self, bad):
        # These characters would corrupt a label or a log line downstream.
        store = TokenStore(clock=FakeClock())
        with pytest.raises(TokenError):
            store.mint(bad)

    def test_mint_refusal_does_not_echo_the_task_id(self):
        store = TokenStore(clock=FakeClock())
        secretish = "task-with-a-marker-XYZZY"
        store.mint(secretish)
        with pytest.raises(TokenError) as exc:
            store.mint(secretish)
        assert "XYZZY" not in str(exc.value)


class TestCapacity:
    def test_mint_refuses_when_full_and_no_grants_are_expired(self):
        store = TokenStore(clock=FakeClock(), max_entries=2)
        store.mint("a")
        store.mint("b")
        with pytest.raises(TokenError):
            store.mint("c")
        assert len(store) == 2

    def test_a_full_store_of_expired_grants_does_not_block_a_new_task(self):
        # The purge-before-refuse ordering. Without it, a store that filled up
        # during a burst would refuse work forever.
        clock = FakeClock()
        store = TokenStore(clock=clock, ttl_s=10, max_entries=2)
        store.mint("a")
        store.mint("b")
        clock.advance(11)
        raw, _ = store.mint("c")
        assert raw
        assert len(store) == 1


class TestConstructor:
    @pytest.mark.parametrize("bad", [0, -1, tokens.MAX_TTL_S + 1])
    def test_ttl_out_of_range_is_refused(self, bad):
        with pytest.raises(TokenError):
            TokenStore(clock=FakeClock(), ttl_s=bad)

    @pytest.mark.parametrize("bad", [True, False])
    def test_a_bool_ttl_is_refused_not_coerced_to_int(self, bad):
        # bool is an int subclass, so `isinstance(x, int)` alone would accept it.
        with pytest.raises(TokenError):
            TokenStore(clock=FakeClock(), ttl_s=bad)  # type: ignore[arg-type]

    def test_zero_max_entries_is_refused(self):
        with pytest.raises(TokenError):
            TokenStore(clock=FakeClock(), max_entries=0)

    def test_a_non_callable_clock_is_refused(self):
        with pytest.raises(TokenError):
            TokenStore(clock=123)  # type: ignore[arg-type]


# ── verify ───────────────────────────────────────────────────────────────────


class TestVerify:
    def test_a_fresh_token_verifies_to_its_grant(self):
        store = TokenStore(clock=FakeClock())
        raw, grant = store.mint("task-1")
        got = store.verify(raw)
        assert got is not None
        assert got.task_id == "task-1"
        assert got.digest == grant.digest

    def test_an_unknown_but_well_formed_token_returns_none(self):
        store = TokenStore(clock=FakeClock())
        store.mint("task-1")
        assert store.verify("A" * 43) is None

    @pytest.mark.parametrize("bad", [None, 1, b"bytes", [], {}, True])
    def test_a_non_string_token_returns_none_without_raising(self, bad):
        store = TokenStore(clock=FakeClock())
        assert store.verify(bad) is None

    def test_an_empty_token_returns_none(self):
        store = TokenStore(clock=FakeClock())
        assert store.verify("") is None

    def test_an_over_long_token_returns_none(self):
        store = TokenStore(clock=FakeClock())
        assert store.verify("A" * 129) is None

    def test_a_token_with_a_disallowed_character_returns_none(self):
        # Base64url only. This keeps a pathological input out of sha256.
        store = TokenStore(clock=FakeClock())
        store.mint("task-1")
        assert store.verify("A" * 42 + "/") is None

    def test_a_trailing_newline_is_refused(self):
        # The dollar-anchor lesson, applied to a credential: a token that
        # verifies with a newline appended would be a header-splitting hazard.
        store = TokenStore(clock=FakeClock())
        raw, _ = store.mint("task-1")
        assert store.verify(raw + "\n") is None

    def test_a_truncated_token_returns_none(self):
        store = TokenStore(clock=FakeClock())
        raw, _ = store.mint("task-1")
        assert store.verify(raw[:-1]) is None

    def test_verify_does_not_raise_on_a_hostile_string(self):
        store = TokenStore(clock=FakeClock())
        for hostile in ["%s%s%s", "{}", "$(id)", "../../etc/passwd", "\x00" * 10]:
            assert store.verify(hostile) is None


class TestExpiry:
    def test_a_token_expires_exactly_at_its_deadline(self):
        clock = FakeClock()
        store = TokenStore(clock=clock, ttl_s=60)
        raw, _ = store.mint("task-1")
        clock.advance(59)
        assert store.verify(raw) is not None
        clock.advance(1)  # now == expires_at
        assert store.verify(raw) is None

    def test_verifying_an_expired_token_removes_it(self):
        clock = FakeClock()
        store = TokenStore(clock=clock, ttl_s=10)
        raw, _ = store.mint("task-1")
        clock.advance(11)
        assert store.verify(raw) is None
        assert len(store) == 0

    def test_purge_expired_reports_how_many_it_removed(self):
        clock = FakeClock()
        store = TokenStore(clock=clock, ttl_s=10)
        store.mint("a")
        store.mint("b")
        clock.advance(11)
        assert store.purge_expired() == 2
        assert store.purge_expired() == 0


# ── revoke ───────────────────────────────────────────────────────────────────


class TestRevoke:
    def test_revoking_a_live_token_makes_verify_fail_immediately(self):
        # This is the property the whole opaque-vs-HMAC decision bought.
        store = TokenStore(clock=FakeClock())
        raw, _ = store.mint("task-1")
        assert store.revoke(raw) is True
        assert store.verify(raw) is None

    def test_revoking_twice_reports_false_the_second_time(self):
        store = TokenStore(clock=FakeClock())
        raw, _ = store.mint("task-1")
        assert store.revoke(raw) is True
        assert store.revoke(raw) is False

    @pytest.mark.parametrize("bad", [None, 1, b"x", "", "not a token"])
    def test_revoke_of_a_bad_shape_returns_false_without_raising(self, bad):
        store = TokenStore(clock=FakeClock())
        assert store.revoke(bad) is False

    def test_revoke_task_drops_every_token_for_that_task(self):
        store = TokenStore(clock=FakeClock())
        store.mint("task-1")
        store.mint("task-2")
        assert store.revoke_task("task-1") == 1
        assert len(store) == 1

    def test_revoke_task_reports_zero_for_an_unknown_task(self):
        store = TokenStore(clock=FakeClock())
        assert store.revoke_task("nope") == 0

    @pytest.mark.parametrize("bad", [None, "", 0])
    def test_revoke_task_of_a_bad_shape_returns_zero(self, bad):
        store = TokenStore(clock=FakeClock())
        assert store.revoke_task(bad) == 0


# ── disclosure ───────────────────────────────────────────────────────────────


class TestNoDisclosure:
    def test_grant_repr_omits_the_digest(self):
        store = TokenStore(clock=FakeClock())
        _, grant = store.mint("task-1")
        text = repr(grant)
        assert grant.digest not in text
        assert "digest" not in text

    def test_grant_repr_omits_the_raw_token(self):
        store = TokenStore(clock=FakeClock())
        raw, grant = store.mint("task-1")
        assert raw not in repr(grant)

    def test_store_repr_reports_counts_not_contents(self):
        store = TokenStore(clock=FakeClock(), ttl_s=99)
        raw, grant = store.mint("task-1")
        text = repr(store)
        assert "ttl_s=99" in text
        assert raw not in text
        assert grant.digest not in text

    def test_the_store_holds_no_raw_token(self):
        # The strongest form of the claim: walk the real container and assert
        # the raw token appears nowhere in it.
        store = TokenStore(clock=FakeClock())
        raw, _ = store.mint("task-1")
        for key, value in store._grants.items():  # noqa: SLF001 - deliberate
            assert raw not in key
            assert raw != value.digest
            assert raw not in repr(value)

    def test_a_grant_cannot_be_mutated_by_a_caller(self):
        store = TokenStore(clock=FakeClock())
        _, grant = store.mint("task-1")
        with pytest.raises(Exception):
            grant.expires_at = 0  # type: ignore[misc]  # frozen dataclass
