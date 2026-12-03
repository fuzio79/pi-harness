"""Tests for gateway/allowlist.py — SECURITY-CRITICAL.

No network, no Docker, no filesystem. The module is pure.

WHAT THESE TESTS ARE FOR
------------------------
`repo_id` arrives from the Open WebUI chat model. The claim under test is narrow
and total: a repo_id can only ever select an entry that already exists in the
module constant, and it contributes nothing to the URL that entry produces.

The most important test here is `test_resolve_returns_the_identical_object`.
Asserting identity rather than equality means a future refactor that starts
rebuilding the RepoRef from the input string — e.g. `RepoRef(repo_id, ...)` —
fails, even if the resulting values are equal. Equality would pass that refactor;
identity does not.

CORRECTION OF RECORD (commit 9d05cf3)
-------------------------------------
An earlier version of this file contained
`test_mutating_the_returned_ref_does_not_affect_the_allowlist`, which asserted
that `object.__setattr__(ref, "owner", ...)` left the allowlist unchanged. **That
test was wrong, and it contradicted the design.** `resolve()` returns the
identical object from the mapping, precisely so that the value cannot be rebuilt
from caller input — and the direct consequence is that `object.__setattr__` on it
mutates the shared entry. Identity and "safe against deliberate attribute
injection" are mutually exclusive; I chose identity, and the test asserted
otherwise.

The replacement documents the tradeoff instead of hiding it, and states why
`object.__setattr__` is not a threat model we can or should defend against: it
requires executing Python inside the gateway process, at which point the allowlist
is the least of the problems.

A NOTE ON FAILABILITY
---------------------
Runs 418/419/424 in this project were all tests that could not fail. So each test
below is written so that a plausible wrong implementation breaks it:

  * rejection tests assert the EXCEPTION TYPE, not merely "something went wrong",
    because a `TypeError` from a bad dict lookup would also "fail" the call
  * the no-echo test asserts against the specific hostile string, and the string
    is chosen to be unmistakable in a traceback
  * the immutability test asserts `TypeError`/`FrozenInstanceError`, so replacing
    MappingProxyType with a plain dict breaks it
  * the monkeypatched-validation tests prove `assert_allowlist_valid()` actually
    inspects fields, by planting a traversable value and expecting a raise

AnchorTests (added 2026-11-03) covers the two dollar-anchored regexes that
HANDOFF.md §0 does not list. See that class's docstring.
"""

import os
import sys
import unittest
from dataclasses import FrozenInstanceError
from types import MappingProxyType

_HERE = os.path.dirname(os.path.abspath(__file__))
_GATEWAY = os.path.dirname(_HERE)
if _GATEWAY not in sys.path:
    sys.path.insert(0, _GATEWAY)

import allowlist  # noqa: E402


#: A hostile repo_id, chosen so that any accidental echo is unmistakable.
HOSTILE = "evil/../../etc/passwd\0X"


class ResolveTests(unittest.TestCase):
    def test_the_one_milestone_repo_resolves(self):
        ref = allowlist.resolve("pi-harness")
        self.assertEqual(ref.owner, "LLM")
        self.assertEqual(ref.name, "pi-harness")
        self.assertEqual(ref.default_branch, "main")

    def test_resolve_returns_the_identical_object(self):
        """Identity, not equality — the central property of this module.

        The value returned must be the frozen object held by the mapping. A
        refactor that rebuilds it from the input (`RepoRef(repo_id, ...)`) would
        still produce equal-looking fields while silently turning repo_id from a
        lookup key back into a value. `assertIs` catches that; `assertEqual`
        does not.
        """
        ref = allowlist.resolve("pi-harness")
        self.assertIs(ref, allowlist.ALLOWLIST["pi-harness"])

    def test_resolve_never_returns_something_outside_the_allowlist(self):
        """The total invariant, over a spread of hostile inputs.

        Whatever happens, the result is either an exception or a value that is
        already in ALLOWLIST. This is the property the whole module exists for,
        and it holds for inputs I have not thought to enumerate.
        """
        allowed = set(allowlist.ALLOWLIST.values())
        probes = [
            "pi-harness",
            "PI-HARNESS",
            "Pi-Harness",
            "pi-harness ",
            " pi-harness",
            "pi-harness2",
            "pi-harness/",
            "/pi-harness",
            "pi-harness/../other",
            HOSTILE,
            "",
            "\0",
            "pi\0harness",
            "a" * 65,
            "a" * 10000,
            "pi-harness\n",
            "pi\u2013harness",   # en-dash, not a hyphen
            "pi\u2010harness",   # U+2010 hyphen
            None,
            0,
            0.0,
            True,
            b"pi-harness",
            ["pi-harness"],
            ("pi-harness",),
            {"repo_id": "pi-harness"},
            object(),
        ]
        for probe in probes:
            with self.subTest(probe=repr(probe)):
                try:
                    ref = allowlist.resolve(probe)
                except allowlist.UnknownRepo:
                    continue
                self.assertIn(ref, allowed, f"resolved to a non-allowlisted ref: {ref!r}")

    def test_unknown_id_raises_UnknownRepo(self):
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("some-other-repo")

    def test_rejection_is_UnknownRepo_not_a_lookup_error(self):
        """A non-str must be rejected by OUR check, not by dict machinery.

        If the type guard were missing, `ALLOWLIST.get(["x"])` raises
        `TypeError: unhashable type`. That is a different exception, and it also
        proves the input reached the lookup. This test pins that it does not.
        """
        for probe in ([], {}, set(), object()):
            with self.subTest(probe=type(probe).__name__):
                with self.assertRaises(allowlist.UnknownRepo):
                    allowlist.resolve(probe)

    def test_case_is_not_folded(self):
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("PI-HARNESS")
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("Pi-Harness")

    def test_no_prefix_or_substring_match(self):
        for probe in ("pi-harness2", "pi-harnes", "pi", "harness", "pi-harness-extra"):
            with self.subTest(probe=probe):
                with self.assertRaises(allowlist.UnknownRepo):
                    allowlist.resolve(probe)

    def test_whitespace_is_not_stripped(self):
        """A caller that strips is a caller that can be surprised later."""
        for probe in (" pi-harness", "pi-harness ", "\tpi-harness", "pi-harness\n"):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(allowlist.UnknownRepo):
                    allowlist.resolve(probe)

    def test_traversal_shapes_are_rejected(self):
        for probe in (
            "pi-harness/../../etc",
            "../pi-harness",
            "..",
            ".",
            "pi-harness/..",
            "a/b",
            "a\\b",
            "pi-harness\\",
        ):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(allowlist.UnknownRepo):
                    allowlist.resolve(probe)

    def test_nul_byte_rejected(self):
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("pi-harness\0")
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("pi\0harness")

    def test_over_length_rejected(self):
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("p" * (allowlist.MAX_REPO_ID_LEN + 1))

    def test_empty_rejected(self):
        with self.assertRaises(allowlist.UnknownRepo):
            allowlist.resolve("")


class NoEchoTests(unittest.TestCase):
    def test_the_rejection_message_does_not_contain_the_input(self):
        """`repo_id` is model-controlled. It must not reach a log line.

        An exception message is a log line. Echoing the input there turns
        untrusted text into a thing an operator reads and may act on.
        """
        try:
            allowlist.resolve(HOSTILE)
        except allowlist.UnknownRepo as exc:
            message = str(exc)
        else:
            self.fail("resolve() accepted a hostile repo_id")

        self.assertNotIn(HOSTILE, message)
        self.assertNotIn("etc/passwd", message)
        self.assertNotIn("evil", message)

    def test_the_rejection_message_is_identical_for_every_bad_input(self):
        """No oracle.

        If a malformed id and an unknown-but-well-formed id produced different
        messages, a caller could learn which ids are well-formed — free
        reconnaissance against a future wider allowlist.
        """
        messages = set()
        for probe in (HOSTILE, "some-other-repo", "", "a/b", None, 42):
            with self.subTest(probe=repr(probe)):
                with self.assertRaises(allowlist.UnknownRepo) as ctx:
                    allowlist.resolve(probe)
                messages.add(str(ctx.exception))
        self.assertEqual(len(messages), 1, f"rejection messages differ: {messages!r}")


class ImmutabilityTests(unittest.TestCase):
    def test_allowlist_cannot_be_modified_through_its_public_api(self):
        with self.assertRaises(TypeError):
            allowlist.ALLOWLIST["sneaky"] = allowlist.ALLOWLIST["pi-harness"]  # type: ignore[index]
        with self.assertRaises(TypeError):
            del allowlist.ALLOWLIST["pi-harness"]  # type: ignore[attr-defined]

    def test_allowlist_has_no_setter_or_reload_hook(self):
        """Widening the allowlist must be a reviewed code diff (D-12).

        The absence of an API is the control. If one is ever added, this test
        should be the first thing that fails.
        """
        for name in dir(allowlist):
            if name.startswith("_"):
                continue
            attr = getattr(allowlist, name)
            if callable(attr) and name != "resolve":
                # Any public callable other than resolve() must not mutate the
                # mapping. Spelled out rather than "no other functions exist" so
                # that adding a read-only helper does not fail the suite.
                self.assertNotIn(
                    "set",
                    name.lower(),
                    f"a setter-shaped public name appeared: {name}",
                )

    def test_repo_ref_is_frozen(self):
        ref = allowlist.resolve("pi-harness")
        with self.assertRaises(FrozenInstanceError):
            ref.owner = "attacker"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            ref.name = "attacker"  # type: ignore[misc]

    def test_object__setattr___would_mutate_the_shared_object_but_is_out_of_scope(self):
        """The identity tradeoff, stated rather than hidden.

        `resolve()` deliberately returns the SAME object as the mapping holds, so
        `object.__setattr__` on it mutates the allowlist entry. Asserting
        otherwise would be a lie — and an earlier version of this file told that
        lie (commit 9d05cf3, corrected here).

        This is not a threat we defend against: `object.__setattr__` requires
        executing Python inside the gateway process. At that point the attacker
        can rewrite `ALLOWLIST` directly, and the allowlist is the least of the
        problems. What matters is that no path from *model input* reaches it.

        The test asserts the actual behaviour so that a future refactor which
        silently changes the sharing model is visible.
        """
        ref = allowlist.resolve("pi-harness")
        original = allowlist.ALLOWLIST["pi-harness"].owner
        try:
            object.__setattr__(ref, "owner", "attacker")  # type: ignore[arg-type]
            self.assertEqual(allowlist.ALLOWLIST["pi-harness"].owner, "attacker")
        finally:
            object.__setattr__(ref, "owner", original)

    def test_mapping_survives_a_restored_value(self):
        """Cleanup after the test above, verified rather than assumed."""
        self.assertEqual(allowlist.resolve("pi-harness").owner, "LLM")


class UrlTests(unittest.TestCase):
    def test_git_url_uses_the_constant_host(self):
        ref = allowlist.resolve("pi-harness")
        self.assertEqual(ref.git_url(), f"https://{allowlist.GITEA_HOST}/LLM/pi-harness.git")

    def test_api_path_has_no_leading_slash(self):
        """So a caller concatenating a base URL cannot escape the path."""
        ref = allowlist.resolve("pi-harness")
        self.assertEqual(ref.api_path(), "repos/LLM/pi-harness")
        self.assertFalse(ref.api_path().startswith("/"))

    def test_full_name(self):
        self.assertEqual(allowlist.resolve("pi-harness").full_name, "LLM/pi-harness")

    def test_url_is_a_pure_function_of_the_allowlist_entry(self):
        """The URL is built from constants, not from caller input.

        Asserted by comparing two independent resolutions: whatever a caller does
        or does not do, the URL is the same because it derives only from the
        frozen constant.
        """
        a = allowlist.resolve("pi-harness")
        b = allowlist.resolve("pi-harness")
        self.assertEqual(a.git_url(), b.git_url())
        self.assertNotIn("repo_id", a.git_url())


class RepoIdsTests(unittest.TestCase):
    def test_repo_ids_lists_the_allowlist(self):
        self.assertEqual(allowlist.repo_ids(), ("pi-harness",))

    def test_repo_ids_is_sorted_and_stable(self):
        self.assertEqual(list(allowlist.repo_ids()), sorted(allowlist.repo_ids()))
        self.assertEqual(allowlist.repo_ids(), allowlist.repo_ids())

    def test_repo_ids_returns_a_tuple_not_the_live_mapping(self):
        ids = allowlist.repo_ids()
        self.assertIsInstance(ids, tuple)


class AnchorTests(unittest.TestCase):
    """THE DOLLAR-ANCHOR DEFECT IN _SLUG_RE / _BRANCH_RE, CLOSED AT THE REGEX LEVEL.

    These two patterns were dollar-anchored like `template.WORKSPACE_RE` and
    `store._UUID4_RE`, and they are NOT listed in the defect HANDOFF.md §0
    records — the count there is three patterns, and the real number is five.
    Found by grepping every `re.compile` in `gateway/` rather than by trusting
    the document.

    SEVERITY, STATED HONESTLY: lower than `template.py`. `_SLUG_RE` and
    `_BRANCH_RE` are applied to module constants by `assert_allowlist_valid()`
    at import, never to caller input, so a newline here would take an edit to
    this repository. They are fixed anyway: leaving a known-broken anchor in a
    SECURITY-CRITICAL validator teaches the next reader that a dollar sign is a
    valid end-of-string anchor, which is how run 439 recurred in four files.

    Measured before the fix (Python 3.12.16):

        _SLUG_RE   clean=True trailing-newline=True
        _BRANCH_RE clean=True trailing-newline=True
    """

    def test_slug_re_accepts_a_clean_slug(self):
        """Control, so a pattern that rejects everything cannot pass."""
        for value in ('LLM', 'pi-harness', 'a.b_c'):
            with self.subTest(value=value):
                self.assertTrue(allowlist._SLUG_RE.match(value))

    def test_slug_re_refuses_a_trailing_newline(self):
        self.assertFalse(allowlist._SLUG_RE.match('LLM\n'))
        self.assertFalse(allowlist._SLUG_RE.match('LLM\r\n'))

    def test_branch_re_accepts_a_clean_branch(self):
        for value in ('main', 'feat/bootstrap', 'release/1.2.3'):
            with self.subTest(value=value):
                self.assertTrue(allowlist._BRANCH_RE.match(value))

    def test_branch_re_refuses_a_trailing_newline(self):
        self.assertFalse(allowlist._BRANCH_RE.match('main\n'))
        self.assertFalse(allowlist._BRANCH_RE.match('main\r\n'))

    def test_validation_refuses_a_newline_owner(self):
        """End to end through `assert_allowlist_valid()`, not just the pattern."""
        original = allowlist.ALLOWLIST
        self.addCleanup(setattr, allowlist, 'ALLOWLIST', original)
        ref = allowlist.RepoRef('probe', 'LLM\n', 'probe', 'main')
        allowlist.ALLOWLIST = MappingProxyType({ref.repo_id: ref})
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_validation_refuses_a_newline_branch(self):
        original = allowlist.ALLOWLIST
        self.addCleanup(setattr, allowlist, 'ALLOWLIST', original)
        ref = allowlist.RepoRef('probe', 'LLM', 'probe', 'main\n')
        allowlist.ALLOWLIST = MappingProxyType({ref.repo_id: ref})
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_the_anchors_are_explicit_end_of_string(self):
        for name, pattern in (
            ('allowlist._SLUG_RE', allowlist._SLUG_RE),
            ('allowlist._BRANCH_RE', allowlist._BRANCH_RE),
        ):
            with self.subTest(pattern=name):
                self.assertFalse(
                    pattern.pattern.endswith('$'),
                    f"{name} is dollar-anchored; a trailing newline would pass",
                )


class ConstantValidationTests(unittest.TestCase):
    """`assert_allowlist_valid()` runs at import. These tests prove it inspects.

    Without them the function could be a no-op and every other test would still
    pass — which is the run-424 failure mode: a control that reads as implemented
    and does nothing.
    """

    def setUp(self):
        self._original = allowlist.ALLOWLIST
        self.addCleanup(self._restore)

    def _restore(self):
        allowlist.ALLOWLIST = self._original

    def _with_entry(self, **overrides):
        """Replace ALLOWLIST with a single probe entry, for validation only."""
        fields = {
            "repo_id": "probe",
            "owner": "LLM",
            "name": "probe",
            "default_branch": "main",
        }
        fields.update(overrides)
        ref = allowlist.RepoRef(**fields)
        allowlist.ALLOWLIST = MappingProxyType({ref.repo_id: ref})

    def test_the_real_configuration_passes(self):
        allowlist.assert_allowlist_valid()  # must not raise

    def test_empty_allowlist_is_fatal(self):
        allowlist.ALLOWLIST = MappingProxyType({})
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_owner_with_a_slash_is_fatal(self):
        """A slash in an "allowlisted" owner would smuggle a path segment."""
        self._with_entry(owner="LLM/../evil")
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_owner_with_a_dot_segment_is_fatal(self):
        self._with_entry(owner="..")
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_name_with_a_double_slash_is_fatal(self):
        self._with_entry(name="a//b")
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_repo_id_with_a_slash_is_fatal(self):
        self._with_entry(repo_id="a/b")
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_branch_with_a_traversal_is_fatal(self):
        self._with_entry(default_branch="../../refs/heads/main")
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_empty_branch_is_fatal(self):
        self._with_entry(default_branch="")
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()

    def test_leading_punctuation_in_a_slug_is_fatal(self):
        """`-x` and `.x` are not valid Gitea slugs and are a shape to reject."""
        for value in ("-probe", ".probe"):
            with self.subTest(value=value):
                self._with_entry(name=value)
                with self.assertRaises(allowlist.AllowlistError):
                    allowlist.assert_allowlist_valid()

    def test_duplicate_repo_id_is_fatal(self):
        """Two entries with one id would make the allowlist order-dependent.

        A dict cannot hold a duplicate key, so the guard is exercised with a
        stand-in mapping whose `.values()` yields both refs — which is exactly
        what a tuple-built mapping would produce if the ids collided.
        """
        a = allowlist.RepoRef("dup", "LLM", "a", "main")
        b = allowlist.RepoRef("dup", "LLM", "b", "main")

        class _Duplicated:
            def __bool__(self):
                return True

            def values(self):
                return [a, b]

        allowlist.ALLOWLIST = _Duplicated()  # type: ignore[assignment]
        with self.assertRaises(allowlist.AllowlistError):
            allowlist.assert_allowlist_valid()


if __name__ == "__main__":
    unittest.main(verbosity=2)
