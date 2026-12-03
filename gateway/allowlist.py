"""
The repository allowlist. SECURITY-CRITICAL — needs review.

WHAT THIS FILE GUARANTEES
-------------------------
The model sends an opaque `repo_id`. This module is the ONLY place that turns it
into something addressable. There are exactly two outcomes:

    resolve(repo_id) -> a RepoRef that already existed in ALLOWLIST
    resolve(repo_id) -> UnknownRepo

There is no third outcome, no normalisation, and no partial match. In particular:

  * `repo_id` never contributes a single character to a URL, a path, an API call,
    or a git remote. It is a *lookup key*, not a value. A test asserts the
    resolved RepoRef is the identical object from the mapping — not a copy, not a
    rebuilt string.
  * No `owner/repo` strings are accepted from the caller. That was rejected in
    D-12: a regex that validates "looks like a repo" also accepts a lookalike
    repo, and validation is not the same as an allowlist.
  * Widening the allowlist requires editing ALLOWLIST below — a code diff a human
    reviews. There is no setter, no environment override, and no reload hook in
    milestone 1.

WHY THIS IS A SEPARATE MODULE FROM THE GITEA CLIENT
---------------------------------------------------
So that the allowlist decision is made in one small file that can be read in full
during review, and so that nothing downstream needs to carry an owner/repo string
around. If `gitea_client.py` is ever added (Phase E), it must take a RepoRef and
have no other way to construct a request path.

THREAT NOTE
-----------
Attacker controls `repo_id` (it arrives from the Open WebUI chat model). What they
can do: pick one of the entries, or get rejected. What they cannot do: reach a
repo outside the mapping, influence the URL that is built, or cause an exception
that echoes their input back into a log (see `_reject`).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

# ── constants: editing these is a reviewed code change ─────────────────────

#: The Gitea (or GitHub) host every URL is built against. One constant, one host,
#: no input.
#:
#: CONFIGURABLE, WITH A PUBLIC DEFAULT (public-release templating). The private
#: deployment this project was built for set this to its own LAN hostname, which
#: meant the curated public snapshot either carried a private-namespace hostname
#: into a public repo or could not be published at all. So the hostname moved
#: here, to a single environment-overridable constant.
#:
#: WHY AN ENV VAR IS SAFE HERE WHEN IT WAS REFUSED ELSEWHERE: `allowlist.py` is
#: the ONE place that turns an opaque repo_id into something addressable, and the
#: value below is a BASE for URLs whose owner/name still come only from the frozen
#: ALLOWLIST mapping. It is not attacker-reachable: the environment is operator-set
#: at container start, exactly like PI_HARNESS_API_KEY. Nothing model-controlled
#: contributes a character to it. `assert_allowlist_valid()` below validates the
#: SHAPE of this value at import, so a typo fails at startup rather than at the
#: first request.
#:
#: The default is the host of THIS project's own public snapshot, so a stranger
#: who clones the public repo gets a value that actually resolves.
GITEA_HOST = os.environ.get("PI_HARNESS_GITEA_HOST", "github.com").strip()

#: Hostname shape only: dotted DNS labels, optional :port, no scheme, no slash.
#: Applied to GITEA_HOST at import (see assert_allowlist_valid), NOT to caller
#: input. Deliberately excludes a trailing dot, whitespace and any path, because
#: this value is interpolated into a URL prefix.
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?\Z")

#: Upper bound on an incoming repo_id. Generous for a slug, small enough that a
#: megabyte of text is rejected before it is compared to anything.
MAX_REPO_ID_LEN = 64

#: Gitea owner/repo slugs. Deliberately strict: no slash, no dot-segment, no NUL,
#: no leading punctuation. This is applied to the CONSTANTS below at import time,
#: not to caller input — caller input is only ever compared for exact equality.
#:
#: `\Z`, NEVER `$`. These two patterns were `$`-anchored like
#: `template.WORKSPACE_RE` and `store._UUID4_RE`, and carried the same defect:
#: `$` matches just before a trailing newline, so a value ending in one would
#: have passed validation and been accepted into the allowlist.
#:
#: Severity is LOWER here than in `template.py`: these run against module
#: constants at import, never against caller input, and an operator with edit
#: access to this file could already set whatever they wanted. They are fixed
#: anyway because leaving a known-broken anchor in a SECURITY-CRITICAL validator
#: teaches the next reader that `$` is an acceptable end-of-string anchor, which
#: is exactly how run 439 recurred in four other places.
#:
#: `_SLUG_RE` is 99 characters max and `_BRANCH_RE` 255, matching Gitea's own
#: limits; neither bound changes with the anchor.
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,98}\Z")

#: Branch names we are willing to record. Also only applied to constants.
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,255}\Z")


@dataclass(frozen=True)
class RepoRef:
    """A resolved, allowlisted repository.

    Frozen so nothing downstream can mutate the allowlist entry it was handed.

    The URL helpers build from `owner`/`name` only. They are methods rather than
    fields so there is one place that knows the URL shape, and so the values
    cannot be swapped by a caller stuffing a dict.
    """

    repo_id: str
    owner: str
    name: str
    default_branch: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    def git_url(self) -> str:
        """HTTPS clone URL, built from constants only."""
        return f"https://{GITEA_HOST}/{self.owner}/{self.name}.git"

    def api_path(self) -> str:
        """Path for the Gitea API, built from constants only.

        Returned without a leading slash so a caller concatenating a base URL
        cannot accidentally produce a double slash or escape the path.
        """
        return f"repos/{self.owner}/{self.name}"


class AllowlistError(Exception):
    """Base class. Callers should treat every subclass as fatal."""


class UnknownRepo(AllowlistError):
    """The repo_id is not in the allowlist, or is not a valid repo_id at all.

    One exception for both cases, deliberately: distinguishing "malformed" from
    "not allowlisted" tells a caller which ids are well-formed, which is free
    reconnaissance.
    """


# ── the allowlist ──────────────────────────────────────────────────────────
#
# Milestone 1: exactly one repo. The mapping is a MappingProxyType so a caller
# cannot add an entry at runtime.

_ALLOWLIST_ENTRIES = (
    RepoRef(
        repo_id="pi-harness",
        owner="LLM",
        name="pi-harness",
        default_branch="main",
    ),
)

ALLOWLIST: Mapping[str, RepoRef] = MappingProxyType(
    {ref.repo_id: ref for ref in _ALLOWLIST_ENTRIES}
)


def assert_allowlist_valid() -> None:
    """Validate the CONSTANTS above. Runs at import.

    This catches a typo in the mapping at startup rather than at the first
    request: an entry whose owner contains a slash, or whose repo_id contains a
    dot-segment, would be a way to smuggle a path through an "allowlisted" value.
    Duplicate repo_ids are also fatal — a silent last-one-wins would make the
    effective allowlist depend on dict ordering.
    """
    if not ALLOWLIST:
        raise AllowlistError("allowlist is empty; the gateway would accept nothing")

    # The URL HOST is configuration, so it is validated like one. A scheme, a
    # trailing slash or a path here would silently produce
    # `https://https://host/owner/name.git`, which git reports as a generic
    # "could not resolve host" and reads as a network fault.
    if not _HOST_RE.match(GITEA_HOST):
        raise AllowlistError(
            f"PI_HARNESS_GITEA_HOST is not a bare host[:port]: {GITEA_HOST!r}"
        )

    seen: set[str] = set()
    for ref in ALLOWLIST.values():
        if not _valid_repo_id(ref.repo_id):
            raise AllowlistError(f"allowlist entry has invalid repo_id: {ref.repo_id!r}")
        if ref.repo_id in seen:
            raise AllowlistError(f"duplicate repo_id in allowlist: {ref.repo_id!r}")
        seen.add(ref.repo_id)
        for field_name, value in (("owner", ref.owner), ("name", ref.name)):
            if not _SLUG_RE.match(value):
                raise AllowlistError(
                    f"allowlist entry {ref.repo_id!r} has invalid {field_name}: {value!r}"
                )
        if not _BRANCH_RE.match(ref.default_branch):
            raise AllowlistError(
                f"allowlist entry {ref.repo_id!r} has invalid default_branch: "
                f"{ref.default_branch!r}"
            )
        # A dot-segment anywhere in a value would traverse when concatenated.
        for value in (ref.owner, ref.name, ref.default_branch):
            if ".." in value or "//" in value:
                raise AllowlistError(
                    f"allowlist entry {ref.repo_id!r} contains a traversable value: {value!r}"
                )


def _valid_repo_id(value: str) -> bool:
    """Is this a well-formed repo_id?

    Deliberately the same rules as `resolve` applies to caller input, so that a
    constant that passes import-time validation is by construction resolvable.
    """
    if not isinstance(value, str):
        return False
    if not value or len(value) > MAX_REPO_ID_LEN:
        return False
    if not value.isprintable():
        return False
    if "/" in value or "\\" in value or "\0" in value or ".." in value:
        return False
    if value != value.strip():
        return False
    return True


def _reject() -> None:
    """Refuse, without echoing the input.

    WHY NO DETAIL: `repo_id` is model-controlled text. Putting it into an
    exception message puts it into logs, which is how untrusted text becomes
    trusted text one hop later. The caller gets a fixed string and no information
    about which part of their input was unacceptable.
    """
    raise UnknownRepo("repo_id is not allowlisted")


def resolve(repo_id: object) -> RepoRef:
    """Map an opaque repo_id to its RepoRef, or raise UnknownRepo.

    Accepts `object` on purpose: this is the boundary, and the type annotation
    should not invite a caller to believe a `str` is guaranteed. Anything that is
    not an exact key of ALLOWLIST is rejected before a dict lookup, so a
    hostile `__hash__`/`__eq__` cannot be smuggled in either.

    Never returns None. Returns the identical frozen object from the mapping —
    not a copy — so a caller cannot end up holding a mutated variant.
    """
    if not _valid_repo_id(repo_id):  # type: ignore[arg-type]
        _reject()

    ref = ALLOWLIST.get(repo_id)  # type: ignore[arg-type]
    if ref is None:
        _reject()

    # Unreachable given the check above, but mypy cannot see through it and a
    # future edit should not be able to make this return None by accident.
    if not isinstance(ref, RepoRef):
        _reject()

    return ref


def repo_ids() -> tuple[str, ...]:
    """The allowlisted ids, for a caller that needs to build an enum.

    Sorted so the order is stable across runs; the Open WebUI tool uses this to
    describe its options, and a fluctuating order would churn the model's schema.
    """
    return tuple(sorted(ALLOWLIST))


# Import-time validation. Cheap, and it fails a bad edit at startup rather than
# at the first request.
assert_allowlist_valid()
