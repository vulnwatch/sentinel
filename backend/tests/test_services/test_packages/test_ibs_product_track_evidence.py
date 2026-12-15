"""Unit tests for the IBS track release and codestream GA evidence of Product
release detection (backend/app/services/packages/ibs_product_track_evidence.py):
`decide_track_release()`, `reaching()`, `identity_failure()`, and
`IBSTrackEvidence.evaluate()`.

Owning specifications:

- docs/features/packages/ibs-product-release-detection.md (Release Evidence;
  Track Release Evidence > Applicability, IBS Operations, Track Source,
  Release Revisions, Track Release Decision, Codestream GA Evidence, IBS
  Evidence Outcomes, Reuse and Cost, Accepted Limitations; Irreversibility,
  Audit, and Observability > `reason_category`; Fetcher > Request Delay and
  Error Handling; Testing Requirements).
- docs/features/integrations/ibs-integration.md (Project Source Info; Source
  Diff with Issue Extraction; Release Request Collection Search; Request
  Point Detail; Package Source History; Project Metadata; Service Layer >
  IBSClient escaping outcomes).
- docs/features/packages/ibs-submission-tracking.md (Package and Codestream
  Identity: matching, unresolved, and non-matching release actions).

The decision tests drive `decide_track_release()` with recording async
oracles and compare it with an independent reference transcribed from the
Track Release Decision. Every other test drives a real `IBSClient` over the
scripted, authenticating fake IBS API of `tests/support/ibs_product_track.py`
(`ProductIBS`): `served` records each request that reached a responder, an
unscripted issue set is a valid empty one, and every other unscripted
operation answers HTTP 404. No database, Redis, or network is used.

Unless a test states otherwise, the track source is `PACKAGE` in
`IBS_REFERENCE` (`C`), an occurrence's Ticket CVE is `CVE` and its Product
repository `REPOSITORY`, the current expanded state of `C` carries `CVE`,
and the metadata of `C` has no link, so `C` has no GA project. All data is
fictional: CVE identifiers `CVE-2099-*`, packages `example*`, repositories
`SUSE:Updates:SLE-Example:*`, release requests from `REQUEST_BASE`.
"""

from __future__ import annotations

import asyncio
import itertools
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Final, Literal

import httpx
import pytest

from app.core.enums import IBSRequestActionType, IBSRequestState
from app.services.ibs_client import IBSClient
from app.services.packages import ibs_product_download
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_product_track_evidence import (
    NO_EVIDENCE,
    CodestreamGAEvidence,
    EvidenceFailure,
    EvidenceUnavailable,
    IBSTrackEvidence,
    ReleaseRevision,
    TrackEvidenceOutcome,
    TrackReleaseEvidence,
    TrackSourceOccurrence,
    decide_track_release,
    identity_failure,
    reaching,
)
from tests.support.ibs_api import (
    Responder,
    chunked_response,
    status_response,
    xml_response,
)
from tests.support.ibs_product_release import (
    HISTORICAL_REPOSITORY,
    IBS_REFERENCE,
    OTHER_REPOSITORY,
    PACKAGE,
    REPOSITORY,
    SIBLING_PACKAGE,
)
from tests.support.ibs_product_track import (
    CURRENT,
    GA_PROJECT,
    REQUEST_BASE,
    ProductIBS,
    Release,
    checksum,
    install_product_ibs,
    source_entry,
)
from tests.support.ibs_request_reconciliation import Action, release, request_document
from tests.support.ibs_track_release import issue, raising

pytestmark = pytest.mark.unit

C: Final = IBS_REFERENCE
OTHER_CODESTREAM: Final = "SUSE:SLE-15-SP7:Update"
CVE: Final = "CVE-2099-00020001"
OTHER_CVE: Final = "CVE-2099-00020002"
GA_BUILD: Final = checksum("product-track-ga-build")
"""The expanded `srcmd5` of `PACKAGE` in `GA_PROJECT` in the GA scenarios."""

ACCEPTED: Final = IBSRequestState.ACCEPTED
MALFORMED: Final = b"<<fictional"
"""A document that is not well-formed from its first element on."""
INVALID_LINK_META: Final = (
    f'<project name="{C}"><link project="SUSE GA"/></project>'.encode()
)
"""Metadata of `C` whose link does not name an IBS name."""


@pytest.fixture(autouse=True)
def fake(monkeypatch: pytest.MonkeyPatch) -> ProductIBS:
    return install_product_ibs(monkeypatch)


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def build(revision: int, package: str = PACKAGE) -> str:
    """The fictional history checksum of `revision` of `package` in `C`."""
    return checksum(f"product-track-build-{package}-{revision}")


def accepted_at(n: int) -> datetime:
    """A distinct fictional acceptance time per request offset `n`."""
    return datetime(2026, 3, n, 9, 15, n, tzinfo=UTC)


def rr(
    n: int,
    *targets: str,
    package: str = PACKAGE,
    codestream: str = C,
    state: IBSRequestState = ACCEPTED,
    extra: tuple[Action, ...] = (),
    superseded_by: int | None = None,
) -> Release:
    """Release request `REQUEST_BASE + n` of `package` into `codestream`
    whose patchinfo reaches `targets`."""
    return Release(
        REQUEST_BASE + n,
        accepted_at(n),
        targets,
        package,
        codestream=codestream,
        state=state,
        extra=extra,
        superseded_by=superseded_by,
    )


def released(request: Release) -> TrackReleaseEvidence:
    """The `track_release` evidence that `request` establishes."""
    return TrackReleaseEvidence(
        release_request_number=request.number, accepted_at=request.accepted_at
    )


Build = tuple[Release | None, Sequence[str]]
"""One history revision: its release request (or none) and its CVEs."""


def script_track(
    fake: ProductIBS,
    builds: Sequence[Build],
    *,
    package: str = PACKAGE,
    codestream: str = C,
    current: Sequence[str] = (CVE,),
    collected: Iterable[Release] | None = None,
) -> None:
    """`package` as a package of `codestream` whose current expanded state
    carries `current` and whose unpaged history has one revision per entry
    of `builds` (`build(revision)` checksums from 1). The release request
    collection holds `collected`, by default every distinct release of
    `builds`; the metadata of `codestream` has no link."""
    fake.source(codestream, package)
    fake.issues(codestream, package, CURRENT, *current)
    entries: list[tuple[int, str, int | None]] = []
    releases: dict[int, Release] = {}
    for revision, (request, cves) in enumerate(builds, start=1):
        srcmd5 = build(revision, package)
        entries.append((revision, srcmd5, None if request is None else request.number))
        fake.issues(codestream, package, srcmd5, *cves)
        if request is not None:
            releases.setdefault(request.number, request)
    fake.history(codestream, package, entries)
    fake.collection(
        package,
        list(releases.values()) if collected is None else list(collected),
        codestream=codestream,
    )
    fake.meta(codestream)


def ga_holds(fake: ProductIBS, *cves: str, codestream: str = C) -> None:
    """Codestream GA Evidence of `PACKAGE` in `codestream` for `cves`: one
    link to the locked `GA_PROJECT`, which contains `PACKAGE` itself."""
    fake.meta(codestream, GA_PROJECT)
    fake.meta(GA_PROJECT, locked=True)
    fake.self_contained(GA_PROJECT, PACKAGE, GA_BUILD)
    fake.issues(GA_PROJECT, PACKAGE, GA_BUILD, *cves)


def diff_document(*issues: str) -> bytes:
    """An issue set from the empty tree with the raw `issues`."""
    return (
        f"<sourcediff><files/><issues>{''.join(issues)}</issues></sourcediff>".encode()
    )


def occurrence(
    cve: str = CVE, repositories: Iterable[str] = (REPOSITORY,)
) -> TrackSourceOccurrence:
    return TrackSourceOccurrence(uuid.uuid4(), cve, frozenset(repositories))


# ---------------------------------------------------------------------------
# Invocation helpers and served-request views
# ---------------------------------------------------------------------------

Call = tuple[str, str, Sequence[TrackSourceOccurrence]]
"""`(codestream, package, occurrences)` of one `evaluate()`."""


async def evaluate_calls(
    calls: Sequence[Call],
    *,
    track_sources: Iterable[tuple[str, str]] | None = None,
    cves: Iterable[str] | None = None,
    spacer: RequestSpacer | None = None,
) -> list[list[TrackEvidenceOutcome]]:
    """Evaluate `calls` in order through one client and one
    `IBSTrackEvidence`; the outcomes of each call in occurrence order.
    `track_sources` defaults to the calls' track sources, `cves` to their
    occurrences' CVEs."""
    sources = (
        [(c, p) for c, p, _ in calls] if track_sources is None else list(track_sources)
    )
    ticket_cves = (
        {o.cve_id for _, _, occurrences in calls for o in occurrences}
        if cves is None
        else set(cves)
    )
    results: list[list[TrackEvidenceOutcome]] = []
    async with IBSClient() as client:
        evidence = IBSTrackEvidence(
            client,
            RequestSpacer() if spacer is None else spacer,
            track_sources=sources,
            cves=ticket_cves,
        )
        for codestream, package, occurrences in calls:
            outcomes = await evidence.evaluate(codestream, package, occurrences)
            assert set(outcomes) == {o.occurrence_id for o in occurrences}
            results.append([outcomes[o.occurrence_id] for o in occurrences])
    return results


async def evaluate(
    *occurrences: TrackSourceOccurrence,
    package: str = PACKAGE,
    codestream: str = C,
    track_sources: Iterable[tuple[str, str]] | None = None,
    cves: Iterable[str] | None = None,
    spacer: RequestSpacer | None = None,
) -> list[TrackEvidenceOutcome]:
    """The outcomes of one track source, in occurrence order."""
    [outcomes] = await evaluate_calls(
        [(codestream, package, occurrences)],
        track_sources=track_sources,
        cves=cves,
        spacer=spacer,
    )
    return outcomes


def kinds(fake: ProductIBS) -> Counter[str]:
    return Counter(served.kind for served in fake.served)


def source_requests(fake: ProductIBS, project: str = C) -> list[list[str]]:
    """The `package` values of each source-info request of `project`."""
    return [
        [value for key, value in served.query if key == "package"]
        for served in fake.of("source")
        if served.path == f"/source/{project}"
    ]


def meta_paths(fake: ProductIBS) -> list[str]:
    return [served.path for served in fake.of("meta")]


def diffs(fake: ProductIBS) -> list[tuple[str, str]]:
    return fake.diffs()


def codestream_diff(revision_srcmd5: str, package: str = PACKAGE) -> tuple[str, str]:
    return (f"/source/{C}/{package}", revision_srcmd5)


# ---------------------------------------------------------------------------
# Track Release Decision (pure)
# ---------------------------------------------------------------------------

GAOutcome = Literal["holds", "negative", "unavailable"]
UNAVAILABLE_REASON: Final = "not_found"


def revision(n: int, *, request: int | None = None) -> ReleaseRevision:
    """Release revision `n` of request `REQUEST_BASE + (request or n)`."""
    offset = n if request is None else request
    return ReleaseRevision(
        revision=n,
        srcmd5=build(n),
        request_number=REQUEST_BASE + offset,
        accepted_at=accepted_at(offset),
        reach=frozenset({REPOSITORY}),
    )


@dataclass
class Oracles:
    """Recording presence and GA oracles."""

    presence: dict[int, bool]
    ga: GAOutcome
    asked: list[int] = field(default_factory=list)
    ga_calls: int = 0

    async def present(self, release_revision: ReleaseRevision) -> bool:
        self.asked.append(release_revision.revision)
        return self.presence[release_revision.revision]

    async def codestream_ga(self) -> str | None:
        self.ga_calls += 1
        if self.ga == "unavailable":
            raise EvidenceUnavailable(UNAVAILABLE_REASON)
        return GA_PROJECT if self.ga == "holds" else None


async def decide(revisions: Sequence[ReleaseRevision], oracles: Oracles) -> object:
    return await decide_track_release(
        revisions, present=oracles.present, codestream_ga=oracles.codestream_ga
    )


PATTERNS: Final = [
    pattern
    for length in range(5)
    for pattern in itertools.product((True, False), repeat=length)
]


def pattern_id(pattern: tuple[bool, ...]) -> str:
    return "".join("x" if present else "-" for present in pattern) or "empty"


@dataclass(frozen=True)
class Expected:
    outcome: object
    """The outcome, or `EvidenceUnavailable` when it must propagate."""
    asked: list[int]
    ga_calls: int


def reference(
    revisions: Sequence[ReleaseRevision],
    pattern: tuple[bool, ...],
    ga: GAOutcome,
) -> Expected:
    """The Track Release Decision transcribed from the specification, with
    its cost: presence only of the walked suffix of `J` and of the first
    absent revision before it; GA only when `J` is empty or `k` is the
    first revision of `J`."""
    ga_outcome: object = {
        "holds": CodestreamGAEvidence(GA_PROJECT),
        "negative": NO_EVIDENCE,
        "unavailable": EvidenceUnavailable,
    }[ga]
    if not revisions:  # step 1
        return Expected(ga_outcome, [], 1)
    last = len(revisions) - 1
    if not pattern[last]:  # step 2
        return Expected(NO_EVIDENCE, [revisions[last].revision], 0)
    # Step 3: k is the earliest revision of J such that X is present in k
    # and in every later revision of J.
    k = min(i for i in range(len(revisions)) if all(pattern[i:]))
    asked = [r.revision for r in revisions[max(k - 1, 0) :]]
    start = revisions[k]
    track = TrackReleaseEvidence(start.request_number, start.accepted_at)
    if k == 0:
        return Expected(track if ga == "negative" else ga_outcome, asked, 1)
    return Expected(track, asked, 0)


class TestDecideTrackRelease:
    """Track Release Decision over `J`, with recording oracles."""

    @pytest.mark.parametrize("ga", ["holds", "negative", "unavailable"])
    @pytest.mark.parametrize("pattern", PATTERNS, ids=pattern_id)
    async def test_every_presence_pattern_matches_the_specification(
        self, pattern: tuple[bool, ...], ga: GAOutcome
    ) -> None:
        revisions = [revision(n) for n in range(1, len(pattern) + 1)]
        oracles = Oracles(
            {
                r.revision: present
                for r, present in zip(revisions, pattern, strict=True)
            },
            ga,
        )
        expected = reference(revisions, pattern, ga)

        if expected.outcome is EvidenceUnavailable:
            with pytest.raises(EvidenceUnavailable) as raised:
                await decide(revisions, oracles)
            assert raised.value.reason_category == UNAVAILABLE_REASON
        else:
            assert await decide(revisions, oracles) == expected.outcome
        assert sorted(oracles.asked) == expected.asked
        assert oracles.ga_calls == expected.ga_calls

    async def test_records_acceptance_time_and_number_of_the_run_start(self) -> None:
        revisions = [revision(3), revision(5), revision(8)]
        oracles = Oracles({3: False, 5: True, 8: True}, "holds")

        outcome = await decide(revisions, oracles)

        assert outcome == TrackReleaseEvidence(
            release_request_number=REQUEST_BASE + 5, accepted_at=accepted_at(5)
        )
        assert oracles.ga_calls == 0

    async def test_reference_removed_and_added_again_inside_j(self) -> None:
        revisions = [revision(n) for n in (1, 2, 3, 4)]
        oracles = Oracles({1: True, 2: False, 3: True, 4: True}, "holds")

        assert await decide(revisions, oracles) == TrackReleaseEvidence(
            REQUEST_BASE + 3, accepted_at(3)
        )
        assert sorted(oracles.asked) == [2, 3, 4]
        assert oracles.ga_calls == 0

    @pytest.mark.parametrize(
        ("requests", "presence"),
        [((1, 2, 2), (False, True, True)), ((2, 2, 3), (True, True, False))],
        ids=["run-start", "one-request-twice-before-removal"],
    )
    async def test_several_revisions_of_one_request(
        self, requests: tuple[int, ...], presence: tuple[bool, ...]
    ) -> None:
        revisions = [
            revision(n, request=number)
            for n, number in zip((1, 2, 3), requests, strict=True)
        ]
        oracles = Oracles(dict(zip((1, 2, 3), presence, strict=True)), "negative")

        expected = (
            TrackReleaseEvidence(REQUEST_BASE + 2, accepted_at(2))
            if presence[-1]
            else NO_EVIDENCE
        )
        assert await decide(revisions, oracles) == expected

    @pytest.mark.parametrize(
        ("ga", "expected"),
        [
            ("holds", CodestreamGAEvidence(GA_PROJECT)),
            ("negative", TrackReleaseEvidence(REQUEST_BASE + 7, accepted_at(7))),
        ],
    )
    async def test_single_revision(self, ga: GAOutcome, expected: object) -> None:
        oracles = Oracles({7: True}, ga)

        assert await decide([revision(7)], oracles) == expected
        assert (oracles.asked, oracles.ga_calls) == ([7], 1)

    async def test_unavailable_presence_propagates_without_ga(self) -> None:
        async def present(_: ReleaseRevision) -> bool:
            raise EvidenceUnavailable("http_status")

        ga_calls: list[None] = []

        async def codestream_ga() -> str | None:
            ga_calls.append(None)
            return GA_PROJECT

        with pytest.raises(EvidenceUnavailable) as raised:
            await decide_track_release(
                [revision(1), revision(2)], present=present, codestream_ga=codestream_ga
            )
        assert raised.value.reason_category == "http_status"
        assert ga_calls == []


# ---------------------------------------------------------------------------
# J and track source identity (pure)
# ---------------------------------------------------------------------------


def reaching_revision(n: int, *reach: str) -> ReleaseRevision:
    return ReleaseRevision(
        revision=n,
        srcmd5=build(n),
        request_number=REQUEST_BASE + n,
        accepted_at=accepted_at(n),
        reach=frozenset(reach),
    )


class TestReaching:
    """`J`: the release revisions whose reach contains a Product repository
    (Release Revisions, reach; Track Release Decision)."""

    def test_exact_case_sensitive_equality(self) -> None:
        exact = reaching_revision(1, C, REPOSITORY)
        upper = reaching_revision(2, C, REPOSITORY.upper())
        prefix = reaching_revision(3, C, REPOSITORY.rsplit(":", 1)[0])
        other = reaching_revision(4, C, OTHER_REPOSITORY)

        assert reaching([exact, upper, prefix, other], {REPOSITORY}) == [exact]

    def test_current_and_historical_repositories_in_revision_order(self) -> None:
        historical = reaching_revision(1, HISTORICAL_REPOSITORY)
        neither = reaching_revision(2, OTHER_REPOSITORY)
        current = reaching_revision(3, REPOSITORY, OTHER_REPOSITORY)

        assert reaching(
            [historical, neither, current], {REPOSITORY, HISTORICAL_REPOSITORY}
        ) == [historical, current]

    def test_product_without_repository_has_empty_j(self) -> None:
        assert reaching([reaching_revision(1, REPOSITORY)], frozenset()) == []


class TestIdentityFailure:
    """Track Source, step 1: the bounded reason before any IBS request."""

    @pytest.mark.parametrize(
        ("codestream", "package", "expected"),
        [
            (C, PACKAGE, None),
            (C, "example-1.2+git", None),
            (C, "example package", "invalid_identity"),
            (C, "", "invalid_identity"),
            (C, ".", "invalid_identity"),
            (C, "e" * 254, None),
            (C, "e" * 255, "invalid_identity"),  # `{L}.` is longer than 255
            ("SUSE:SLE 15", PACKAGE, "invalid_identity"),
            ("openSUSE:Leap:15.6:Update", PACKAGE, "outside_suse_namespace"),
            ("suse:SLE-15-SP6:Update", PACKAGE, "outside_suse_namespace"),
            ("SUSE", PACKAGE, "outside_suse_namespace"),
            ("openSUSE:Leap:15.6:Update", "example package", "invalid_identity"),
            ("open SUSE", PACKAGE, "invalid_identity"),
        ],
        ids=[
            "valid",
            "valid-punctuation",
            "package-space",
            "package-empty",
            "package-dot",
            "package-254",
            "package-prefix-too-long",
            "codestream-space",
            "outside-opensuse",
            "outside-lowercase",
            "outside-no-colon",
            "invalid-before-namespace-package",
            "invalid-before-namespace-codestream",
        ],
    )
    def test_reason(self, codestream: str, package: str, expected: str | None) -> None:
        assert identity_failure(codestream, package) == expected


# ---------------------------------------------------------------------------
# Track Source
# ---------------------------------------------------------------------------


class TestTrackSourceIdentity:
    """Track Source, step 1, through `evaluate()`."""

    @pytest.mark.parametrize(
        ("codestream", "package", "reason"),
        [
            ("openSUSE:Leap:15.6:Update", PACKAGE, "outside_suse_namespace"),
            (C, "example package", "invalid_identity"),
            (C, "e" * 255, "invalid_identity"),
            ("SUSE:SLE 15", PACKAGE, "invalid_identity"),
        ],
        ids=["outside-namespace", "package", "package-prefix", "codestream"],
    )
    async def test_fails_every_occurrence_without_request(
        self, fake: ProductIBS, codestream: str, package: str, reason: str
    ) -> None:
        fake.source(C, PACKAGE)

        outcomes = await evaluate(
            occurrence(),
            occurrence(OTHER_CVE, ()),
            codestream=codestream,
            package=package,
        )

        assert outcomes == [EvidenceFailure(reason)] * 2
        assert fake.served == []
        assert fake.server.requests == []

    async def test_invalid_track_source_is_not_named_in_source_info(
        self, fake: ProductIBS
    ) -> None:
        fake.source(C, PACKAGE)
        fake.issues(C, PACKAGE, CURRENT)
        invalid = ["example package", "e" * 255]
        calls: list[Call] = [(C, name, [occurrence()]) for name in invalid]
        calls.append((C, PACKAGE, [occurrence()]))

        results = await evaluate_calls(calls)

        assert results == [
            [EvidenceFailure("invalid_identity")],
            [EvidenceFailure("invalid_identity")],
            [NO_EVIDENCE],
        ]
        assert source_requests(fake) == [[PACKAGE]]


class TestTrackSourceInfo:
    """Track Source, step 2: the source info of `L` in `C`."""

    @pytest.mark.parametrize(
        ("entries", "reason"),
        [
            ((), "missing"),
            ((source_entry(PACKAGE), source_entry(PACKAGE)), "duplicate"),
            (
                (source_entry(PACKAGE, origin_project="SUSE:SLE 15"),),
                "invalid_origin_project",
            ),
            ((source_entry(PACKAGE, error=True),), "upstream_error"),
            ((source_entry(PACKAGE, "not-a-checksum"),), "invalid_srcmd5"),
        ],
        ids=lambda value: value if isinstance(value, str) else None,
    )
    async def test_failed_package_result_fails_every_occurrence(
        self, fake: ProductIBS, entries: tuple[str, ...], reason: str
    ) -> None:
        fake.entries(C, PACKAGE, *entries)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE, ()))

        assert outcomes == [EvidenceFailure(reason)] * 2
        assert kinds(fake) == Counter({"source": 1})

    async def test_valid_sibling_result_remains_usable(self, fake: ProductIBS) -> None:
        fake.source(C, PACKAGE)  # SIBLING_PACKAGE has no entry
        fake.issues(C, PACKAGE, CURRENT, OTHER_CVE)

        results = await evaluate_calls(
            [(C, SIBLING_PACKAGE, [occurrence()]), (C, PACKAGE, [occurrence()])]
        )

        assert results == [[EvidenceFailure("missing")], [NO_EVIDENCE]]
        assert kinds(fake) == Counter({"source": 1, "diff": 1})

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            (status_response(403), "http_status"),
            (status_response(500), "http_status"),
            (raising(httpx.ConnectError("fictional")), "transport"),
            (raising(httpx.ReadTimeout("fictional")), "timeout"),
            (xml_response(MALFORMED), "malformed_xml"),
            (xml_response(b"<collection/>"), "invalid_document"),
            (
                chunked_response([b"<sourceinfolist>"], fail_after=True),
                "interrupted_response",
            ),
        ],
        ids=[
            "http-403",
            "http-500",
            "transport",
            "timeout",
            "malformed",
            "root",
            "interrupted",
        ],
    )
    async def test_failed_request_fails_every_track_source_of_codestream(
        self, fake: ProductIBS, responder: Responder, reason: str
    ) -> None:
        fake.fail_source(C, responder)

        results = await evaluate_calls(
            [
                (C, PACKAGE, [occurrence(), occurrence(OTHER_CVE)]),
                (C, SIBLING_PACKAGE, [occurrence()]),
            ]
        )

        assert results == [[EvidenceFailure(reason)] * 2, [EvidenceFailure(reason)]]
        assert {served.kind for served in fake.served} == {"source"}
        assert {tuple(p) for p in source_requests(fake)} == {(PACKAGE, SIBLING_PACKAGE)}


class TestInheritedPackage:
    """Track Source, step 3: `L` inherited through the project link of `C`."""

    async def test_origin_ga_project_is_decided_by_ga_evidence_alone(
        self, fake: ProductIBS
    ) -> None:
        fake.inherited(C, PACKAGE, GA_PROJECT)
        ga_holds(fake, CVE)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [CodestreamGAEvidence(GA_PROJECT), NO_EVIDENCE]
        assert kinds(fake) == Counter({"source": 2, "meta": 2, "diff": 1})
        assert diffs(fake) == [(f"/source/{GA_PROJECT}/{PACKAGE}", GA_BUILD)]

    async def test_origin_ga_project_without_ga_evidence(
        self, fake: ProductIBS
    ) -> None:
        fake.inherited(C, PACKAGE, GA_PROJECT)
        ga_holds(fake, CVE)
        fake.meta(GA_PROJECT)  # not locked

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert kinds(fake) == Counter({"source": 1, "meta": 2})

    @pytest.mark.parametrize(
        "origin",
        ["SUSE:SLE-15-SP5:Update", "openSUSE:Backports:SLE-15-SP6:Update"],
        ids=["preceding-codestream", "outside-namespace"],
    )
    async def test_other_origin_completes_without_evidence(
        self, fake: ProductIBS, origin: str
    ) -> None:
        fake.inherited(C, PACKAGE, origin)
        ga_holds(fake, CVE)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [NO_EVIDENCE, NO_EVIDENCE]
        assert kinds(fake) == Counter({"source": 1, "meta": 1})
        assert meta_paths(fake) == [f"/source/{C}/_meta"]

    async def test_codestream_without_ga_project(self, fake: ProductIBS) -> None:
        fake.inherited(C, PACKAGE, GA_PROJECT)
        fake.meta(C)

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert kinds(fake) == Counter({"source": 1, "meta": 1})

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [(status_response(404), "not_found"), (status_response(403), "http_status")],
        ids=["not-found", "forbidden"],
    )
    async def test_incomplete_codestream_metadata_fails(
        self, fake: ProductIBS, responder: Responder, reason: str
    ) -> None:
        fake.inherited(C, PACKAGE, GA_PROJECT)
        fake.meta_responder(C, responder)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason)] * 2
        assert kinds(fake) == Counter({"source": 1, "meta": 1})


class TestCurrentState:
    """Track Source, step 4: the current expanded state must carry `X`."""

    async def test_without_cve_completes_without_history(
        self, fake: ProductIBS
    ) -> None:
        fake.source(C, PACKAGE)
        fake.issues(C, PACKAGE, CURRENT, OTHER_CVE)

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert kinds(fake) == Counter({"source": 1, "diff": 1})
        assert diffs(fake) == [codestream_diff(CURRENT)]

    async def test_mixed_occurrences_of_one_track_source(
        self, fake: ProductIBS
    ) -> None:
        first = rr(1, REPOSITORY)
        script_track(fake, [(first, (CVE,))])

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [released(first), NO_EVIDENCE]
        assert kinds(fake)["history"] == 1

    async def test_later_failure_keeps_completed_outcome(
        self, fake: ProductIBS
    ) -> None:
        fake.source(C, PACKAGE)
        fake.issues(C, PACKAGE, CURRENT, CVE)
        fake.history_responder(C, PACKAGE, status_response(404))

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure("not_found"), NO_EVIDENCE]

    async def test_failed_current_issue_set_fails_every_occurrence(
        self, fake: ProductIBS
    ) -> None:
        fake.source(C, PACKAGE)
        fake.diff(C, PACKAGE, CURRENT, status_response(403))

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure("http_status")] * 2
        assert kinds(fake) == Counter({"source": 1, "diff": 1})


# ---------------------------------------------------------------------------
# Release Revisions
# ---------------------------------------------------------------------------


class TestReleaseRevisions:
    """Release revisions: accepted requests with a matching
    `maintenance_release` action of `L` into `C`."""

    async def test_only_exact_matching_actions_make_release_revisions(
        self, fake: ProductIBS
    ) -> None:
        matching = rr(1, REPOSITORY)
        case_different = rr(2, REPOSITORY, package="Example")
        other_codestream = rr(3, REPOSITORY, codestream=OTHER_CODESTREAM)
        sibling = rr(4, REPOSITORY, package=SIBLING_PACKAGE)
        # X is absent only in the build of the matching release, so any
        # non-matching release counted as a release revision would be the
        # Product's last build carrying X.
        script_track(
            fake,
            [
                (matching, ()),
                (case_different, (CVE,)),
                (other_codestream, (CVE,)),
                (sibling, (CVE,)),
            ],
            collected=[matching, case_different],
        )
        fake.request(other_codestream.number, other_codestream.document())
        fake.request(sibling.number, sibling.document())

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert diffs(fake) == [codestream_diff(CURRENT), codestream_diff(build(1))]

    async def test_revision_without_request_number_is_skipped(
        self, fake: ProductIBS
    ) -> None:
        second = rr(2, REPOSITORY)
        script_track(fake, [(None, (CVE,)), (second, (CVE,)), (None, ())])

        assert await evaluate(occurrence()) == [released(second)]
        assert diffs(fake) == [codestream_diff(CURRENT), codestream_diff(build(2))]
        assert fake.of("request") == []

    async def test_point_detail_accepted_is_a_release_revision(
        self, fake: ProductIBS
    ) -> None:
        first = rr(1, REPOSITORY)
        script_track(fake, [(first, (CVE,))], collected=())
        fake.request(first.number, first.document())

        assert await evaluate(occurrence()) == [released(first)]
        assert [s.path for s in fake.of("request")] == [f"/request/{first.number}"]

    @pytest.mark.parametrize("state", [IBSRequestState.NEW, IBSRequestState.REVIEW])
    async def test_point_detail_in_progress_fails_remaining_occurrences(
        self, fake: ProductIBS, state: IBSRequestState
    ) -> None:
        first = rr(1, REPOSITORY)
        # The request in progress reaches only another Product.
        pending = rr(2, OTHER_REPOSITORY, state=state)
        script_track(fake, [(first, (CVE,)), (pending, (CVE,))], collected=[first])
        fake.request(pending.number, pending.document())

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure("release_in_progress"), NO_EVIDENCE]
        assert len(fake.of("request")) == 1

    @pytest.mark.parametrize(
        "closed",
        [
            rr(2, REPOSITORY, state=IBSRequestState.DECLINED),
            rr(2, REPOSITORY, state=IBSRequestState.REVOKED),
            rr(2, REPOSITORY, state=IBSRequestState.DELETED),
            rr(
                2,
                REPOSITORY,
                state=IBSRequestState.SUPERSEDED,
                superseded_by=REQUEST_BASE + 9,
            ),
            rr(2, REPOSITORY, package=SIBLING_PACKAGE),
        ],
        ids=["declined", "revoked", "deleted", "superseded", "accepted-no-match"],
    )
    async def test_point_detail_without_release_is_not_a_release_revision(
        self, fake: ProductIBS, closed: Release
    ) -> None:
        first = rr(1, REPOSITORY)
        script_track(fake, [(first, ()), (closed, (CVE,))], collected=[first])
        fake.request(closed.number, closed.document())

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert codestream_diff(build(2)) not in diffs(fake)

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            (status_response(404), "not_found"),
            (xml_response(MALFORMED), "malformed_xml"),
            (
                xml_response(request_document(REQUEST_BASE + 1, "frozen")),
                "invalid_state",
            ),
            (
                xml_response(request_document(REQUEST_BASE + 2, ACCEPTED)),
                "invalid_document",
            ),
        ],
        ids=["not-found", "malformed", "unknown-state", "other-id"],
    )
    async def test_incomplete_point_detail_fails_remaining_occurrences(
        self, fake: ProductIBS, responder: Responder, reason: str
    ) -> None:
        first = rr(1, REPOSITORY)
        script_track(fake, [(first, (CVE,))], collected=())
        fake.request_responder(first.number, responder)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]

    @pytest.mark.parametrize(
        "unresolved",
        [
            Action(
                type=IBSRequestActionType.MAINTENANCE_RELEASE.value,
                source_project="SUSE:Maintenance:84001",
                source_package=f"{PACKAGE}.SUSE_SLE-15-SP6_Update",
                target_project=C,
                target_package=f"{PACKAGE}.84999",
            ),
            Action(
                type=IBSRequestActionType.MAINTENANCE_RELEASE.value,
                source_project="SUSE:Maintenance:REQUEST:84998",
                source_package=f"{PACKAGE}.SUSE_SLE-15-SP6_Update",
                target_project=C,
                target_package=f"{PACKAGE}.84998",
            ),
            Action(
                type=IBSRequestActionType.MAINTENANCE_RELEASE.value,
                source_project="openSUSE:Maintenance:84997",
                source_package=f"{PACKAGE}.SUSE_SLE-15-SP6_Update",
                target_project=C,
                target_package=f"{PACKAGE}.84997",
            ),
        ],
        ids=["incident-mismatch", "staging-source", "redacted-source"],
    )
    async def test_unresolved_action_fails_remaining_occurrences(
        self, fake: ProductIBS, unresolved: Action
    ) -> None:
        first = rr(1, REPOSITORY, extra=(unresolved,))
        script_track(fake, [(first, (CVE,))])

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure("unresolved_action"), NO_EVIDENCE]

    @pytest.mark.parametrize(
        "state",
        [
            IBSRequestState.DECLINED,
            IBSRequestState.REVOKED,
            IBSRequestState.DELETED,
        ],
        ids=str,
    )
    async def test_unresolved_action_of_a_closed_request_fails_too(
        self, fake: ProductIBS, state: IBSRequestState
    ) -> None:
        """Release Revisions: "A request with an unresolved action for `L`
        in `C` ... makes the evaluation incomplete", whatever its state."""
        first = rr(1, REPOSITORY)
        unresolved = Action(
            type=IBSRequestActionType.MAINTENANCE_RELEASE.value,
            source_project="SUSE:Maintenance:84001",
            source_package=f"{PACKAGE}.SUSE_SLE-15-SP6_Update",
            target_project=C,
            target_package=f"{PACKAGE}.84999",
        )
        closed = rr(2, REPOSITORY, state=state, extra=(unresolved,))
        script_track(fake, [(first, (CVE,)), (closed, (CVE,))], collected=[first])
        fake.request(closed.number, closed.document())

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure("unresolved_action"), NO_EVIDENCE]

    async def test_several_revisions_of_one_request(self, fake: ProductIBS) -> None:
        first = rr(1, REPOSITORY)
        repeated = rr(2, REPOSITORY)
        script_track(fake, [(first, ()), (repeated, (CVE,)), (repeated, (CVE,))])

        assert await evaluate(occurrence()) == [released(repeated)]
        assert diffs(fake) == [
            codestream_diff(CURRENT),
            codestream_diff(build(3)),
            codestream_diff(build(2)),
            codestream_diff(build(1)),
        ]
        assert fake.of("meta") == []

    async def test_several_revisions_of_one_request_from_the_first_build(
        self, fake: ProductIBS
    ) -> None:
        repeated = rr(2, REPOSITORY)
        script_track(fake, [(repeated, (CVE,)), (repeated, (CVE,))])

        assert await evaluate(occurrence()) == [released(repeated)]

    @pytest.mark.parametrize(
        ("collection", "reason"),
        [
            (
                lambda fake, first: fake.collection(PACKAGE, [first], matches=2),
                "count_mismatch",
            ),
            (
                lambda fake, first: fake.collection_responder(
                    PACKAGE, status_response(404)
                ),
                "not_found",
            ),
            (
                lambda fake, first: fake.collection(
                    PACKAGE, [first, rr(5, REPOSITORY, state=IBSRequestState.NEW)]
                ),
                "invalid_entry",
            ),
            (
                lambda fake, first: fake.collection_responder(
                    PACKAGE, xml_response(MALFORMED)
                ),
                "malformed_xml",
            ),
        ],
        ids=["count-mismatch", "not-found", "entry-state", "malformed"],
    )
    async def test_incomplete_collection_fails_remaining_occurrences(
        self,
        fake: ProductIBS,
        collection: Callable[[ProductIBS, Release], None],
        reason: str,
    ) -> None:
        first = rr(1, REPOSITORY)
        script_track(fake, [(first, (CVE,))])
        collection(fake, first)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]

    @pytest.mark.parametrize(
        ("entries", "reason"),
        [
            (None, "not_found"),
            ([], "history_unavailable"),
            ([(1, build(1), None), (3, build(3), None)], "history_unavailable"),
            ([(2, build(2), None), (3, build(3), None)], "history_unavailable"),
            ([(2, build(2), None), (1, build(1), None)], "invalid_entry"),
        ],
        ids=["not-found", "empty", "gap", "not-from-1", "descending"],
    )
    async def test_incomplete_history_fails_remaining_occurrences(
        self,
        fake: ProductIBS,
        entries: list[tuple[int, str, int | None]] | None,
        reason: str,
    ) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,))])
        if entries is None:
            fake.history_responder(C, PACKAGE, status_response(404))
        else:
            fake.history(C, PACKAGE, entries)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]


# ---------------------------------------------------------------------------
# Reach
# ---------------------------------------------------------------------------


class TestReach:
    """The reach of a release revision and the Product repositories."""

    async def test_patchinfo_target_reaches_the_product(self, fake: ProductIBS) -> None:
        first = rr(1, OTHER_REPOSITORY, REPOSITORY)
        script_track(fake, [(first, (CVE,))])

        assert await evaluate(occurrence()) == [released(first)]

    @pytest.mark.parametrize("ga", [True, False], ids=["ga", "no-ga"])
    async def test_release_that_reached_only_other_products(
        self, fake: ProductIBS, ga: bool
    ) -> None:
        script_track(fake, [(rr(1, OTHER_REPOSITORY, REPOSITORY.upper()), (CVE,))])
        if ga:
            ga_holds(fake, CVE)

        outcome = await evaluate(occurrence())

        assert outcome == [CodestreamGAEvidence(GA_PROJECT) if ga else NO_EVIDENCE]
        assert codestream_diff(build(1)) not in diffs(fake)

    async def test_product_without_repository(self, fake: ProductIBS) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,))])
        ga_holds(fake, CVE)

        assert await evaluate(occurrence(repositories=())) == [
            CodestreamGAEvidence(GA_PROJECT)
        ]
        assert codestream_diff(build(1)) not in diffs(fake)

    async def test_current_and_historical_repositories(self, fake: ProductIBS) -> None:
        historical = rr(1, HISTORICAL_REPOSITORY)
        current = rr(2, REPOSITORY)
        script_track(fake, [(historical, (CVE,)), (current, (CVE,))])

        outcomes = await evaluate(
            occurrence(repositories=(REPOSITORY, HISTORICAL_REPOSITORY)),
            occurrence(repositories=(REPOSITORY,)),
        )

        assert outcomes == [released(historical), released(current)]


# ---------------------------------------------------------------------------
# Track Release Decision over IBS
# ---------------------------------------------------------------------------


class TestTrackReleaseDecision:
    """The Track Release Decision through `evaluate()`."""

    async def test_last_build_without_cve(self, fake: ProductIBS) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,)), (rr(2, REPOSITORY), ())])
        ga_holds(fake, CVE)

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert codestream_diff(build(1)) not in diffs(fake)
        assert fake.of("meta") == []

    async def test_skipped_release_does_not_start_the_run(
        self, fake: ProductIBS
    ) -> None:
        last = rr(3, REPOSITORY)
        script_track(
            fake,
            [
                (rr(1, REPOSITORY), ()),
                (rr(2, OTHER_REPOSITORY), (CVE,)),
                (last, (CVE,)),
            ],
        )

        assert await evaluate(occurrence()) == [released(last)]
        assert codestream_diff(build(2)) not in diffs(fake)
        assert fake.of("meta") == []

    async def test_reference_removed_and_added_again_outside_the_product(
        self, fake: ProductIBS
    ) -> None:
        first = rr(1, REPOSITORY)
        script_track(
            fake,
            [
                (first, (CVE,)),
                (rr(2, OTHER_REPOSITORY), ()),
                (rr(3, OTHER_REPOSITORY), (CVE,)),
            ],
        )

        assert await evaluate(occurrence()) == [released(first)]

    async def test_reference_removed_and_added_again_inside_the_product(
        self, fake: ProductIBS
    ) -> None:
        restored = rr(3, REPOSITORY)
        script_track(
            fake,
            [(rr(1, REPOSITORY), (CVE,)), (rr(2, REPOSITORY), ()), (restored, (CVE,))],
        )
        ga_holds(fake, CVE)

        assert await evaluate(occurrence()) == [released(restored)]
        assert codestream_diff(build(1)) not in diffs(fake)
        assert fake.of("meta") == []

    async def test_run_from_the_first_build_with_ga_evidence(
        self, fake: ProductIBS
    ) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,)), (rr(2, REPOSITORY), (CVE,))])
        ga_holds(fake, CVE)

        assert await evaluate(occurrence()) == [CodestreamGAEvidence(GA_PROJECT)]

    @pytest.mark.parametrize(
        ("fault", "reason"),
        [
            (
                lambda fake: fake.meta_responder(C, status_response(404)),
                "not_found",
            ),
            (
                lambda fake: fake.meta_responder(GA_PROJECT, status_response(403)),
                "http_status",
            ),
            (
                lambda fake: fake.diff(
                    GA_PROJECT, PACKAGE, GA_BUILD, xml_response(MALFORMED)
                ),
                "malformed_xml",
            ),
        ],
        ids=["codestream-meta", "ga-meta", "ga-diff"],
    )
    async def test_incomplete_ga_evaluation_in_step_3_fails(
        self,
        fake: ProductIBS,
        fault: Callable[[ProductIBS], None],
        reason: str,
    ) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,))])
        ga_holds(fake, CVE)
        fault(fake)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]

    async def test_incomplete_ga_evaluation_is_not_needed_after_the_first_build(
        self, fake: ProductIBS
    ) -> None:
        second = rr(2, REPOSITORY)
        script_track(fake, [(rr(1, REPOSITORY), ()), (second, (CVE,))])
        fake.meta_responder(C, status_response(404))

        assert await evaluate(occurrence()) == [released(second)]
        assert fake.of("meta") == []


# ---------------------------------------------------------------------------
# Codestream GA Evidence
# ---------------------------------------------------------------------------


def ga_scenario(
    fake: ProductIBS,
    *,
    links: Sequence[str] = (GA_PROJECT,),
    locked: bool = True,
    entries: Sequence[str] | None = None,
    cves: Sequence[str] = (CVE,),
) -> None:
    """A track source with an empty `J` whose GA evaluation is decided by
    the metadata of `C` (`links`) and of `GA_PROJECT` (`locked`), the
    source-info `entries` of `PACKAGE` in `GA_PROJECT` (one self-contained
    entry at `GA_BUILD` by default), and the issue set of `GA_BUILD`."""
    script_track(fake, [(None, (CVE,))])
    fake.meta(C, *links)
    fake.meta(GA_PROJECT, locked=locked)
    fake.entries(
        GA_PROJECT,
        PACKAGE,
        *((source_entry(PACKAGE, GA_BUILD),) if entries is None else entries),
    )
    fake.issues(GA_PROJECT, PACKAGE, GA_BUILD, *cves)


def raw_entry(attributes: str = "", inner: str = "") -> str:
    return (
        f'<sourceinfo package="{PACKAGE}" srcmd5="{GA_BUILD}" {attributes}>'
        f"{inner}</sourceinfo>"
    )


class TestCodestreamGAEvidence:
    """Codestream GA Evidence conditions 1-4 and their incomplete inputs."""

    async def test_holds(self, fake: ProductIBS) -> None:
        ga_scenario(fake)

        assert await evaluate(occurrence()) == [CodestreamGAEvidence(GA_PROJECT)]
        assert meta_paths(fake) == [f"/source/{C}/_meta", f"/source/{GA_PROJECT}/_meta"]
        assert source_requests(fake, GA_PROJECT) == [[PACKAGE]]
        assert diffs(fake)[-1] == (f"/source/{GA_PROJECT}/{PACKAGE}", GA_BUILD)

    @pytest.mark.parametrize(
        ("scenario", "metas"),
        [
            ({"links": ()}, 1),
            ({"links": (GA_PROJECT, "SUSE:SLE-15-SP6:GA:Extra")}, 1),
            ({"links": ("openSUSE:Leap:15.6",)}, 1),
            ({"locked": False}, 2),
            (
                {
                    "entries": (
                        raw_entry(
                            inner="<originproject>SUSE:SLE-15:GA</originproject>"
                        ),
                    )
                },
                2,
            ),
            ({"entries": (source_entry(PACKAGE, GA_BUILD, lsrcmd5=True),)}, 2),
            ({"entries": (source_entry(PACKAGE, GA_BUILD, linked=True),)}, 2),
            ({"entries": (raw_entry('lsrcmd5=""'),)}, 2),
            ({"entries": (raw_entry(inner="<linked/>"),)}, 2),
            ({"entries": (source_entry(PACKAGE, error=True),)}, 2),
            ({"cves": (OTHER_CVE,)}, 2),
            ({"cves": ()}, 2),
        ],
        ids=[
            "no-link",
            "several-links",
            "link-outside-namespace",
            "unlocked",
            "inherited",
            "lsrcmd5",
            "linked",
            "malformed-lsrcmd5",
            "malformed-linked",
            "error-bearing",
            "cve-missing",
            "empty-issue-set",
        ],
    )
    async def test_unmet_condition_is_a_complete_negative(
        self, fake: ProductIBS, scenario: dict[str, object], metas: int
    ) -> None:
        ga_scenario(fake, **scenario)  # type: ignore[arg-type]

        assert await evaluate(occurrence()) == [NO_EVIDENCE]
        assert len(fake.of("meta")) == metas

    @pytest.mark.parametrize(
        ("fault", "reason"),
        [
            (lambda fake: fake.entries(GA_PROJECT, PACKAGE), "missing"),
            (
                lambda fake: fake.entries(
                    GA_PROJECT,
                    PACKAGE,
                    source_entry(PACKAGE, GA_BUILD),
                    source_entry(PACKAGE, GA_BUILD),
                ),
                "duplicate",
            ),
            (
                lambda fake: fake.entries(
                    GA_PROJECT,
                    PACKAGE,
                    raw_entry(inner="<originproject>SUSE:GA one</originproject>"),
                ),
                "invalid_origin_project",
            ),
            (
                lambda fake: fake.entries(
                    GA_PROJECT, PACKAGE, source_entry(PACKAGE, "0" * 31)
                ),
                "invalid_srcmd5",
            ),
            (lambda fake: fake.meta_responder(C, status_response(404)), "not_found"),
            (
                lambda fake: fake.meta_responder(C, xml_response(INVALID_LINK_META)),
                "invalid_entry",
            ),
            (
                lambda fake: fake.meta_responder(GA_PROJECT, status_response(404)),
                "not_found",
            ),
            (
                lambda fake: fake.meta_responder(GA_PROJECT, status_response(403)),
                "http_status",
            ),
            (
                lambda fake: fake.fail_source(GA_PROJECT, status_response(403)),
                "http_status",
            ),
            (
                lambda fake: fake.fail_source(GA_PROJECT, xml_response(MALFORMED)),
                "malformed_xml",
            ),
            (
                lambda fake: fake.diff(
                    GA_PROJECT, PACKAGE, GA_BUILD, status_response(500)
                ),
                "http_status",
            ),
            (
                lambda fake: fake.diff(
                    GA_PROJECT, PACKAGE, GA_BUILD, xml_response(MALFORMED)
                ),
                "malformed_xml",
            ),
        ],
        ids=[
            "entry-missing",
            "entry-duplicate",
            "entry-invalid-origin",
            "entry-invalid-srcmd5",
            "codestream-meta-not-found",
            "codestream-meta-invalid-link",
            "ga-meta-not-found",
            "ga-meta-forbidden",
            "ga-source-forbidden",
            "ga-source-malformed",
            "ga-diff-server-error",
            "ga-diff-malformed",
        ],
    )
    async def test_incomplete_evaluation_fails(
        self,
        fake: ProductIBS,
        fault: Callable[[ProductIBS], None],
        reason: str,
    ) -> None:
        ga_scenario(fake)
        fault(fake)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]

    async def test_kept_for_the_invocation_across_track_sources(
        self, fake: ProductIBS
    ) -> None:
        sibling_build = checksum("product-track-ga-sibling")
        for package in (PACKAGE, SIBLING_PACKAGE):
            script_track(fake, [(None, ())], package=package, current=(CVE, OTHER_CVE))
        ga_holds(fake, CVE, OTHER_CVE)
        fake.self_contained(GA_PROJECT, SIBLING_PACKAGE, sibling_build)
        fake.issues(GA_PROJECT, SIBLING_PACKAGE, sibling_build, CVE)

        results = await evaluate_calls(
            [
                (C, PACKAGE, [occurrence(), occurrence(OTHER_CVE)]),
                (C, SIBLING_PACKAGE, [occurrence(), occurrence(OTHER_CVE)]),
            ]
        )

        ga = CodestreamGAEvidence(GA_PROJECT)
        assert results == [[ga, ga], [ga, NO_EVIDENCE]]
        assert sorted(meta_paths(fake)) == sorted(
            [f"/source/{C}/_meta", f"/source/{GA_PROJECT}/_meta"]
        )
        assert source_requests(fake, GA_PROJECT) == [[PACKAGE], [SIBLING_PACKAGE]]
        ga_diffs = [d for d in diffs(fake) if d[0].startswith(f"/source/{GA_PROJECT}/")]
        assert ga_diffs == [
            (f"/source/{GA_PROJECT}/{PACKAGE}", GA_BUILD),
            (f"/source/{GA_PROJECT}/{SIBLING_PACKAGE}", sibling_build),
        ]

    async def test_kept_for_the_invocation_across_codestreams(
        self, fake: ProductIBS
    ) -> None:
        for codestream in (C, OTHER_CODESTREAM):
            script_track(fake, [(None, ())], codestream=codestream)
            ga_holds(fake, CVE, codestream=codestream)

        results = await evaluate_calls(
            [(C, PACKAGE, [occurrence()]), (OTHER_CODESTREAM, PACKAGE, [occurrence()])]
        )

        assert results == [[CodestreamGAEvidence(GA_PROJECT)]] * 2
        assert sorted(meta_paths(fake)) == sorted(
            [
                f"/source/{C}/_meta",
                f"/source/{OTHER_CODESTREAM}/_meta",
                f"/source/{GA_PROJECT}/_meta",
            ]
        )
        assert source_requests(fake, GA_PROJECT) == [[PACKAGE]]
        assert [d for d in diffs(fake) if d[1] == GA_BUILD] == [
            (f"/source/{GA_PROJECT}/{PACKAGE}", GA_BUILD)
        ]


# ---------------------------------------------------------------------------
# IBS failures
# ---------------------------------------------------------------------------


class TestIBSFailures:
    """IBS Evidence Outcomes and Error Handling: every failure kind fails
    only the occurrences whose decision requires the result."""

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            (raising(httpx.ConnectError("fictional")), "transport"),
            (raising(httpx.ReadTimeout("fictional")), "timeout"),
            (status_response(403), "http_status"),
            (status_response(500), "http_status"),
            (status_response(404), "not_found"),
            (xml_response(MALFORMED), "malformed_xml"),
        ],
        ids=["transport", "timeout", "http-403", "http-500", "not-found", "malformed"],
    )
    async def test_history_failure(
        self, fake: ProductIBS, responder: Responder, reason: str
    ) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,))])
        fake.history_responder(C, PACKAGE, responder)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            (xml_response(MALFORMED), "malformed_xml"),
            (xml_response(b"<other/>"), "invalid_document"),
            (xml_response(diff_document("<issue tracker='cve'/>")), "invalid_issue"),
            (status_response(500), "http_status"),
        ],
        ids=["malformed", "root", "issue", "server-error"],
    )
    async def test_revision_issue_set_failure(
        self, fake: ProductIBS, responder: Responder, reason: str
    ) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,)), (rr(2, OTHER_REPOSITORY), ())])
        fake.diff(C, PACKAGE, build(1), responder)

        outcomes = await evaluate(
            occurrence(), occurrence(repositories=(OTHER_REPOSITORY,))
        )

        assert outcomes == [EvidenceFailure(reason), NO_EVIDENCE]

    async def test_missing_credentials_fail_without_http_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = install_product_ibs(monkeypatch, configured=False)
        script_track(fake, [(rr(1, REPOSITORY), (CVE,))])
        script_track(fake, [(None, ())], codestream=OTHER_CODESTREAM)

        results = await evaluate_calls(
            [
                (C, PACKAGE, [occurrence(), occurrence(OTHER_CVE)]),
                (OTHER_CODESTREAM, PACKAGE, [occurrence()]),
            ]
        )

        failure = EvidenceFailure("ibs_credentials")
        assert results == [[failure, failure], [failure]]
        assert fake.server.requests == []

    @pytest.mark.parametrize(
        ("configure", "reason"),
        [
            (lambda fake: setattr(fake.server, "reject_signatures", True), None),
            (
                lambda fake: setattr(fake.server, "challenges", ['Basic realm="x"']),
                "unsupported_challenge",
            ),
        ],
        ids=["signature-rejected", "unsupported-challenge"],
    )
    async def test_rejected_authentication(
        self,
        fake: ProductIBS,
        configure: Callable[[ProductIBS], None],
        reason: str | None,
    ) -> None:
        script_track(fake, [(rr(1, REPOSITORY), (CVE,))])
        configure(fake)

        outcomes = await evaluate(occurrence(), occurrence(OTHER_CVE))

        expected = EvidenceFailure(reason or "signature_rejected")
        assert outcomes == [expected, expected]
        assert fake.served == []

    async def test_failed_track_source_leaves_a_later_one_unaffected(
        self, fake: ProductIBS
    ) -> None:
        sibling_release = rr(1, REPOSITORY, package=SIBLING_PACKAGE)
        script_track(fake, [(rr(2, REPOSITORY), (CVE,))])
        fake.history_responder(C, PACKAGE, status_response(403))
        script_track(fake, [(sibling_release, (CVE,))], package=SIBLING_PACKAGE)

        results = await evaluate_calls(
            [(C, PACKAGE, [occurrence()]), (C, SIBLING_PACKAGE, [occurrence()])]
        )

        assert results == [
            [EvidenceFailure("http_status")],
            [released(sibling_release)],
        ]


# ---------------------------------------------------------------------------
# Reuse and Cost
# ---------------------------------------------------------------------------


class TestReuseAndCost:
    """Each IBS result at most once per reuse key within one invocation."""

    async def test_source_info_once_per_codestream_naming_every_package(
        self, fake: ProductIBS
    ) -> None:
        for package in (PACKAGE, SIBLING_PACKAGE):
            fake.source(C, package)
            fake.issues(C, package, CURRENT, OTHER_CVE)

        results = await evaluate_calls(
            [(C, SIBLING_PACKAGE, [occurrence()]), (C, PACKAGE, [occurrence()])],
            track_sources=[
                (C, SIBLING_PACKAGE),
                (C, PACKAGE),
                (C, "example package"),
                (OTHER_CODESTREAM, PACKAGE),
            ],
        )

        assert results == [[NO_EVIDENCE], [NO_EVIDENCE]]
        [requested] = source_requests(fake)
        assert sorted(requested) == [PACKAGE, SIBLING_PACKAGE]
        assert len(requested) == 2
        assert source_requests(fake, OTHER_CODESTREAM) == []
        # The same checksum of another package is that package's issue set.
        assert sorted(diffs(fake)) == [
            codestream_diff(CURRENT, PACKAGE),
            codestream_diff(CURRENT, SIBLING_PACKAGE),
        ]

    async def test_issue_set_once_per_checksum_within_a_track_source(
        self, fake: ProductIBS
    ) -> None:
        first = rr(1, REPOSITORY, OTHER_REPOSITORY)
        script_track(fake, [(first, (CVE,))], current=(CVE, OTHER_CVE))

        outcomes = await evaluate(
            occurrence(),
            occurrence(repositories=(OTHER_REPOSITORY,)),
            occurrence(OTHER_CVE),
        )

        assert outcomes == [released(first), released(first), NO_EVIDENCE]
        assert diffs(fake) == [codestream_diff(CURRENT), codestream_diff(build(1))]
        assert meta_paths(fake) == [f"/source/{C}/_meta"]

    def shared_release(self) -> Release:
        """A release request that releases `PACKAGE` and `SIBLING_PACKAGE`."""
        base = rr(1, REPOSITORY)
        return rr(
            1,
            REPOSITORY,
            extra=(release(SIBLING_PACKAGE, base.incident_number, codestream=C),),
        )

    async def test_point_detail_once_per_request_number(self, fake: ProductIBS) -> None:
        shared = self.shared_release()
        for package in (PACKAGE, SIBLING_PACKAGE):
            script_track(fake, [(shared, (CVE,))], package=package, collected=())
        fake.request(shared.number, shared.document())

        results = await evaluate_calls(
            [(C, PACKAGE, [occurrence()]), (C, SIBLING_PACKAGE, [occurrence()])]
        )

        assert results == [[released(shared)], [released(shared)]]
        assert len(fake.of("request")) == 1
        assert len(fake.of("meta")) == 1

    @pytest.mark.parametrize(
        "fault",
        [
            lambda fake, number: fake.request_responder(number, status_response(403)),
            lambda fake, number: fake.meta_responder(C, status_response(403)),
        ],
        ids=["point-detail", "metadata"],
    )
    async def test_failed_result_is_not_requested_again(
        self, fake: ProductIBS, fault: Callable[[ProductIBS, int], None]
    ) -> None:
        shared = self.shared_release()
        for package in (PACKAGE, SIBLING_PACKAGE):
            script_track(fake, [(shared, (CVE,))], package=package, collected=())
        fake.request(shared.number, shared.document())
        fault(fake, shared.number)

        results = await evaluate_calls(
            [(C, PACKAGE, [occurrence()]), (C, SIBLING_PACKAGE, [occurrence()])]
        )

        assert results == [[EvidenceFailure("http_status")]] * 2
        assert len(fake.of("request")) == 1
        assert len(fake.of("meta")) <= 1

    async def test_constant_cost_of_a_track_source(self, fake: ProductIBS) -> None:
        script_track(
            fake,
            [
                (None, ()),
                (rr(1, REPOSITORY), (CVE,)),
                (rr(2, OTHER_REPOSITORY), ()),
                (rr(3, REPOSITORY), ()),
            ],
        )

        outcomes = await evaluate(
            occurrence(),
            occurrence(repositories=(REPOSITORY, HISTORICAL_REPOSITORY)),
            occurrence(repositories=(OTHER_REPOSITORY,)),
        )

        assert outcomes == [NO_EVIDENCE] * 3
        # history + collection + source info + current issue set + one issue
        # set per distinct last build m (revisions 4 and 3).
        assert kinds(fake) == Counter(
            {"history": 1, "collection": 1, "source": 1, "diff": 3}
        )
        assert sorted(diffs(fake)) == sorted(
            [
                codestream_diff(CURRENT),
                codestream_diff(build(4)),
                codestream_diff(build(3)),
            ]
        )
        # Every issue set is the expanded diff from the empty tree.
        for served in fake.of("diff"):
            assert served.params["orev"] == "0"
            assert served.params["expand"] == "1"

    async def test_source_info_is_partitioned_by_at_most_100_packages(
        self, fake: ProductIBS
    ) -> None:
        """IBS answers HTTP 414 to a source-info URL naming several hundred
        packages: the codestream's packages are requested in code-point
        order, at most 100 per request, each package exactly once and each
        partition once, and a failed partition fails only its packages."""
        names = [f"example-{n:03d}" for n in range(205)]
        for name in names[:100] + names[200:]:
            fake.source(C, name)
            fake.issues(C, name, CURRENT, OTHER_CVE)
        fake.fail_source_for(C, names[100], status_response(403))

        results = await evaluate_calls(
            [(C, name, [occurrence()]) for name in (names[0], names[150], names[204])],
            track_sources=[(C, name) for name in reversed(names)],
        )

        assert results == [
            [NO_EVIDENCE],
            [EvidenceFailure("http_status")],
            [NO_EVIDENCE],
        ]
        assert source_requests(fake) == [names[:100], names[100:200], names[200:]]


# ---------------------------------------------------------------------------
# Request Delay
# ---------------------------------------------------------------------------


def record_sleeps(monkeypatch: pytest.MonkeyPatch, fake: ProductIBS) -> list[str]:
    """Interleave `"sleep:<delay>"` for every request-delay sleep with the
    `"ibs:<kind>"` events of the served requests."""
    events: list[str] = []
    fake.events = events

    async def sleep(delay: float) -> None:
        events.append(f"sleep:{delay}")

    monkeypatch.setattr(
        ibs_product_download,
        "asyncio",
        SimpleNamespace(Lock=asyncio.Lock, sleep=sleep),
    )
    return events


def every_operation(fake: ProductIBS) -> TrackSourceOccurrence:
    """A track source whose decision uses every IBS operation once: source
    info, two issue sets of `C`, history, collection, point detail, two
    metadata, GA source info, and the GA issue set."""
    first = rr(1, REPOSITORY)
    script_track(fake, [(first, (CVE,))], collected=())
    fake.request(first.number, first.document())
    ga_holds(fake, CVE)
    return occurrence()


class TestRequestDelay:
    """Fetcher: Request Delay for the IBS requests of the IBS stage."""

    def test_downloads_take_a_delay_or_a_shared_spacer_not_both(self) -> None:
        """One spacing state per invocation: the repository downloads reject
        their own delay next to the caller's shared spacer."""
        with pytest.raises(ValueError, match="not both"):
            ibs_product_download.ProductRepositoryDownloads(
                httpx.AsyncClient(), [], request_delay=0.5, spacer=RequestSpacer()
            )

    async def test_every_request_after_the_first_waits_once(
        self, fake: ProductIBS, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = record_sleeps(monkeypatch, fake)
        target = every_operation(fake)

        outcomes = await evaluate(target, spacer=RequestSpacer(0.5))

        assert outcomes == [CodestreamGAEvidence(GA_PROJECT)]
        operations = len(fake.served)
        assert operations == 10
        # The unsigned and signed attempts of the first operation are one
        # request.
        assert len(fake.server.requests) == operations + 1
        assert events[0].startswith("ibs:")
        assert events[1::2] == ["sleep:0.5"] * (operations - 1)
        assert all(event.startswith("ibs:") for event in events[::2])
        assert len(events) == 2 * operations - 1

    async def test_no_wait_for_a_zero_delay(
        self, fake: ProductIBS, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = record_sleeps(monkeypatch, fake)

        await evaluate(every_operation(fake), spacer=RequestSpacer(0.0))

        assert [e for e in events if e.startswith("sleep:")] == []
        assert len(events) == 10

    async def test_spacer_shared_with_earlier_requests_waits_before_the_first(
        self, fake: ProductIBS, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events = record_sleeps(monkeypatch, fake)
        spacer = RequestSpacer(0.5)
        await spacer.wait()  # an earlier repository request
        assert events == []

        await evaluate(every_operation(fake), spacer=spacer)

        assert events[0::2] == ["sleep:0.5"] * 10
        assert all(event.startswith("ibs:") for event in events[1::2])
        assert len(events) == 20


# ---------------------------------------------------------------------------
# Issue rules
# ---------------------------------------------------------------------------

ISSUE_CASES: Final = [
    pytest.param((issue(CVE),), True, id="added"),
    pytest.param((issue(CVE, state="changed"),), True, id="changed"),
    pytest.param((issue(CVE, state="deleted"),), False, id="deleted"),
    pytest.param((issue(CVE, tracker="bnc"),), False, id="other-tracker"),
    pytest.param((issue(None, name=CVE),), False, id="native-name-cve"),
    pytest.param(
        (issue(None, name=CVE.removeprefix("CVE-")),), False, id="native-name"
    ),
    pytest.param((issue(CVE.lower()),), False, id="label-case"),
    pytest.param((issue("CVE-2099-1"), issue(OTHER_CVE)), False, id="invalid-label"),
    pytest.param((issue("CVE-2099-1"), issue(CVE)), True, id="invalid-label-beside"),
]


class TestIssueRules:
    """Presence: only a `cve` issue in state `added` or `changed` whose
    canonical label equals `X`."""

    @pytest.mark.parametrize(("issues", "present"), ISSUE_CASES)
    async def test_ga_issue_set(
        self, fake: ProductIBS, issues: tuple[str, ...], present: bool
    ) -> None:
        fake.inherited(C, PACKAGE, GA_PROJECT)
        ga_holds(fake)
        fake.diff(GA_PROJECT, PACKAGE, GA_BUILD, xml_response(diff_document(*issues)))

        outcomes = await evaluate(occurrence(), cves=(CVE, OTHER_CVE))

        assert outcomes == [
            CodestreamGAEvidence(GA_PROJECT) if present else NO_EVIDENCE
        ]

    @pytest.mark.parametrize(("issues", "present"), ISSUE_CASES)
    async def test_current_issue_set(
        self, fake: ProductIBS, issues: tuple[str, ...], present: bool
    ) -> None:
        fake.source(C, PACKAGE)
        fake.diff(C, PACKAGE, CURRENT, xml_response(diff_document(*issues)))
        fake.history_responder(C, PACKAGE, status_response(404))

        outcomes = await evaluate(occurrence(), cves=(CVE, OTHER_CVE))

        # Present: the decision reads the history, which answers HTTP 404.
        assert outcomes == [EvidenceFailure("not_found") if present else NO_EVIDENCE]
        assert len(fake.of("history")) == (1 if present else 0)
