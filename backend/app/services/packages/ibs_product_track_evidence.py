"""The IBS track release, Product GA, and codestream GA evidence of Product
release detection, and the attribution of advisories to a codestream.

Implements docs/features/packages/ibs-product-release-detection.md
(Advisory Attribution; Track Release Evidence: Applicability, IBS
Operations, Track Source, Release Revisions, Track Release Decision,
Codestream GA Evidence, Product GA Evidence: Pool Builds, IBS Evidence
Outcomes, Reuse and Cost) for the IBS stage of
`app.services.packages.ibs_product_release`, which groups the occurrences
whose advisory evidence completed without a match, and the multi-track
occurrences with candidate advisories, by track source and applies the
outcomes under the Ticket lock. Nothing here touches the database.

- `IBSTrackEvidence` evaluates one track source (codestream `C`, logical
  package `L`) at a time through the caller's open `IBSClient` and pool
  examiner (`ProductPoolExaminations`). Every IBS result is obtained at
  most once per reuse key of IBS Operations within the invocation,
  failures included, and every IBS request waits on the invocation's
  shared `RequestSpacer`; pool examinations wait on it themselves and are
  reused by the examiner for the invocation. Source info of a codestream
  names the logical packages of the invocation in it, in partitions of at
  most `SOURCE_INFO_PARTITION_SIZE`. The history, release request
  collection, issue sets, and source RPMs (build results of the release
  packages, in requests of at most `BUILD_RESULT_MAX_PACKAGES`) of a track
  source are dropped when its evaluation ends; project metadata, point
  details, and the GA project's source info and issue sets are kept for
  the invocation. An issue set is kept only as the Ticket CVEs of the
  invocation that it contains.
- `attributed_match()` is Advisory Attribution over the source RPMs that the
  codestream released. `evaluate()` applies it to the occurrences with
  candidate advisories before it tests the current source for the CVE; an
  occurrence without an attributed advisory goes on with the track and GA
  evidence, or fails when an incomplete repository stopped its traversal.
- `decide_track_release()` is the Track Release Decision over `B`, the
  release revisions that reached the occurrence's Product (`J`) and its
  pool builds (`G`), a presence oracle, and a lazy Codestream GA
  Evidence: it walks back from the last build while the CVE stays present
  and records `product_ga` when that run starts at a pool build that no
  release delivered, `codestream_ga` when `G` is empty, the run reaches
  the Product's first build, and the GA evidence holds, and otherwise
  `track_release`.

A failed or incomplete IBS result fails exactly the occurrences whose
decision requires it, with one bounded reason category: `ibs_credentials`,
the authentication reason, `timeout`, `transport`, `http_status`, the
response-data reason, the source-info failure, the incomplete-evidence
reason, `release_in_progress`, `unresolved_action`,
`outside_suse_namespace`, or `invalid_identity`. A failed pool examination
fails the occurrences that need it with the pool's repository failure
category, and the failure names the pool (`EvidenceFailure.repository`), as
it names the update repository that stopped the traversal of an occurrence
without an attributed advisory.
Every other exception, including `SoftTimeLimitExceeded`, `MemoryError`,
and cancellation, propagates. A `cve` issue whose label is not a Ticket CVE
of the invocation, including an invalid label, is ignored without a log.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol

import httpx

from app.core.enums import IBSRequestActionType, IBSRequestState
from app.services.ibs_client import (
    BUILD_RESULT_MAX_PACKAGES,
    BuildSourceRpms,
    IBSAuthenticationError,
    IBSClient,
    IBSCredentialsNotConfiguredError,
    IBSRequestDetail,
    IBSResponseDataError,
    ProjectMeta,
    RequestEvidenceResult,
    SourceInfo,
)
from app.services.packages.ibs_product_download import (
    CandidateAdvisory,
    ProductReleaseMatch,
    ProductReleaseUnattributed,
    RequestSpacer,
)
from app.services.packages.ibs_product_pool import PoolContents, PoolFailure
from app.services.packages.ibs_request_identity import (
    ActionMatch,
    action_identity,
    classify_action,
    is_valid_scope_identity,
)

SUSE_NAMESPACE: Final = "SUSE:"

IBS_CREDENTIALS_CATEGORY: Final = "ibs_credentials"
TIMEOUT_CATEGORY: Final = "timeout"
TRANSPORT_CATEGORY: Final = "transport"
HTTP_STATUS_CATEGORY: Final = "http_status"
RELEASE_IN_PROGRESS_CATEGORY: Final = "release_in_progress"
UNRESOLVED_ACTION_CATEGORY: Final = "unresolved_action"
OUTSIDE_SUSE_NAMESPACE_CATEGORY: Final = "outside_suse_namespace"
INVALID_IDENTITY_CATEGORY: Final = "invalid_identity"

SOURCE_INFO_PARTITION_SIZE: Final = 100
"""Most logical packages named by one source-info request: IBS answers HTTP
414 to an overlong request URL, as to one that names 600 packages."""

_EMPTY_SOURCE_TREE: Final = "0"
_EVIDENCE_STATES: Final = frozenset({"added", "changed"})
_IN_PROGRESS: Final = frozenset({IBSRequestState.NEW, IBSRequestState.REVIEW})
_UPSTREAM_ERROR: Final = "upstream_error"
_NOT_FOUND: Final = "not_found"


# ---------------------------------------------------------------------------
# Inputs and outcomes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TrackSourceOccurrence:
    """One occurrence of a track source: its Ticket CVE (`X`), its Product
    repositories, the qualified current and historical repository names of
    its Product, its pool repositories, the qualified pool names of its
    Product in traversal order (Product GA Evidence, Pool Repositories and
    Pool Builds, step 1), and, for a multi-track occurrence that has any,
    its candidate advisories (Advisory Attribution)."""

    occurrence_id: uuid.UUID
    cve_id: str
    repositories: frozenset[str]
    pools: tuple[str, ...] = ()
    advisories: ProductReleaseUnattributed | None = None


@dataclass(frozen=True, slots=True)
class ReleaseRevision:
    """One release revision of `L` in `C`: its history checksum, the
    number and acceptance time (`state/@when`) of its accepted request, its
    reach, the target projects of every `maintenance_release` action of
    that request, and its release packages, the target package (`{L}.{n}`)
    of every matching `maintenance_release` action of that request for `L`
    in `C` (normally one)."""

    revision: int
    srcmd5: str
    request_number: int
    accepted_at: datetime
    reach: frozenset[str]
    release_packages: frozenset[str]


@dataclass(frozen=True, slots=True)
class TrackReleaseEvidence:
    """`track_release`: the delivering release request and its acceptance
    time."""

    release_request_number: int
    accepted_at: datetime


@dataclass(frozen=True, slots=True)
class ProductGAEvidence:
    """`product_ga`: the release request whose build a pool repository of
    the Product ships; no time."""

    release_request_number: int


@dataclass(frozen=True, slots=True)
class CodestreamGAEvidence:
    """`codestream_ga`: the GA project whose source contains the fix."""

    ga_project: str


@dataclass(frozen=True, slots=True)
class NoEvidence:
    """Every result the decision required was complete; no evidence."""


NO_EVIDENCE: Final = NoEvidence()


@dataclass(frozen=True, slots=True)
class EvidenceFailure:
    """A required IBS result, pool examination, or update repository failed
    or was incomplete; `repository` is the failed pool or update repository,
    `None` for an IBS result."""

    reason_category: str
    repository: str | None = None


TrackEvidence = TrackReleaseEvidence | ProductGAEvidence | CodestreamGAEvidence
TrackEvidenceOutcome = (
    TrackEvidence | ProductReleaseMatch | NoEvidence | EvidenceFailure
)
"""`ProductReleaseMatch` is the attributed advisory of an occurrence with
candidate advisories."""


class EvidenceUnavailable(Exception):  # noqa: N818 — an outcome, not an error
    """A result that a decision requires is unavailable for this invocation.

    Carries one bounded `reason_category`, the failed pool `repository`
    when a pool examination failed, and never upstream content.
    """

    def __init__(self, reason_category: str, *, repository: str | None = None) -> None:
        super().__init__(f"IBS evidence unavailable: {reason_category}")
        self.reason_category = reason_category
        self.repository = repository


class PoolExaminer(Protocol):
    """The pool examinations of one invocation (`ProductPoolExaminations`):
    each pool examined at most once, its requests spaced by the
    invocation's spacer."""

    async def examine(self, pool: str) -> PoolContents | PoolFailure: ...


def identity_failure(codestream: str, package: str) -> str | None:
    """The bounded reason that fails a track source before any IBS request
    (Track Source, step 1), or `None`. Pure."""
    if not is_valid_scope_identity(package, codestream):
        return INVALID_IDENTITY_CATEGORY
    if not codestream.startswith(SUSE_NAMESPACE):
        return OUTSIDE_SUSE_NAMESPACE_CATEGORY
    return None


# ---------------------------------------------------------------------------
# Advisory Attribution
# ---------------------------------------------------------------------------


def attributed_match(
    candidates: Iterable[CandidateAdvisory], released: Collection[str]
) -> ProductReleaseMatch | None:
    """The match of the first of `candidates`, given in selection order, that
    names one of `released`, the source RPM file names of the codestream's
    release revisions, by exact whole-name equality; `None` when none does.
    Pure."""
    for candidate in candidates:
        if not candidate.source_rpms.isdisjoint(released):
            return candidate.match
    return None


# ---------------------------------------------------------------------------
# Track Release Decision
# ---------------------------------------------------------------------------


async def decide_track_release(
    revisions: Sequence[ReleaseRevision],
    *,
    present: Callable[[ReleaseRevision], Awaitable[bool]],
    codestream_ga: Callable[[], Awaitable[str | None]],
    pool_builds: Sequence[ReleaseRevision] = (),
) -> TrackEvidence | NoEvidence:
    """Decide one occurrence from `revisions`, its `J`, and `pool_builds`,
    its `G` (Track Release Decision).

    `B` is the union of `J` and `G` in ascending revision order, one entry
    per revision number. `present(revision)` tells whether the Ticket CVE
    is present in a release revision; `codestream_ga()` returns the GA
    project when Codestream GA Evidence holds and `None` otherwise.
    Presence is asked only for the last revision of `B` and the revisions
    before it while the CVE stays present. When the run starts at `k`:
    `product_ga` with the request number of `k` when `k` is a revision of
    `G` and not of `J`; `codestream_ga` when `G` is empty, `k` is the
    first revision of `B`, and the GA evidence holds; `track_release`
    with the request number and acceptance time of `k` otherwise. The GA
    evidence is asked only when `B` is empty or, with `G` empty, the run
    starts at the first revision; never when `G` is not empty.
    `EvidenceUnavailable` from either oracle propagates, so an incomplete
    GA evaluation never yields `track_release`.
    """
    delivered = {revision.revision for revision in revisions}
    held = {revision.revision: revision for revision in (*revisions, *pool_builds)}
    builds = [held[number] for number in sorted(held)]
    if not builds:
        ga_project = await codestream_ga()
        return NO_EVIDENCE if ga_project is None else CodestreamGAEvidence(ga_project)
    start = len(builds) - 1
    if not await present(builds[start]):
        return NO_EVIDENCE
    while start > 0 and await present(builds[start - 1]):
        start -= 1
    first = builds[start]
    if first.revision not in delivered:
        return ProductGAEvidence(release_request_number=first.request_number)
    if not pool_builds and start == 0:
        ga_project = await codestream_ga()
        if ga_project is not None:
            return CodestreamGAEvidence(ga_project)
    return TrackReleaseEvidence(
        release_request_number=first.request_number, accepted_at=first.accepted_at
    )


def reaching(
    revisions: Iterable[ReleaseRevision], repositories: Collection[str]
) -> list[ReleaseRevision]:
    """`J`: the revisions whose reach contains one of `repositories`, by
    exact equality, in the given order. Pure."""
    return [r for r in revisions if not r.reach.isdisjoint(repositories)]


# ---------------------------------------------------------------------------
# IBS evidence of one invocation
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Failed:
    reason_category: str


@dataclass(frozen=True, slots=True)
class _SourceRpms:
    """`R` of one track source (Release Revisions): the source RPM file
    names of each release package after the rule for names listed for two
    release packages, and the release packages that lost a name to it."""

    by_package: dict[str, frozenset[str]]
    lost: frozenset[str]

    def of(self, revision: ReleaseRevision) -> frozenset[str]:
        """The source RPMs of `revision`: those of its release packages."""
        empty: frozenset[str] = frozenset()
        return empty.union(
            *(self.by_package.get(name, empty) for name in revision.release_packages)
        )

    @property
    def released(self) -> frozenset[str]:
        """Every source RPM of the track source."""
        empty: frozenset[str] = frozenset()
        return empty.union(*self.by_package.values())

    def lacks(self, revision: ReleaseRevision) -> bool:
        """Whether `revision` has no source RPMs or lost one (Pool Builds,
        step 5)."""
        return not self.of(revision) or not self.lost.isdisjoint(
            revision.release_packages
        )


class IBSTrackEvidence:
    """The IBS evidence of one invocation's IBS stage.

    `client` is the invocation's open `IBSClient`; `spacer` its shared
    request spacing. `track_sources` are the `(codestream, package)` pairs
    the invocation evaluates, which decide the packages named by each
    codestream's source-info requests: the valid packages of a codestream in
    code-point order, in partitions of at most `SOURCE_INFO_PARTITION_SIZE`,
    each requested once when its first package is evaluated. `cves` are the
    Ticket CVEs of the invocation, the only CVEs an issue set is kept for.
    `pools` examines the pool repositories of the occurrences that need
    their pool builds; it reuses each examination for the invocation and
    spaces its own requests by the same spacer.
    """

    def __init__(
        self,
        client: IBSClient,
        spacer: RequestSpacer,
        *,
        track_sources: Iterable[tuple[str, str]],
        cves: Iterable[str],
        pools: PoolExaminer,
    ) -> None:
        self._client = client
        self._spacer = spacer
        self._pools = pools
        self._cves = frozenset(cves)
        packages: dict[str, set[str]] = {}
        for codestream, package in track_sources:
            if identity_failure(codestream, package) is None:
                packages.setdefault(codestream, set()).add(package)
        self._partitions: dict[tuple[str, str], tuple[str, ...]] = {}
        for codestream, names in packages.items():
            ordered = sorted(names)
            for start in range(0, len(ordered), SOURCE_INFO_PARTITION_SIZE):
                partition = tuple(ordered[start : start + SOURCE_INFO_PARTITION_SIZE])
                for name in partition:
                    self._partitions[(codestream, name)] = partition
        # Kept for the invocation.
        self._source_info: dict[
            tuple[str, tuple[str, ...]], dict[str, SourceInfo | _Failed] | _Failed
        ] = {}
        self._metadata: dict[str, ProjectMeta | _Failed] = {}
        self._details: dict[int, IBSRequestDetail | _Failed] = {}
        self._ga_source_info: dict[tuple[str, str], SourceInfo | _Failed | None] = {}
        self._ga_issue_sets: dict[tuple[str, str, str], frozenset[str] | _Failed] = {}
        # Dropped when the track source's evaluation ends.
        self._issue_sets: dict[tuple[str, str, str], frozenset[str] | _Failed] = {}
        self._revisions: list[ReleaseRevision] | _Failed | None = None
        self._source_rpms: _SourceRpms | _Failed | None = None

    async def evaluate(
        self,
        codestream: str,
        package: str,
        occurrences: Sequence[TrackSourceOccurrence],
    ) -> dict[uuid.UUID, TrackEvidenceOutcome]:
        """The outcome of every occurrence of the track source `(codestream,
        package)` (Track Source, steps 1-5)."""
        try:
            return await self._evaluate(codestream, package, occurrences)
        finally:
            self._issue_sets.clear()
            self._revisions = None
            self._source_rpms = None

    async def _evaluate(
        self,
        codestream: str,
        package: str,
        occurrences: Sequence[TrackSourceOccurrence],
    ) -> dict[uuid.UUID, TrackEvidenceOutcome]:
        outcomes: dict[uuid.UUID, TrackEvidenceOutcome] = {}

        def fail_all(reason: str, pending: Iterable[TrackSourceOccurrence]) -> None:
            for occurrence in pending:
                outcomes[occurrence.occurrence_id] = EvidenceFailure(reason)

        # Step 1: no request for an identity the IBS operations reject.
        reason = identity_failure(codestream, package)
        if reason is not None:
            fail_all(reason, occurrences)
            return outcomes

        # Step 2: the source info of L in C.
        try:
            info = await self._codestream_source_info(codestream, package)
        except EvidenceUnavailable as exc:
            fail_all(exc.reason_category, occurrences)
            return outcomes

        # Advisory Attribution: C released nothing of a package that it
        # inherits.
        occurrences = await self._attribute(
            codestream,
            package,
            occurrences,
            outcomes,
            inherited=info.origin_project is not None,
        )
        if not occurrences:
            return outcomes

        # Step 3: a package that C inherits through its project link.
        if info.origin_project is not None:
            origin = info.origin_project
            for occurrence in occurrences:
                outcomes[occurrence.occurrence_id] = await _guarded(
                    self._inherited(codestream, package, origin, occurrence.cve_id)
                )
            return outcomes

        # Step 4: the current expanded state must contain X.
        try:
            current = await self._issue_set(codestream, package, info.srcmd5)
        except EvidenceUnavailable as exc:
            fail_all(exc.reason_category, occurrences)
            return outcomes
        remaining = []
        for occurrence in occurrences:
            if occurrence.cve_id in current:
                remaining.append(occurrence)
            else:
                outcomes[occurrence.occurrence_id] = NO_EVIDENCE
        if not remaining:
            return outcomes

        # Step 5: the release revisions and the decision.
        try:
            revisions = await self._release_revisions(codestream, package)
        except EvidenceUnavailable as exc:
            fail_all(exc.reason_category, remaining)
            return outcomes
        for occurrence in remaining:
            outcomes[occurrence.occurrence_id] = await _guarded(
                self._decide(codestream, package, occurrence, revisions)
            )
        return outcomes

    async def _attribute(
        self,
        codestream: str,
        package: str,
        occurrences: Sequence[TrackSourceOccurrence],
        outcomes: dict[uuid.UUID, TrackEvidenceOutcome],
        *,
        inherited: bool,
    ) -> list[TrackSourceOccurrence]:
        """Advisory Attribution of the occurrences with candidate advisories.

        Adds to `outcomes` the attributed match of each, the failure of the
        repository that stopped the traversal of one without a match, or the
        IBS failure when the source RPMs of the track source are incomplete.
        Returns the occurrences that go on with the track and GA evidence.
        Requests nothing when `inherited` or when no occurrence has a
        candidate advisory.
        """
        remaining = []
        for occurrence in occurrences:
            advisories = occurrence.advisories
            if advisories is None:
                remaining.append(occurrence)
                continue
            match = None
            if not inherited:
                try:
                    revisions = await self._release_revisions(codestream, package)
                    rpms = await self._track_source_rpms(codestream, revisions)
                except EvidenceUnavailable as exc:
                    outcomes[occurrence.occurrence_id] = EvidenceFailure(
                        exc.reason_category
                    )
                    continue
                match = attributed_match(advisories.candidates, rpms.released)
            if match is not None:
                outcomes[occurrence.occurrence_id] = match
            elif advisories.incomplete is not None:
                outcomes[occurrence.occurrence_id] = EvidenceFailure(
                    advisories.incomplete.reason_category,
                    repository=advisories.incomplete.repository,
                )
            else:
                remaining.append(occurrence)
        return remaining

    async def _inherited(
        self, codestream: str, package: str, origin: str, cve_id: str
    ) -> TrackEvidence | NoEvidence:
        """Track Source, step 3: Codestream GA Evidence alone when the origin
        is the GA project of `codestream`, otherwise no evidence."""
        if origin != await self._ga_project(codestream):
            return NO_EVIDENCE
        ga_project = await self._codestream_ga(codestream, package, cve_id)
        return NO_EVIDENCE if ga_project is None else CodestreamGAEvidence(ga_project)

    async def _decide(
        self,
        codestream: str,
        package: str,
        occurrence: TrackSourceOccurrence,
        revisions: Sequence[ReleaseRevision],
    ) -> TrackEvidence | NoEvidence:
        cve_id = occurrence.cve_id

        async def present(revision: ReleaseRevision) -> bool:
            return cve_id in await self._issue_set(codestream, package, revision.srcmd5)

        async def codestream_ga() -> str | None:
            return await self._codestream_ga(codestream, package, cve_id)

        delivered = reaching(revisions, occurrence.repositories)
        return await decide_track_release(
            delivered,
            present=present,
            codestream_ga=codestream_ga,
            pool_builds=await self._pool_builds(
                codestream, occurrence, revisions, delivered
            ),
        )

    # -- Product GA Evidence -------------------------------------------------

    async def _pool_builds(
        self,
        codestream: str,
        occurrence: TrackSourceOccurrence,
        revisions: Sequence[ReleaseRevision],
        delivered: Sequence[ReleaseRevision],
    ) -> list[ReleaseRevision]:
        """`G` of `occurrence` (Pool Builds, steps 1-5), ascending.

        Empty without a pool examination or build-result request when the
        occurrence has no pool or `revisions` (every release revision of
        the track source) is empty. Otherwise the pools are examined in
        order until one ships a source RPM of `R`, which is obtained once
        for the track source at the first pool with non-empty contents.
        Raises `EvidenceUnavailable` naming the pool when its examination
        failed, and with the IBS reason when `R` is incomplete.
        """
        if not occurrence.pools or not revisions:
            return []
        for pool in occurrence.pools:
            examination = await self._pools.examine(pool)
            if isinstance(examination, PoolFailure):
                raise EvidenceUnavailable(examination.category, repository=pool)
            if not examination.source_rpms:
                continue
            rpms = await self._track_source_rpms(codestream, revisions)
            builds = [
                revision
                for revision in revisions
                if not rpms.of(revision).isdisjoint(examination.source_rpms)
            ]
            if not builds:
                continue
            # Step 5: a later revision whose build no pool could be matched
            # with could be the Product's latest build.
            latest = max(revision.revision for revision in (*delivered, *builds))
            if any(
                rpms.lacks(revision)
                for revision in revisions
                if revision.revision > latest
            ):
                return []
            return builds
        return []

    async def _track_source_rpms(
        self, codestream: str, revisions: Sequence[ReleaseRevision]
    ) -> _SourceRpms:
        """`R` of the track source, obtained at most once per evaluation; a
        failure is kept too, so later occurrences fail without a request."""
        if self._source_rpms is None:
            try:
                self._source_rpms = await self._read_source_rpms(codestream, revisions)
            except EvidenceUnavailable as exc:
                self._source_rpms = _Failed(exc.reason_category)
        if isinstance(self._source_rpms, _Failed):
            raise EvidenceUnavailable(self._source_rpms.reason_category)
        return self._source_rpms

    async def _read_source_rpms(
        self, codestream: str, revisions: Sequence[ReleaseRevision]
    ) -> _SourceRpms:
        """The build results of every release package of `revisions`
        (IBS Operations): sorted, at most `BUILD_RESULT_MAX_PACKAGES` per
        request; HTTP 404 for several packages repeats one request per
        package, and HTTP 404 for one package gives it no source RPM. Any
        other incomplete result or request failure raises
        `EvidenceUnavailable`."""
        packages = sorted(
            {name for revision in revisions for name in revision.release_packages}
        )
        found: dict[str, frozenset[str]] = {}
        for start in range(0, len(packages), BUILD_RESULT_MAX_PACKAGES):
            chunk = packages[start : start + BUILD_RESULT_MAX_PACKAGES]
            result = await self._build_result(codestream, chunk)
            if result.value is not None:
                found.update(result.value.source_rpms)
            elif result.incomplete_reason != _NOT_FOUND:
                raise EvidenceUnavailable(str(result.incomplete_reason))
            elif len(chunk) == 1:
                found[chunk[0]] = frozenset()
            else:
                for name in chunk:
                    single = await self._build_result(codestream, [name])
                    if single.value is not None:
                        found.update(single.value.source_rpms)
                    elif single.incomplete_reason == _NOT_FOUND:
                        found[name] = frozenset()
                    else:
                        raise EvidenceUnavailable(str(single.incomplete_reason))
        owners = Counter(name for names in found.values() for name in names)
        shared = frozenset(name for name, count in owners.items() if count > 1)
        return _SourceRpms(
            by_package={name: rpms - shared for name, rpms in found.items()},
            lost=frozenset(
                name for name, rpms in found.items() if not shared.isdisjoint(rpms)
            ),
        )

    async def _build_result(
        self, codestream: str, packages: Sequence[str]
    ) -> RequestEvidenceResult[BuildSourceRpms]:
        return await self._request(
            lambda: self._client.get_build_source_rpms(codestream, packages)
        )

    # -- Release revisions ---------------------------------------------------

    async def _release_revisions(
        self, codestream: str, package: str
    ) -> list[ReleaseRevision]:
        """Every release revision of `package` in `codestream`, ascending
        (Release Revisions). Raises `EvidenceUnavailable` when the history,
        the collection, or the detail of any request that a revision names
        is incomplete, or a request is in progress or has an unresolved
        action."""
        if self._revisions is None:
            try:
                self._revisions = await self._classify(codestream, package)
            except EvidenceUnavailable as exc:
                self._revisions = _Failed(exc.reason_category)
        if isinstance(self._revisions, _Failed):
            raise EvidenceUnavailable(self._revisions.reason_category)
        return self._revisions

    async def _classify(self, codestream: str, package: str) -> list[ReleaseRevision]:
        history = _complete(
            await self._request(
                lambda: self._client.get_source_history(codestream, package)
            )
        )
        collection = _complete(
            await self._request(
                lambda: self._client.search_release_requests(codestream, package)
            )
        )
        collected = {detail.request_number: detail for detail in collection.requests}
        revisions = []
        for entry in history.entries:
            number = entry.request_number
            if number is None:
                continue
            detail = collected.get(number)
            if detail is None:
                detail = await self._point_detail(number)
            if detail.state in _IN_PROGRESS:
                raise EvidenceUnavailable(RELEASE_IN_PROGRESS_CATEGORY)
            # An unresolved action makes any request's evaluation incomplete;
            # only an accepted request with a matching action released.
            release_packages = _release_packages(
                detail, package=package, codestream=codestream
            )
            if release_packages and detail.state is IBSRequestState.ACCEPTED:
                revisions.append(
                    ReleaseRevision(
                        revision=entry.revision,
                        srcmd5=entry.srcmd5,
                        request_number=number,
                        accepted_at=detail.upstream_updated_at,
                        reach=_reach(detail),
                        release_packages=release_packages,
                    )
                )
        return revisions

    async def _point_detail(self, request_number: int) -> IBSRequestDetail:
        if request_number not in self._details:
            try:
                self._details[request_number] = _complete(
                    await self._request(
                        lambda: self._client.get_request(request_number)
                    )
                )
            except EvidenceUnavailable as exc:
                self._details[request_number] = _Failed(exc.reason_category)
        return _value(self._details[request_number])

    # -- Codestream GA Evidence ----------------------------------------------

    async def _ga_project(self, codestream: str) -> str | None:
        """The GA project of `codestream`: its only project link, when that
        names a `SUSE:` project; otherwise `None`."""
        links = (await self._project_meta(codestream)).linked_projects
        if len(links) != 1 or not links[0].startswith(SUSE_NAMESPACE):
            return None
        return links[0]

    async def _codestream_ga(
        self, codestream: str, package: str, cve_id: str
    ) -> str | None:
        """The GA project when Codestream GA Evidence holds for `package`
        and `cve_id`, otherwise `None`; `EvidenceUnavailable` when the
        evaluation is incomplete."""
        ga_project = await self._ga_project(codestream)
        if ga_project is None or not (await self._project_meta(ga_project)).locked:
            return None
        info = await self._ga_package(ga_project, package)
        if info is None or info.origin_project is not None or info.has_link:
            return None
        present = await self._issue_set(ga_project, package, info.srcmd5, kept=True)
        return ga_project if cve_id in present else None

    async def _project_meta(self, project: str) -> ProjectMeta:
        if project not in self._metadata:
            try:
                self._metadata[project] = _complete(
                    await self._request(lambda: self._client.get_project_meta(project))
                )
            except EvidenceUnavailable as exc:
                self._metadata[project] = _Failed(exc.reason_category)
        return _value(self._metadata[project])

    async def _ga_package(self, ga_project: str, package: str) -> SourceInfo | None:
        """The self-containment input of condition 3: the valid source info
        of `package` in the GA project, or `None` for an error-bearing entry
        (a complete negative); any other failure is unavailable."""
        key = (ga_project, package)
        if key not in self._ga_source_info:
            outcome: SourceInfo | _Failed | None
            try:
                results = await self._request(
                    lambda: self._client.get_source_info(ga_project, [package])
                )
                result = results[package]
                if result.source_info is not None:
                    outcome = result.source_info
                elif result.failure == _UPSTREAM_ERROR:
                    outcome = None
                else:
                    assert result.failure is not None
                    outcome = _Failed(result.failure)
            except EvidenceUnavailable as exc:
                outcome = _Failed(exc.reason_category)
            self._ga_source_info[key] = outcome
        cached = self._ga_source_info[key]
        if isinstance(cached, _Failed):
            raise EvidenceUnavailable(cached.reason_category)
        return cached

    # -- Shared results ------------------------------------------------------

    async def _codestream_source_info(
        self, codestream: str, package: str
    ) -> SourceInfo:
        """The source info of `package` in `codestream`, from the one request
        that names its partition of the invocation's packages in
        `codestream`."""
        partition = self._partitions[(codestream, package)]
        key = (codestream, partition)
        if key not in self._source_info:
            try:
                results = await self._request(
                    lambda: self._client.get_source_info(codestream, partition)
                )
                self._source_info[key] = {
                    name: result.source_info
                    if result.source_info is not None
                    else _Failed(str(result.failure))
                    for name, result in results.items()
                }
            except EvidenceUnavailable as exc:
                self._source_info[key] = _Failed(exc.reason_category)
        by_package = self._source_info[key]
        if isinstance(by_package, _Failed):
            raise EvidenceUnavailable(by_package.reason_category)
        return _value(by_package[package])

    async def _issue_set(
        self, project: str, package: str, srcmd5: str, *, kept: bool = False
    ) -> frozenset[str]:
        """The Ticket CVEs of the invocation present in the expanded source
        state `srcmd5` of `package` in `project` (the issue set from the
        empty tree). `kept` results last for the invocation."""
        cache = self._ga_issue_sets if kept else self._issue_sets
        key = (project, package, srcmd5)
        if key not in cache:
            try:
                issues = await self._request(
                    lambda: self._client.get_diff_issues(
                        project, package, _EMPTY_SOURCE_TREE, srcmd5
                    )
                )
                cache[key] = frozenset(
                    issue.label
                    for issue in issues
                    if issue.tracker == "cve"
                    and issue.state in _EVIDENCE_STATES
                    and issue.label in self._cves
                )
            except EvidenceUnavailable as exc:
                cache[key] = _Failed(exc.reason_category)
        return _value(cache[key])

    async def _request[T](self, operation: Callable[[], Awaitable[T]]) -> T:
        """Run one IBS operation after the request delay; a known request
        failure becomes `EvidenceUnavailable` with its bounded reason."""
        await self._spacer.wait()
        try:
            return await operation()
        except IBSCredentialsNotConfiguredError:
            raise EvidenceUnavailable(IBS_CREDENTIALS_CATEGORY) from None
        except IBSAuthenticationError as exc:
            raise EvidenceUnavailable(exc.reason) from None
        except IBSResponseDataError as exc:
            raise EvidenceUnavailable(exc.reason) from None
        except httpx.TimeoutException:
            raise EvidenceUnavailable(TIMEOUT_CATEGORY) from None
        except httpx.HTTPStatusError:
            raise EvidenceUnavailable(HTTP_STATUS_CATEGORY) from None
        except httpx.HTTPError:
            raise EvidenceUnavailable(TRANSPORT_CATEGORY) from None


def _complete[T](result: RequestEvidenceResult[T]) -> T:
    if result.value is None:
        assert result.incomplete_reason is not None
        raise EvidenceUnavailable(result.incomplete_reason)
    return result.value


def _value[T](cached: T | _Failed) -> T:
    if isinstance(cached, _Failed):
        raise EvidenceUnavailable(cached.reason_category)
    return cached


async def _guarded(
    decision: Awaitable[TrackEvidence | NoEvidence],
) -> TrackEvidenceOutcome:
    try:
        return await decision
    except EvidenceUnavailable as exc:
        return EvidenceFailure(exc.reason_category, repository=exc.repository)


def _release_packages(
    detail: IBSRequestDetail, *, package: str, codestream: str
) -> frozenset[str]:
    """The target packages of the matching release actions of `detail` for
    `package` in `codestream` (empty when none matches); an unresolved one
    raises `EvidenceUnavailable`."""
    matching: set[str] = set()
    for action in detail.actions:
        if action.action_type is not IBSRequestActionType.MAINTENANCE_RELEASE:
            continue
        match = classify_action(
            action,
            action_identity(action, accepted=True),
            package_name=package,
            codestream=codestream,
        )
        if match is ActionMatch.UNRESOLVED:
            raise EvidenceUnavailable(UNRESOLVED_ACTION_CATEGORY)
        if match is ActionMatch.MATCHING:
            # A matching release action resolves its logical package from
            # its target package, so the target is always set.
            assert action.target_package is not None
            matching.add(action.target_package)
    return frozenset(matching)


def _reach(detail: IBSRequestDetail) -> frozenset[str]:
    return frozenset(
        action.target_project
        for action in detail.actions
        if action.action_type is IBSRequestActionType.MAINTENANCE_RELEASE
        and action.target_project is not None
    )
