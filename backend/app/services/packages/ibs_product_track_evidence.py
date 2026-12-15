"""The IBS track release and codestream GA evidence of Product release detection.

Implements docs/features/packages/ibs-product-release-detection.md (Track
Release Evidence: Applicability, IBS Operations, Track Source, Release
Revisions, Track Release Decision, Codestream GA Evidence, IBS Evidence
Outcomes, Reuse and Cost) for the IBS stage of
`app.services.packages.ibs_product_release`, which groups the occurrences
whose advisory evidence completed without a match by track source and
applies the outcomes under the Ticket lock. Nothing here touches the
database.

- `IBSTrackEvidence` evaluates one track source (codestream `C`, logical
  package `L`) at a time through the caller's open `IBSClient`. Every IBS
  result is obtained at most once per reuse key of IBS Operations within
  the invocation, failures included, and every request waits on the
  invocation's shared `RequestSpacer`. Source info of a codestream names
  the logical packages of the invocation in it, in partitions of at most
  `SOURCE_INFO_PARTITION_SIZE`. The history, release request collection,
  and issue sets of a track source are dropped when its evaluation ends;
  project metadata, point details, and the GA project's source info and
  issue sets are kept for the invocation. An issue set is kept only as the
  Ticket CVEs of the invocation that it contains.
- `decide_track_release()` is the Track Release Decision over the release
  revisions that reached the occurrence's Product, a presence oracle, and
  a lazy Codestream GA Evidence: it walks back from the last build while
  the CVE stays present and asks for the GA evidence only when that run
  reaches the Product's first build.

A failed or incomplete IBS result fails exactly the occurrences whose
decision requires it, with one bounded reason category: `ibs_credentials`,
the authentication reason, `timeout`, `transport`, `http_status`, the
response-data reason, the source-info failure, the incomplete-evidence
reason, `release_in_progress`, `unresolved_action`,
`outside_suse_namespace`, or `invalid_identity`. Every other exception,
including `SoftTimeLimitExceeded`, `MemoryError`, and cancellation,
propagates. A `cve` issue whose label is not a Ticket CVE of the invocation,
including an invalid label, is ignored without a log.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

import httpx

from app.core.enums import IBSRequestActionType, IBSRequestState
from app.services.ibs_client import (
    IBSAuthenticationError,
    IBSClient,
    IBSCredentialsNotConfiguredError,
    IBSRequestDetail,
    IBSResponseDataError,
    ProjectMeta,
    RequestEvidenceResult,
    SourceInfo,
)
from app.services.packages.ibs_product_download import RequestSpacer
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


# ---------------------------------------------------------------------------
# Inputs and outcomes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TrackSourceOccurrence:
    """One occurrence of a track source: its Ticket CVE (`X`) and its
    Product repositories, the qualified current and historical repository
    names of its Product."""

    occurrence_id: uuid.UUID
    cve_id: str
    repositories: frozenset[str]


@dataclass(frozen=True, slots=True)
class ReleaseRevision:
    """One release revision of `L` in `C`: its history checksum, the
    number and acceptance time (`state/@when`) of its accepted request, and
    its reach, the target projects of every `maintenance_release` action of
    that request."""

    revision: int
    srcmd5: str
    request_number: int
    accepted_at: datetime
    reach: frozenset[str]


@dataclass(frozen=True, slots=True)
class TrackReleaseEvidence:
    """`track_release`: the delivering release request and its acceptance
    time."""

    release_request_number: int
    accepted_at: datetime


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
    """A required IBS result failed or was incomplete."""

    reason_category: str


TrackEvidence = TrackReleaseEvidence | CodestreamGAEvidence
TrackEvidenceOutcome = TrackEvidence | NoEvidence | EvidenceFailure


class EvidenceUnavailable(Exception):  # noqa: N818 — an outcome, not an error
    """A result that a decision requires is unavailable for this invocation.

    Carries one bounded `reason_category` and never upstream content.
    """

    def __init__(self, reason_category: str) -> None:
        super().__init__(f"IBS evidence unavailable: {reason_category}")
        self.reason_category = reason_category


def identity_failure(codestream: str, package: str) -> str | None:
    """The bounded reason that fails a track source before any IBS request
    (Track Source, step 1), or `None`. Pure."""
    if not is_valid_scope_identity(package, codestream):
        return INVALID_IDENTITY_CATEGORY
    if not codestream.startswith(SUSE_NAMESPACE):
        return OUTSIDE_SUSE_NAMESPACE_CATEGORY
    return None


# ---------------------------------------------------------------------------
# Track Release Decision
# ---------------------------------------------------------------------------


async def decide_track_release(
    revisions: Sequence[ReleaseRevision],
    *,
    present: Callable[[ReleaseRevision], Awaitable[bool]],
    codestream_ga: Callable[[], Awaitable[str | None]],
) -> TrackEvidence | NoEvidence:
    """Decide one occurrence from `revisions`, its `J` in ascending order.

    `present(revision)` tells whether the Ticket CVE is present in a
    release revision; `codestream_ga()` returns the GA project when
    Codestream GA Evidence holds and `None` otherwise. Presence is asked
    only for the last revision and the revisions before it while the CVE
    stays present; the GA evidence only when `J` is empty or that run
    starts at the first revision. `EvidenceUnavailable` from either oracle
    propagates, so an incomplete GA evaluation never yields
    `track_release`.
    """
    if not revisions:
        ga_project = await codestream_ga()
        return NO_EVIDENCE if ga_project is None else CodestreamGAEvidence(ga_project)
    start = len(revisions) - 1
    if not await present(revisions[start]):
        return NO_EVIDENCE
    while start > 0 and await present(revisions[start - 1]):
        start -= 1
    if start == 0:
        ga_project = await codestream_ga()
        if ga_project is not None:
            return CodestreamGAEvidence(ga_project)
    first = revisions[start]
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


class IBSTrackEvidence:
    """The IBS evidence of one invocation's IBS stage.

    `client` is the invocation's open `IBSClient`; `spacer` its shared
    request spacing. `track_sources` are the `(codestream, package)` pairs
    the invocation evaluates, which decide the packages named by each
    codestream's source-info requests: the valid packages of a codestream in
    code-point order, in partitions of at most `SOURCE_INFO_PARTITION_SIZE`,
    each requested once when its first package is evaluated. `cves` are the
    Ticket CVEs of the invocation, the only CVEs an issue set is kept for.
    """

    def __init__(
        self,
        client: IBSClient,
        spacer: RequestSpacer,
        *,
        track_sources: Iterable[tuple[str, str]],
        cves: Iterable[str],
    ) -> None:
        self._client = client
        self._spacer = spacer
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

        return await decide_track_release(
            reaching(revisions, occurrence.repositories),
            present=present,
            codestream_ga=codestream_ga,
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
            releases = _releases(detail, package=package, codestream=codestream)
            if releases and detail.state is IBSRequestState.ACCEPTED:
                revisions.append(
                    ReleaseRevision(
                        revision=entry.revision,
                        srcmd5=entry.srcmd5,
                        request_number=number,
                        accepted_at=detail.upstream_updated_at,
                        reach=_reach(detail),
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
        return EvidenceFailure(exc.reason_category)


def _releases(detail: IBSRequestDetail, *, package: str, codestream: str) -> bool:
    """Whether the accepted request `detail` has a matching release action
    for `package` in `codestream`; an unresolved one raises
    `EvidenceUnavailable`."""
    matching = False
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
        matching = matching or match is ActionMatch.MATCHING
    return matching


def _reach(detail: IBSRequestDetail) -> frozenset[str]:
    return frozenset(
        action.target_project
        for action in detail.actions
        if action.action_type is IBSRequestActionType.MAINTENANCE_RELEASE
        and action.target_project is not None
    )
