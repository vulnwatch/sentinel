"""The IBS Product repository download boundary.

Implements docs/features/packages/ibs-product-release-detection.md for one
detector invocation, without any database, Redis, or filesystem access:

- Repository Paths, and Download Origin of
  docs/features/integrations/product-repository-downloads.md: anonymous
  requests rooted at the validated `IBS_DOWNLOAD_BASE_URL`, built from
  qualified repository names and validated artifact locations
  (`ibs_repodata`);
- Repository Traversal: current associations first, retained historical
  associations only after every current one completed without a match,
  deterministic order, and the stop rules of the outcome table; for a
  multi-track occurrence, the candidate advisories of every repository
  instead of the first match, which the IBS stage attributes to a
  codestream (Advisory Attribution);
- HTTP and Redirect Contract (product-repository-downloads.md):
  `Accept-Encoding: identity`, no declared
  content coding, the media types of the compression row that the
  location selects (gzip, or zstd for a `.zst` location), and at most one
  manually validated 302 of the updateinfo artifact to
  `dist.suse.de` with an identical path (`repomd.xml` is never
  redirected); no credential, `Authorization` header, or cookie is sent
  on any request (the shared machinery of `ibs_repository_http`);
- Repomd Contract, Resource and XML Safety, Snapshot Consistency, and
  Updateinfo Document (product-repository-downloads.md), and Repository
  Examination and Advisory Validation: streamed, bounded, checksummed, and
  completely parsed snapshots (`ibs_repository_http`, `ibs_updateinfo`);
- Reconciliation Boundary: each repository is examined at most once per
  invocation and its result reused for every dependent occurrence;
  nothing is retained across invocations;
- Fetcher: Request Delay: the caller's delay separates every two
  consecutive repository requests of the invocation, redirects and
  consistency restarts included; none precedes the first. `RequestSpacer`
  holds that state, so the caller can share it with the IBS requests of
  the same invocation;
- Irreversibility, Audit, and Observability: the repository-level events
  `ibs_product_release_repository_failed` and
  `ibs_product_release_advisories_ignored`.

`ProductRepositoryDownloads` is used once per invocation as an async
context manager. The caller (the Product release detector) passes every
candidate occurrence up front and calls `observe()` per occurrence before
taking any lock, so all repository I/O precedes each local mutation.
Shared transport retries of the caller's HTTP client apply before a
failure is classified. Only the specified failure classes are converted;
cancellation, `SoftTimeLimitExceeded`, `MemoryError`, and programming
errors propagate.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import datetime
from types import TracebackType
from typing import Final, Self

import httpx
import structlog

from app.config import settings
from app.services.packages.ibs_repodata import (
    UPDATEINFO_MAX_COMPRESSED_BYTES,
    ArtifactIdentity,
    RepositoryDataError,
    RepositoryFailureCategory,
    order_tier,
    parse_repomd,
    qualify_repository_name,
    repository_root_url,
)
from app.services.packages.ibs_repository_http import RepositoryHTTP
from app.services.packages.ibs_updateinfo import UpdateinfoParser, UpdateinfoSnapshot

logger = structlog.get_logger(__name__)

REPOSITORY_FAILED_EVENT: Final = "ibs_product_release_repository_failed"
ADVISORIES_IGNORED_EVENT: Final = "ibs_product_release_advisories_ignored"
MALFORMED_ADVISORY_CATEGORY: Final = "malformed_advisory"


@dataclass(frozen=True, slots=True)
class ProductOccurrenceCandidate:
    """One selected Product occurrence and its repository tiers.

    `current_repositories` are the Product's associations seen in the
    latest complete catalog snapshot; `historical_repositories` the other
    retained associations. Unqualified names are never requested.
    `multi_track` marks a multi-track occurrence (Advisory Attribution).
    """

    occurrence_id: uuid.UUID
    cve_id: str
    package_name: str
    current_repositories: Collection[str]
    historical_repositories: Collection[str]
    multi_track: bool


@dataclass(frozen=True, slots=True)
class ProductReleaseMatch:
    """The first matching repository and its selected advisory."""

    repository: str
    issued_at: datetime
    advisory_id: str


@dataclass(frozen=True, slots=True)
class ProductReleaseNoMatch:
    """Every candidate repository completed without a matching advisory."""


@dataclass(frozen=True, slots=True)
class ProductReleaseIncomplete:
    """Traversal stopped at a repository that did not complete.

    No lower-priority repository may become definitive in this invocation.
    """

    repository: str
    reason_category: RepositoryFailureCategory
    http_status: int | None = None


@dataclass(frozen=True, slots=True)
class CandidateAdvisory:
    """An advisory that names the CVE and the package of a multi-track
    occurrence: the `match` it is once attributed, and the source RPM file
    names of its entries of the package."""

    match: ProductReleaseMatch
    source_rpms: frozenset[str]


@dataclass(frozen=True, slots=True)
class ProductReleaseUnattributed:
    """The candidate advisories of a multi-track occurrence (Advisory
    Attribution).

    `candidates`, never empty, are in selection order: by repository in
    traversal order, then by issued time and advisory ID, so the first
    attributed one is the occurrence's match. `incomplete` is the
    repository that stopped the traversal, `None` after a complete one.
    """

    candidates: tuple[CandidateAdvisory, ...]
    incomplete: ProductReleaseIncomplete | None = None


ProductReleaseObservation = (
    ProductReleaseMatch
    | ProductReleaseNoMatch
    | ProductReleaseIncomplete
    | ProductReleaseUnattributed
)


@dataclass(frozen=True, slots=True)
class _NonMatch:
    """HTTP 404 for `repomd.xml`, or valid metadata without updateinfo."""


@dataclass(frozen=True, slots=True)
class _Accepted:
    snapshot: UpdateinfoSnapshot


@dataclass(frozen=True, slots=True)
class _Failed:
    category: RepositoryFailureCategory
    http_status: int | None


_RepositoryResult = _NonMatch | _Accepted | _Failed


class RequestSpacer:
    """The request delay of one detector invocation (Fetcher: Request Delay).

    `wait()` precedes every external request: it sleeps `delay` seconds
    before every request but the first that waits through this spacer,
    and never for a zero delay. One instance spans every repository and
    IBS request of the invocation.
    """

    def __init__(self, delay: float = 0.0) -> None:
        self._delay = delay
        self._requested = False

    async def wait(self) -> None:
        if self._requested and self._delay > 0:
            await asyncio.sleep(self._delay)
        self._requested = True


class ProductRepositoryDownloads:
    """Repository observations for one detector invocation.

    `client` is the caller's shared HTTP client; it supplies the transport
    (TLS, shared retries), the timeout, and the `User-Agent`. Requests are
    built independently of the client's other defaults: no default header,
    query parameter, cookie, or authentication is sent, and redirects are
    never followed automatically. `base_url` defaults to the validated
    `IBS_DOWNLOAD_BASE_URL`; `request_delay` is the seconds waited before
    every request but the first, or `spacer` the caller's spacing state
    shared with its other requests (not both). Duplicate occurrence IDs and
    both spacing arguments are rejected with `ValueError`.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        candidates: Iterable[ProductOccurrenceCandidate],
        *,
        base_url: str | None = None,
        request_delay: float = 0.0,
        spacer: RequestSpacer | None = None,
    ) -> None:
        if spacer is not None and request_delay:
            raise ValueError("pass request_delay or spacer, not both")
        self._base_url = base_url or settings.ibs_download_base_url
        self._http = RepositoryHTTP(
            client, spacer if spacer is not None else RequestSpacer(request_delay)
        )
        self._candidates: dict[uuid.UUID, ProductOccurrenceCandidate] = {}
        for candidate in candidates:
            if candidate.occurrence_id in self._candidates:
                raise ValueError("duplicate occurrence ID")
            self._candidates[candidate.occurrence_id] = candidate
        self._cve_filter = frozenset(c.cve_id for c in self._candidates.values())
        self._results: dict[str, _RepositoryResult] = {}
        self._lock = asyncio.Lock()
        self._affected: dict[str, set[uuid.UUID]] = {}

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        for repository, occurrences in self._affected.items():
            result = self._results[repository]
            assert isinstance(result, _Failed)
            fields: dict[str, object] = {
                "repository": repository,
                "affected_occurrence_count": len(occurrences),
                "reason_category": result.category,
            }
            if result.http_status is not None:
                fields["http_status"] = result.http_status
            logger.warning(REPOSITORY_FAILED_EVENT, **fields)
        self._affected.clear()
        self._results.clear()

    async def observe(self, occurrence_id: uuid.UUID) -> ProductReleaseObservation:
        """Traverse the occurrence's repositories and return its outcome.

        A multi-track occurrence never yields `ProductReleaseMatch`: its
        traversal goes on past matching repositories and yields
        `ProductReleaseUnattributed` when any of them holds a candidate
        advisory. Raises `KeyError` for an occurrence that was not a
        candidate.
        """
        candidate = self._candidates[occurrence_id]
        current = order_tier(candidate.current_repositories)
        seen = set(current)
        historical = [
            name
            for name in order_tier(candidate.historical_repositories)
            if name not in seen
        ]
        unattributed: list[CandidateAdvisory] = []
        incomplete: ProductReleaseIncomplete | None = None
        for repository in (*current, *historical):
            result = await self._result(repository)
            if isinstance(result, _Failed):
                self._affected.setdefault(repository, set()).add(occurrence_id)
                incomplete = ProductReleaseIncomplete(
                    repository=repository,
                    reason_category=result.category,
                    http_status=result.http_status,
                )
                break
            if isinstance(result, _Accepted):
                matches = [
                    CandidateAdvisory(
                        match=ProductReleaseMatch(
                            repository=repository,
                            issued_at=advisory.issued_at,
                            advisory_id=advisory.advisory_id,
                        ),
                        source_rpms=advisory.source_rpms[candidate.package_name],
                    )
                    for advisory in result.snapshot.matches(
                        candidate.cve_id, candidate.package_name
                    )
                ]
                if matches and not candidate.multi_track:
                    return matches[0].match
                unattributed.extend(matches)
        if unattributed:
            return ProductReleaseUnattributed(tuple(unattributed), incomplete)
        return incomplete if incomplete is not None else ProductReleaseNoMatch()

    async def _result(self, repository: str) -> _RepositoryResult:
        async with self._lock:
            return await self._examine_once(repository)

    async def _examine_once(self, repository: str) -> _RepositoryResult:
        cached = self._results.get(repository)
        if cached is not None:
            return cached
        try:
            result: _RepositoryResult = await self._examine(repository)
        except RepositoryDataError as exc:
            result = _Failed(category=exc.category, http_status=exc.http_status)
        self._results[repository] = result
        if isinstance(result, _Accepted) and result.snapshot.malformed_advisory_count:
            logger.warning(
                ADVISORIES_IGNORED_EVENT,
                repository=repository,
                reason_category=MALFORMED_ADVISORY_CATEGORY,
                advisory_count=result.snapshot.malformed_advisory_count,
            )
        return result

    async def _examine(self, repository: str) -> _RepositoryResult:
        """One repository examination under the snapshot protocol."""
        segments = qualify_repository_name(repository)
        assert segments is not None
        root = repository_root_url(self._base_url, segments)
        first = await self._fetch_repomd(root)
        for _ in range(2):
            if first is None:
                return _NonMatch()
            snapshot = await self._http.fetch_artifact(
                root,
                first,
                UpdateinfoParser(
                    metadata_timestamp=first.timestamp, cve_filter=self._cve_filter
                ),
                max_compressed=UPDATEINFO_MAX_COMPRESSED_BYTES,
            )
            second = await self._fetch_repomd(root)
            if second == first:
                return _Accepted(snapshot)
            first = second
        raise RepositoryDataError("snapshot_changed")

    async def _fetch_repomd(self, root: str) -> ArtifactIdentity | None:
        """The updateinfo identity, or `None` for HTTP 404 or no entry."""
        content = await self._http.fetch_repomd(root)
        return None if content is None else parse_repomd(content, "updateinfo")
