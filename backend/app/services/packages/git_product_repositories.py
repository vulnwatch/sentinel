"""Product repository examinations of the Git Product release detector.

Implements docs/features/packages/git-product-release-detection.md for one
detector invocation, without any database, Redis, or filesystem access:

- Product Repositories: the qualified `SUSE:Updates:` names with their
  `/update` roots and the qualified `SUSE:Products:` names with their
  `/product` roots (the name rules of ibs-product-release-detection.md,
  Repository qualification and URL construction, and Pool Repositories),
  in tier order (`product_repository_order()`: current associations,
  then the retained historical ones, each tier in the order of
  Repository Traversal);
- Repository Examination: one examination per repository and data type,
  under docs/features/integrations/product-repository-downloads.md
  (Download Origin, HTTP and Redirect Contract, Repomd Contract, Resource
  and XML Safety, Snapshot Consistency with one restart, and the
  Updateinfo and Primary Documents), with the consumer rules of its
  table: HTTP 404 for `repomd.xml` is complete for both data types
  (no advisory, ships nothing); no `updateinfo` entry is complete without
  an advisory; no `primary` entry fails as `xml_structure`. Every
  compression that the shared rules accept is read (`parse_repomd()`,
  never the IBS pool rule of `parse_pool_repomd()`);
- Shipped Changelog Evidence: the `primary` parse keeps, per shipped file,
  the header location of one binary package (`PrimaryResult.headers`), and
  indexes the shipped files by the source package name that they belong
  to (`PrimaryResult.by_name`); `package_header()` examines the package
  header of one shipped file, at most once per source RPM file name and
  invocation, through the header location of the `primary` of the
  repository that first needs it (Package Header of
  product-repository-downloads.md), and keeps only the CVE IDs that its
  changelog names (the entry rule of git-track-release-detection.md,
  Changelog Entries);
- Advisory Validation and Track Advisories: the `updateinfo` parse
  considers every stable advisory, whatever its `type`, and retains those
  with a source entry of a selected package (`package_filter`), and the
  builds (ID, issued time, and source entries, without references) of
  every other valid one, the sibling advisories that can list the flavor
  builds of a track advisory;
- Reconciliation Boundary: a complete or failed result is reused for the
  rest of the invocation and never repeated; nothing is retained across
  invocations;
- Request Delay: every request, a redirect and a consistency restart
  included, first waits on the invocation's shared spacer;
- Irreversibility, Audit, and Observability: this module emits
  `git_product_release_advisories_ignored`, at most once per repository
  per invocation; the orchestration logs each failed examination that
  `drain_new_failures()` reports, with the requesters it counted.

`GitProductExaminations` is used once per invocation as an async context
manager. Repository failures become `ExaminationFailure`; cancellation,
`SoftTimeLimitExceeded`, `MemoryError`, and programming errors propagate.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from types import TracebackType
from typing import Final, Literal, Self

import httpx
import structlog

from app.config import settings
from app.services.packages.ibs_primary import HeaderLocation, PrimaryParser
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_repodata import (
    PRIMARY_MAX_COMPRESSED_BYTES,
    UPDATEINFO_MAX_COMPRESSED_BYTES,
    ArtifactIdentity,
    DataType,
    RepositoryDataError,
    RepositoryFailureCategory,
    order_tier,
    parse_repomd,
    pool_root_url,
    qualify_pool_name,
    qualify_repository_name,
    repository_root_url,
)
from app.services.packages.ibs_repository_http import ArtifactSink, RepositoryHTTP
from app.services.packages.ibs_updateinfo import UpdateinfoParser, UpdateinfoSnapshot
from app.services.packages.rpm_header import parse_package_header

logger = structlog.get_logger(__name__)

ADVISORIES_IGNORED_EVENT: Final = "git_product_release_advisories_ignored"
MALFORMED_ADVISORY_CATEGORY: Final = "malformed_advisory"

_EMPTY_SNAPSHOT: Final = UpdateinfoSnapshot((), malformed_advisory_count=0)

_CVE_ID: Final = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
"""A canonical CVE ID with every digit of its sequence number: an entry
names exactly the IDs that it finds (git-track-release-detection.md,
Changelog Entries; `git_package_sources.Changelog.entry_counts()` applies
the same rule without importing the `src.suse.de` client here)."""

ExaminedDataType = DataType | Literal["package_header"]
"""What one examination read: a repodata document or a package header."""

_SOURCE_SUFFIXES: Final = (".src.rpm", ".nosrc.rpm")


def source_package_name(file_name: str) -> str | None:
    """The source package name that a source RPM file name belongs to.

    `N` for exactly `{N}-{v}-{r}.src.rpm` or `{N}-{v}-{r}.nosrc.rpm` with a
    non-empty `N` and a non-empty `v` and `r` without a hyphen (RPM forbids
    one in a version and a release); `None` otherwise.
    """
    for suffix in _SOURCE_SUFFIXES:
        if file_name.endswith(suffix):
            name, _, rest = file_name[: -len(suffix)].rpartition("-")
            name, _, version = name.rpartition("-")
            if name and version and rest:
                return name
            return None
    return None


def qualify_product_repository(repo_name: str) -> tuple[str, ...] | None:
    """The validated segments of a Product repository name, or `None`.

    A `SUSE:Updates:` name qualifies as an update repository
    (`qualify_repository_name()`), a `SUSE:Products:` name as a pool
    repository (`qualify_pool_name()`); every other name is never
    requested.
    """
    return qualify_repository_name(repo_name) or qualify_pool_name(repo_name)


def product_repository_root(base_url: str, repo_name: str) -> str:
    """The repository root of a qualified Product repository name: `/update`
    for a `SUSE:Updates:` name, `/product` for a `SUSE:Products:` one.

    Raises `ValueError` for a name that does not qualify.
    """
    update = qualify_repository_name(repo_name)
    if update is not None:
        return repository_root_url(base_url, update)
    pool = qualify_pool_name(repo_name)
    if pool is not None:
        return pool_root_url(base_url, pool)
    raise ValueError("not a qualified Product repository name")


def product_repository_order(
    current: Iterable[str], historical: Iterable[str]
) -> tuple[str, ...]:
    """The qualified Product repositories of one Product in tier order.

    The current tier in the order of Repository Traversal, then the
    historical names that are not current, in the same order; unqualified
    and duplicate names are dropped.
    """
    ordered = order_tier(current, qualify=qualify_product_repository)
    seen = set(ordered)
    later = order_tier(historical, qualify=qualify_product_repository)
    return (*ordered, *(name for name in later if name not in seen))


@dataclass(frozen=True, slots=True)
class ExaminationFailure:
    """A failed examination with its bounded failure category."""

    category: RepositoryFailureCategory
    http_status: int | None = None


@dataclass(frozen=True, slots=True)
class UpdateinfoResult:
    """A complete `updateinfo` examination; empty without an advisory."""

    snapshot: UpdateinfoSnapshot


@dataclass(frozen=True, slots=True)
class PrimaryResult:
    """A complete `primary` examination: the shipped files, the source RPM
    file names of its binary packages; empty when it ships nothing.

    `headers` maps a shipped file to the header location of the binary
    package whose header is read for it, when one has a header location;
    `by_name` maps a source package name to the shipped files that belong
    to it (`source_package_name()`), in ascending code-point order.
    """

    shipped: frozenset[str]
    headers: frozendict[str, HeaderLocation] = frozendict()
    by_name: frozendict[str, tuple[str, ...]] = frozendict()

    @classmethod
    def of(
        cls, shipped: frozenset[str], headers: dict[str, HeaderLocation]
    ) -> PrimaryResult:
        """A result with its index of `shipped` by source package name."""
        grouped: dict[str, list[str]] = {}
        for file_name in shipped:
            name = source_package_name(file_name)
            if name is not None:
                grouped.setdefault(name, []).append(file_name)
        return cls(
            shipped=shipped,
            headers=frozendict(headers),
            by_name=frozendict(
                (name, tuple(sorted(files))) for name, files in grouped.items()
            ),
        )


@dataclass(frozen=True, slots=True)
class HeaderResult:
    """A complete header examination: the CVE IDs that the changelog of
    the build names."""

    cve_ids: frozenset[str]


UpdateinfoExamination = UpdateinfoResult | ExaminationFailure
PrimaryExamination = PrimaryResult | ExaminationFailure
HeaderExamination = HeaderResult | ExaminationFailure


@dataclass(frozen=True, slots=True)
class NewFailure:
    """A failed examination reported once by `drain_new_failures()`, with
    the number of distinct requesters that requested it since the
    previous drain (`affected_occurrence_count`)."""

    repository: str
    data_type: ExaminedDataType
    failure: ExaminationFailure
    requesters: int


_Key = tuple[str, ExaminedDataType]
"""A repository and a repodata type, or a source RPM file name and
`package_header`."""
_Result = UpdateinfoResult | PrimaryResult | ExaminationFailure


class GitProductExaminations:
    """Product repository examinations of one detector invocation.

    `client` is the caller's shared HTTP client; it supplies the transport
    (TLS, shared retries), the timeout, and the `User-Agent`. No other
    default of the client is sent, and redirects are never followed
    automatically. `spacer` is the invocation's spacing state.
    `package_filter` is the set of package names of the selected
    occurrences: the `updateinfo` parse retains only the advisories with a
    source entry of one of them. `base_url` defaults to the validated
    `IBS_DOWNLOAD_BASE_URL`.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        spacer: RequestSpacer,
        package_filter: Collection[str],
        base_url: str | None = None,
    ) -> None:
        self._base_url = base_url or settings.ibs_download_base_url
        self._http = RepositoryHTTP(client, spacer)
        self._package_filter = frozenset(package_filter)
        self._results: dict[_Key, _Result] = {}
        self._headers: dict[str, HeaderExamination] = {}
        self._header_repositories: dict[str, str] = {}
        self._requesters: dict[_Key, set[uuid.UUID]] = {}
        self._new_failures: list[_Key] = []
        self._interner: dict[str, str] = {}
        self._lock = asyncio.Lock()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._results.clear()
        self._headers.clear()
        self._header_repositories.clear()
        self._requesters.clear()
        self._new_failures.clear()
        self._interner.clear()

    async def updateinfo(
        self, repository: str, *, requester: uuid.UUID
    ) -> UpdateinfoExamination:
        """The `updateinfo` examination of `repository`, performed at most
        once per instance; `requester` is the occurrence that needs it."""
        result = await self._examination(repository, "updateinfo", requester)
        assert not isinstance(result, PrimaryResult)
        return result

    async def primary(
        self, repository: str, *, requester: uuid.UUID
    ) -> PrimaryExamination:
        """The `primary` examination of `repository`, performed at most
        once per instance; `requester` is the occurrence that needs it."""
        result = await self._examination(repository, "primary", requester)
        assert not isinstance(result, UpdateinfoResult)
        return result

    async def package_header(
        self, repository: str, file_name: str, *, requester: uuid.UUID
    ) -> HeaderExamination:
        """The header examination of the shipped file `file_name`, performed
        at most once per instance; `requester` is the occurrence that needs
        it.

        The first call reads the package header through the header location
        that the complete `primary` examination of `repository` selected for
        `file_name`; without one, the examination fails as `rpm_header`. A
        later call for the same file name, through any repository, reuses
        that result. Requires a complete `primary` of `repository` that
        ships `file_name`.
        """
        key: _Key = (file_name, "package_header")
        self._requesters.setdefault(key, set()).add(requester)
        async with self._lock:
            cached = self._headers.get(file_name)
            if cached is not None:
                return cached
            primary = self._results[(repository, "primary")]
            assert isinstance(primary, PrimaryResult)
            assert file_name in primary.shipped
            location = primary.headers.get(file_name)
            result: HeaderExamination
            try:
                if location is None:
                    raise RepositoryDataError("rpm_header")
                data = await self._http.fetch_package_header(
                    product_repository_root(self._base_url, repository),
                    location.location,
                    location.end,
                )
                entries = parse_package_header(
                    data, start=location.start, end=location.end, source_rpm=file_name
                )
                del data
                named = {cve for entry in entries for cve in _CVE_ID.findall(entry)}
                result = HeaderResult(
                    frozenset(self._interner.setdefault(cve, cve) for cve in named)
                )
            except RepositoryDataError as exc:
                result = ExaminationFailure(
                    category=exc.category, http_status=exc.http_status
                )
                self._header_repositories[file_name] = repository
                self._new_failures.append(key)
            self._headers[file_name] = result
            return result

    def drain_new_failures(self) -> list[NewFailure]:
        """The examinations that failed since the previous call, in
        examination order, each reported exactly once, with the distinct
        requesters counted since the previous call. Resets the counts.

        A failed header examination is reported with the repository whose
        `primary` located the header."""
        drained = [
            NewFailure(
                repository=(
                    self._header_repositories[key[0]]
                    if key[1] == "package_header"
                    else key[0]
                ),
                data_type=key[1],
                failure=self._failure(key),
                requesters=len(self._requesters.get(key, ())),
            )
            for key in self._new_failures
        ]
        self._new_failures = []
        self._requesters.clear()
        return drained

    def _failure(self, key: _Key) -> ExaminationFailure:
        result = (
            self._headers[key[0]] if key[1] == "package_header" else self._results[key]
        )
        assert isinstance(result, ExaminationFailure)
        return result

    async def _examination(
        self, repository: str, data_type: DataType, requester: uuid.UUID
    ) -> _Result:
        root = product_repository_root(self._base_url, repository)
        key: _Key = (repository, data_type)
        self._requesters.setdefault(key, set()).add(requester)
        async with self._lock:
            cached = self._results.get(key)
            if cached is not None:
                return cached
            result: _Result
            try:
                result = await self._examine(root, data_type)
            except RepositoryDataError as exc:
                result = ExaminationFailure(
                    category=exc.category, http_status=exc.http_status
                )
                self._new_failures.append(key)
            self._results[key] = result
            if (
                isinstance(result, UpdateinfoResult)
                and result.snapshot.malformed_advisory_count
            ):
                logger.warning(
                    ADVISORIES_IGNORED_EVENT,
                    repository=repository,
                    reason_category=MALFORMED_ADVISORY_CATEGORY,
                    advisory_count=result.snapshot.malformed_advisory_count,
                )
            return result

    async def _examine(self, root: str, data_type: DataType) -> _Result:
        """One examination under the snapshot protocol (R1, artifact, R2,
        one restart)."""
        first = await self._identity(root, data_type)
        for _ in range(2):
            if first is None:
                return _complete_without_artifact(data_type)
            outcome = await self._read(root, first, data_type)
            second = await self._identity(root, data_type)
            if second == first:
                return outcome
            first = second
        raise RepositoryDataError("snapshot_changed")

    async def _identity(
        self, root: str, data_type: DataType
    ) -> ArtifactIdentity | None:
        """The identity of the `data_type` entry; `None` for HTTP 404 and,
        for `updateinfo`, for no entry. No `primary` entry fails."""
        content = await self._http.fetch_repomd(root)
        if content is None:
            return None
        identity = parse_repomd(content, data_type)
        if identity is None and data_type == "primary":
            raise RepositoryDataError("xml_structure")
        return identity

    async def _read(
        self, root: str, identity: ArtifactIdentity, data_type: DataType
    ) -> _Result:
        if data_type == "updateinfo":
            updateinfo = UpdateinfoParser(
                metadata_timestamp=identity.timestamp,
                package_filter=self._package_filter,
                types=None,
                retain_builds=True,
                interner=self._interner,
            )
            snapshot = await self._fetch(
                root, identity, updateinfo, UPDATEINFO_MAX_COMPRESSED_BYTES
            )
            return UpdateinfoResult(snapshot)
        parser = PrimaryParser(interner=self._interner, header_locations=True)
        shipped = await self._fetch(
            root, identity, parser, PRIMARY_MAX_COMPRESSED_BYTES
        )
        return PrimaryResult.of(shipped, parser.header_locations)

    async def _fetch[T](
        self,
        root: str,
        identity: ArtifactIdentity,
        sink: ArtifactSink[T],
        max_compressed: int,
    ) -> T:
        return await self._http.fetch_artifact(
            root, identity, sink, max_compressed=max_compressed
        )


def _complete_without_artifact(data_type: DataType) -> _Result:
    if data_type == "updateinfo":
        return UpdateinfoResult(_EMPTY_SNAPSHOT)
    return PrimaryResult(frozenset())
