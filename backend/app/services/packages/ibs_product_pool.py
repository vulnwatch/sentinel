"""Pool repository examinations of the Product GA evidence.

Implements docs/features/packages/ibs-product-release-detection.md,
Product GA Evidence, for one detector invocation, without any database,
Redis, or filesystem access:

- Pool Repositories: the qualified `SUSE:Products:` names
  (`qualify_pool_name()`), their `/product` roots, and their order
  (`pool_order()`: current tier, then the historical names not already
  current, each in the order of Repository Traversal);
- Pool Examination, under the rules of
  docs/features/integrations/product-repository-downloads.md: anonymous
  requests (Download Origin), the HTTP and Redirect Contract with its one
  permitted redirect of the primary artifact, the Repomd Contract applied
  to the `primary` entry, Checksums, Resource and XML Safety with the
  primary limits, Snapshot Consistency over the primary identity tuple,
  and the Primary Document (`ibs_primary`). HTTP 404 for `repomd.xml`,
  and a primary location that does not end with `.gz`, such as a zstd
  primary, are complete pools that ship nothing, the latter without an
  artifact request: the shared rules read zstd, and this pool rule keeps
  the pool evidence on gzip primaries on purpose (Accepted Limitations,
  Other compressions);
- Pool Builds and Reuse and Cost: each pool is examined at most once per
  invocation; a complete or failed result is reused and never repeated;
- Fetcher: Request Delay: every request, a redirect and a consistency
  restart included, first waits on the invocation's shared spacer.

`ProductPoolExaminations` is used once per invocation as an async context
manager by the IBS stage, which logs `ibs_product_release_repository_failed`
for each failed pool that `drain_new_failures()` reports; this module logs
nothing. Repository failures become `PoolFailure`; cancellation,
`SoftTimeLimitExceeded`, `MemoryError`, and programming errors propagate.
Nothing is retained across invocations.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass
from types import TracebackType
from typing import Final, Self

import httpx

from app.config import settings
from app.services.packages.ibs_primary import PrimaryParser
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_repodata import (
    PRIMARY_MAX_COMPRESSED_BYTES,
    ArtifactIdentity,
    NonGzipPrimary,
    RepositoryDataError,
    RepositoryFailureCategory,
    order_tier,
    parse_pool_repomd,
    pool_root_url,
    qualify_pool_name,
)
from app.services.packages.ibs_repository_http import RepositoryHTTP


@dataclass(frozen=True, slots=True)
class PoolContents:
    """A complete pool examination: the source RPM file names it ships.

    Empty for a pool whose `repomd.xml` answered HTTP 404 or whose primary
    location does not end with `.gz`.
    """

    source_rpms: frozenset[str]


@dataclass(frozen=True, slots=True)
class PoolFailure:
    """A failed pool examination with its bounded reason category."""

    category: RepositoryFailureCategory
    http_status: int | None = None


PoolExamination = PoolContents | PoolFailure

_NOTHING: Final = PoolContents(source_rpms=frozenset())


def pool_order(current: Iterable[str], historical: Iterable[str]) -> tuple[str, ...]:
    """The qualified pool names in the order of Repository Traversal.

    The current tier in its deterministic order, then the historical names
    that are not current, in the same order; unqualified and duplicate
    names are dropped.
    """
    ordered = order_tier(current, qualify=qualify_pool_name)
    seen = set(ordered)
    later = order_tier(historical, qualify=qualify_pool_name)
    return (*ordered, *(name for name in later if name not in seen))


class ProductPoolExaminations:
    """Pool examinations of one detector invocation.

    `client` is the caller's shared HTTP client; it supplies the transport
    (TLS, shared retries), the timeout, and the `User-Agent`. No other
    default of the client is sent, and redirects are never followed
    automatically. `spacer` is the invocation's spacing state, shared with
    its other repository and IBS requests. `base_url` defaults to the
    validated `IBS_DOWNLOAD_BASE_URL`.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        spacer: RequestSpacer,
        base_url: str | None = None,
    ) -> None:
        self._base_url = base_url or settings.ibs_download_base_url
        self._http = RepositoryHTTP(client, spacer)
        self._results: dict[str, PoolExamination] = {}
        self._new_failures: list[tuple[str, PoolFailure]] = []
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
        self._new_failures.clear()
        self._interner.clear()

    async def examine(self, pool: str) -> PoolExamination:
        """The examination of `pool`, performed at most once per instance.

        `pool` must be a qualified pool name (`qualify_pool_name()`);
        anything else raises `ValueError` without a request. A complete or
        failed result is returned again for every later call.
        """
        segments = qualify_pool_name(pool)
        if segments is None:
            raise ValueError("not a qualified pool repository name")
        async with self._lock:
            cached = self._results.get(pool)
            if cached is not None:
                return cached
            result: PoolExamination
            try:
                result = await self._examine(pool_root_url(self._base_url, segments))
            except RepositoryDataError as exc:
                result = PoolFailure(category=exc.category, http_status=exc.http_status)
                self._new_failures.append((pool, result))
            self._results[pool] = result
            return result

    def drain_new_failures(self) -> list[tuple[str, PoolFailure]]:
        """The pools whose examination failed since the previous call, in
        examination order; each failed pool is reported exactly once."""
        drained = self._new_failures
        self._new_failures = []
        return drained

    async def _examine(self, root: str) -> PoolContents:
        """One pool examination under the snapshot protocol."""
        first = await self._fetch_repomd(root)
        for _ in range(2):
            if not isinstance(first, ArtifactIdentity):
                return _NOTHING
            source_rpms = await self._http.fetch_artifact(
                root,
                first,
                PrimaryParser(interner=self._interner),
                max_compressed=PRIMARY_MAX_COMPRESSED_BYTES,
            )
            second = await self._fetch_repomd(root)
            if second == first:
                return PoolContents(source_rpms=source_rpms)
            first = second
        raise RepositoryDataError("snapshot_changed")

    async def _fetch_repomd(
        self, root: str
    ) -> ArtifactIdentity | NonGzipPrimary | None:
        """The primary identity, `NonGzipPrimary`, or `None` for HTTP 404."""
        content = await self._http.fetch_repomd(root)
        return None if content is None else parse_pool_repomd(content)
