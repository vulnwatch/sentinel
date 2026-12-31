"""The Git track release reconciliation.

Implements docs/features/packages/git-track-release-detection.md (Scope;
Sources of a Track; Evidence; Derivation; Shared Reconciliation; Trusted
Observation Application; RabbitMQ Pull Request Acceleration; Error
Handling; Metrics; Structured Logs) for the periodic fetcher and the
per-Ticket catch-up of `detect_git_track_releases`, for the pull request
events of the IBS RabbitMQ consumer, and for the example dataset loader:

- `select_git_track_ids()` is the read-only selection of the tracks in
  Scope: Git tracks of active Tickets with a CVE that are not settled.
- `load_git_track_snapshots()` reads the snapshot of the selected tracks
  in one read-only transaction: Ticket CVE, package, reference, creation
  time, affectedness, delivery, `fix_evidence_count`, pull request rows,
  and the sources (the own codestream and those of every covering track).
- `reconcile_git_track_releases()` is the shared operation. It reads the
  sources and pull requests of every track from SMELT and `src.suse.de`
  outside every transaction, then applies each complete observation in one
  transaction of its own (`_apply_locally()`). No request, wait, or
  publication occurs while the Ticket row lock is held.
- `select_pull_request_event_tracks()` is the read-only selection of a
  RabbitMQ pull request event: the tracks in Scope of a stored row of the
  pull request, of a package that the event repository matches, or of a
  package that a named repository matches; a candidate of the last two
  conditions is kept only when a source's SMELT location has the event
  base branch. It makes no request to `src.suse.de`.
- `apply_git_track_observation()` applies one complete observation that
  its only caller, the example dataset loader, supplies, in that caller's
  transaction and without a network request.

`_apply_locally()` and `apply_git_track_observation()` are the only
functions that take the Ticket row lock; both write through
`_write_observation()` (Local Outcome steps 4 to 7).

Reads are reused within one invocation: every codestream location and
branch commit, package entry, package state, pull request list, pull
request, and search is requested at most once, and a failed read fails
every track that needs it. A package state is kept only as the entry
counts of the CVEs of the selected tracks of its package, never as text.

Changelogs and pull requests contain personal data: nothing of their
content is stored or logged; rows hold only the fields of
`GitTrackPullRequest`.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Final, Literal

import httpx
import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import String, and_, any_, exists, false, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.sql.elements import ColumnElement

from app.core.enums import (
    ACTIVE_TICKET_STATUSES,
    DeliveryStatus,
    GitPullRequestState,
    GitPullRequestType,
    PackageStatus,
    WorkflowType,
)
from app.core.exceptions import TicketNotMutableError
from app.core.external_strings import contains_inadmissible_character
from app.database import (
    async_session_factory,
    commit_definitely_failed,
    detach_post_commit_callbacks,
)
from app.models.cve import CVE
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service
from app.services.packages.git_package_sources import (
    PackageLocation,
    PackageUnobservable,
    locate_package,
    read_changelog,
)
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.smelt_codestream_location import (
    CodestreamLocation,
    CodestreamLookupError,
    CodestreamUnobservable,
    fetch_codestream_location,
)
from app.services.packages.suse_git_client import (
    DirectoryEntry,
    GitRepository,
    PackageEntry,
    PullRequest,
    PullRequestListState,
    RepositoryFile,
    SuseGitClient,
    SuseGitError,
    SuseGitNotFoundError,
    SuseGitUnauthorizedError,
)
from app.services.ticket_convergence_registry import (
    pending_ticket_convergence_effects,
)

logger = structlog.get_logger(__name__)

SOURCE_UNOBSERVABLE_EVENT: Final = "git_track_release_source_unobservable"
TRACK_FAILED_EVENT: Final = "git_track_release_track_failed"
TRACK_STALE_EVENT: Final = "git_track_release_track_stale"
RUN_COMPLETED_EVENT: Final = "git_track_release_run_completed"

TRANSPORT_CATEGORY: Final = "transport"
HTTP_STATUS_CATEGORY: Final = "http_status"
UNAUTHORIZED_CATEGORY: Final = "unauthorized"
INVALID_RESPONSE_CATEGORY: Final = "invalid_response"
CONCURRENT_UPDATE_CATEGORY: Final = "concurrent_update"
INVALID_DELIVERY_TRANSITION_CATEGORY: Final = "invalid_delivery_transition"
DATABASE_CATEGORY: Final = "database"
UNEXPECTED_CATEGORY: Final = "unexpected"

SNAPSHOT_BATCH_SIZE: Final = 1000
"""Most tracks or packages named by one snapshot statement."""

_OPEN_STATUSES: Final = (PackageStatus.ANALYSIS, PackageStatus.AFFECTED)
_UNKNOWN_REASONS: Final = frozenset({"codestream_unknown", "unsupported_repository"})
_ACTIVE_PULL_REQUEST_STATES: Final = frozenset(
    {GitPullRequestState.OPEN, GitPullRequestState.MERGED}
)

GitTrackReleaseOutcomeKind = Literal["created", "updated", "no_op", "failed"]
UnauthorizedPolicy = Literal["raise", "fail_remaining"]
"""What HTTP 401 does: end the invocation (a run), or fail the current and
every remaining track without further requests (a catch-up)."""

_Key = tuple[str, int]
"""A pull request: its repository without regard to letter case, and its
number."""


class GitTrackSelectionError(Exception):
    """The tracks or their snapshot could not be read."""


@dataclass(frozen=True, slots=True)
class GitTrackReleaseOutcome:
    """The result of one selected track."""

    track_id: uuid.UUID
    kind: GitTrackReleaseOutcomeKind


GitTrackReleaseOutcomeHook = Callable[[GitTrackReleaseOutcome], None]


@dataclass(frozen=True, slots=True)
class PullRequestRow:
    """The stored fields of one `GitTrackPullRequest`."""

    pull_request_type: GitPullRequestType
    repository: str
    number: int
    state: GitPullRequestState
    upstream_created_at: datetime
    upstream_closed_at: datetime | None

    @property
    def key(self) -> _Key:
        return (self.repository.casefold(), self.number)


@dataclass(frozen=True, slots=True)
class GitTrackSnapshot:
    """One selected track as step 1 of the Algorithm read it.

    `sources` is the own reference followed by the references of the
    covering tracks in ascending order.
    """

    track_id: uuid.UUID
    package_id: uuid.UUID
    ticket_id: uuid.UUID
    cve_id: str
    package_name: str
    reference: str
    created_at: datetime
    status: PackageStatus
    delivery_status: DeliveryStatus
    fix_evidence_count: int | None
    rows: tuple[PullRequestRow, ...]
    sources: tuple[str, ...]


def derive_delivery_status(
    fix_count: int, rows: Iterable[PullRequestRow]
) -> DeliveryStatus:
    """The delivery of a complete observation (Derivation, Delivery)."""
    if fix_count >= 1:
        return DeliveryStatus.RELEASED
    if any(row.state in _ACTIVE_PULL_REQUEST_STATES for row in rows):
        return DeliveryStatus.IN_PROGRESS
    return DeliveryStatus.PENDING


def requests_fixed(fix_count: int, fix_evidence_count: int | None) -> bool:
    """Whether the affectedness rule requests `FIXED` (Derivation)."""
    return fix_count > (fix_evidence_count or 0)


# ---------------------------------------------------------------------------
# Selection and snapshot (Algorithm step 1)
# ---------------------------------------------------------------------------


def _scope_condition() -> ColumnElement[bool]:
    """Scope: a Git track of an active Ticket with a CVE, not settled."""
    open_row = exists().where(
        GitTrackPullRequest.ticket_package_track_id == TicketPackageTrack.id,
        GitTrackPullRequest.state == GitPullRequestState.OPEN.value,
    )
    return and_(
        TicketPackageTrack.workflow_type == WorkflowType.GIT.value,
        Ticket.status.in_(ACTIVE_TICKET_STATUSES),
        Ticket.cve_id.is_not(None),
        or_(
            TicketPackageTrack.delivery_status != DeliveryStatus.RELEASED.value,
            TicketPackageTrack.status.in_(_OPEN_STATUSES),
            open_row,
        ),
    )


async def select_git_track_ids(
    db: AsyncSession, *, ticket_id: uuid.UUID | None = None
) -> list[uuid.UUID]:
    """The tracks in Scope, in ascending order; only those of `ticket_id`
    when given (none for a missing, inactive, or CVE-less Ticket).

    Read-only: no lock, write, commit, or rollback. Excluded, ineligible,
    and EOL records are included. Database exceptions propagate.
    """
    statement = (
        select(TicketPackageTrack.id)
        .join(TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id)
        .join(Ticket, Ticket.id == TicketPackage.ticket_id)
        .where(_scope_condition())
        .order_by(TicketPackageTrack.id)
    )
    if ticket_id is not None:
        statement = statement.where(Ticket.id == ticket_id)
    return list((await db.scalars(statement)).all())


def _batches[T](items: Sequence[T]) -> Iterable[Sequence[T]]:
    for start in range(0, len(items), SNAPSHOT_BATCH_SIZE):
        yield items[start : start + SNAPSHOT_BATCH_SIZE]


async def load_git_track_snapshots(
    db: AsyncSession, track_ids: Collection[uuid.UUID]
) -> list[GitTrackSnapshot]:
    """The snapshot of each of `track_ids` that is in Scope, ordered by
    track ID.

    Read-only: no lock, write, commit, or rollback; the caller ends the
    transaction. Coverage uses every Git track of the same package,
    whatever its exclusion markers or state, and the persisted Product
    occurrences of both tracks (Tracks That Serve the Same Products).
    Database exceptions propagate.
    """
    ids = sorted(set(track_ids))
    tracks: list[
        tuple[
            uuid.UUID,
            uuid.UUID,
            uuid.UUID,
            str,
            str,
            str,
            datetime,
            str,
            str,
            int | None,
        ]
    ] = []
    for batch in _batches(ids):
        found = await db.execute(
            select(
                TicketPackageTrack.id,
                TicketPackage.id,
                Ticket.id,
                CVE.cve_id,
                TicketPackage.package_name,
                TicketPackageTrack.reference,
                TicketPackageTrack.created_at,
                TicketPackageTrack.status,
                TicketPackageTrack.delivery_status,
                TicketPackageTrack.fix_evidence_count,
            )
            .select_from(TicketPackageTrack)
            .join(
                TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id
            )
            .join(Ticket, Ticket.id == TicketPackage.ticket_id)
            .join(CVE, CVE.id == Ticket.cve_id)
            .where(_scope_condition(), TicketPackageTrack.id.in_(batch))
        )
        tracks.extend(found.all())
    if not tracks:
        return []

    selected = [row[0] for row in tracks]
    rows: dict[uuid.UUID, list[PullRequestRow]] = defaultdict(list)
    for batch in _batches(selected):
        for pull_request in await db.scalars(
            select(GitTrackPullRequest).where(
                GitTrackPullRequest.ticket_package_track_id.in_(batch)
            )
        ):
            rows[pull_request.ticket_package_track_id].append(_stored(pull_request))

    package_ids = sorted({row[1] for row in tracks})
    siblings: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = defaultdict(list)
    for batch in _batches(package_ids):
        sibling_rows = await db.execute(
            select(
                TicketPackageTrack.id,
                TicketPackageTrack.ticket_package_id,
                TicketPackageTrack.reference,
            ).where(
                TicketPackageTrack.ticket_package_id.in_(batch),
                TicketPackageTrack.workflow_type == WorkflowType.GIT.value,
            )
        )
        for sibling_id, package_id, reference in sibling_rows.all():
            siblings[package_id].append((sibling_id, reference))

    sibling_ids = sorted(
        sibling_id for members in siblings.values() for sibling_id, _ in members
    )
    products: dict[uuid.UUID, set[uuid.UUID]] = defaultdict(set)
    for batch in _batches(sibling_ids):
        occurrences = await db.execute(
            select(
                TicketPackageProduct.ticket_package_track_id,
                TicketPackageProduct.product_id,
            ).where(TicketPackageProduct.ticket_package_track_id.in_(batch))
        )
        for track_id, product_id in occurrences.all():
            products[track_id].add(product_id)

    snapshots: list[GitTrackSnapshot] = []
    for (
        track_id,
        package_id,
        ticket_id,
        cve_id,
        package_name,
        reference,
        created_at,
        status,
        delivery_status,
        fix_evidence_count,
    ) in sorted(tracks, key=lambda row: row[0]):
        own = products[track_id]
        covering = sorted(
            sibling_reference
            for sibling_id, sibling_reference in siblings[package_id]
            if sibling_id != track_id and products[sibling_id] >= own
        )
        snapshots.append(
            GitTrackSnapshot(
                track_id=track_id,
                package_id=package_id,
                ticket_id=ticket_id,
                cve_id=cve_id,
                package_name=package_name,
                reference=reference,
                created_at=created_at,
                status=PackageStatus(status),
                delivery_status=DeliveryStatus(delivery_status),
                fix_evidence_count=fix_evidence_count,
                rows=tuple(sorted(rows[track_id], key=lambda row: row.key)),
                sources=(reference, *covering),
            )
        )
    return snapshots


def _stored(pull_request: GitTrackPullRequest) -> PullRequestRow:
    return PullRequestRow(
        pull_request_type=GitPullRequestType(pull_request.pull_request_type),
        repository=pull_request.repository,
        number=pull_request.number,
        state=GitPullRequestState(pull_request.state),
        upstream_created_at=pull_request.upstream_created_at,
        upstream_closed_at=pull_request.upstream_closed_at,
    )


# ---------------------------------------------------------------------------
# Reads (Algorithm step 2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Failed:
    """A failed read: its bounded reason, and whether it was an HTTP 404
    without a meaning of its own (an unserved commit)."""

    category: str
    http_status: int | None = None
    not_found: bool = False


class _ReadFailedError(Exception):
    def __init__(self, failed: _Failed) -> None:
        super().__init__(failed.category)
        self.failed = failed


@dataclass(frozen=True, slots=True)
class _ObservedSource:
    reference: str
    codestream: CodestreamLocation
    package: PackageLocation
    counts: Mapping[str, int]

    @property
    def submodule(self) -> bool:
        return self.package.directory is None


@dataclass(frozen=True, slots=True)
class _UnobservableSource:
    reference: str
    reason: str

    @property
    def unknown(self) -> bool:
        return self.reason in _UNKNOWN_REASONS


_Source = _ObservedSource | _UnobservableSource
_Counts = Mapping[str, int] | None
_Location = tuple[CodestreamLocation, str] | CodestreamUnobservable


async def _attempt[T](read: Callable[[], Awaitable[T]]) -> T | _Failed:
    """Run one read; a failure becomes its `_Failed` result.

    HTTP 401 propagates, and so do cancellation, `SoftTimeLimitExceeded`,
    and `MemoryError`.
    """
    try:
        return await read()
    except SuseGitUnauthorizedError:
        raise
    except _ReadFailedError as exc:
        # A nested read failed: this read fails for the same reason.
        return exc.failed
    except SuseGitNotFoundError:
        return _Failed(HTTP_STATUS_CATEGORY, 404, not_found=True)
    except (SuseGitError, CodestreamLookupError) as exc:
        return _Failed(exc.category, exc.http_status)
    except SoftTimeLimitExceeded, MemoryError:
        raise
    except Exception:
        return _Failed(UNEXPECTED_CATEGORY)


class _Reads:
    """Every upstream read of one invocation, each requested at most once."""

    def __init__(
        self, http: httpx.AsyncClient, git: SuseGitClient, spacer: RequestSpacer
    ):
        self._http = http
        self._git = git
        self._spacer = spacer
        self._locations: dict[str, _Location | _Failed] = {}
        self._entries: dict[tuple[str, str, str], PackageEntry | _Failed | None] = {}
        self._states: dict[
            tuple[str, str, str | None, frozenset[str]], _Counts | _Failed
        ] = {}
        self._lists: dict[
            tuple[str, str, PullRequestListState], tuple[PullRequest, ...] | _Failed
        ] = {}
        self._pulls: dict[_Key, PullRequest | _Failed | None] = {}
        self._searches: dict[tuple[str, str, int], tuple[int, ...] | _Failed] = {}
        self._sources: dict[tuple[str, str, frozenset[str]], _Source | _Failed] = {}

    @staticmethod
    async def _cached[K, T](
        cache: dict[K, T | _Failed], key: K, read: Callable[[], Awaitable[T]]
    ) -> T:
        if key not in cache:
            cache[key] = await _attempt(read)
        value = cache[key]
        if isinstance(value, _Failed):
            raise _ReadFailedError(value)
        return value

    async def source(
        self, reference: str, package_name: str, cves: frozenset[str]
    ) -> _Source:
        """The result of one source of a package (Source Results)."""

        async def read() -> _Source:
            location = await self._location(reference)
            if isinstance(location, CodestreamUnobservable):
                return _UnobservableSource(reference, location.reason)
            codestream, commit = location
            entry = await self.entry(codestream.repository, commit, package_name)
            package = locate_package(
                codestream.repository,
                commit=commit,
                package_name=package_name,
                entry=entry,
            )
            if isinstance(package, PackageUnobservable):
                return _UnobservableSource(reference, package.reason)
            counts = await self.counts(
                package.repository,
                package.commit,
                package.directory,
                cves,
                files=package.files,
            )
            if counts is None:
                return _UnobservableSource(reference, "changelog_absent")
            return _ObservedSource(reference, codestream, package, counts)

        return await self._cached(self._sources, (reference, package_name, cves), read)

    async def _location(self, reference: str) -> _Location:
        async def read() -> _Location:
            found = await fetch_codestream_location(
                self._http, codestream_name=reference, waiter=self._spacer
            )
            if isinstance(found, CodestreamUnobservable):
                return found
            commit = await self._git.get_branch_commit(found.repository, found.branch)
            return (found, commit)

        return await self._cached(self._locations, reference, read)

    async def entry(
        self, repository: GitRepository, commit: str, package_name: str
    ) -> PackageEntry | None:
        async def read() -> PackageEntry | None:
            return await self._git.get_package_entry(
                repository, package_name, commit=commit
            )

        return await self._cached(
            self._entries, (repository.full_name.casefold(), commit, package_name), read
        )

    async def counts(
        self,
        repository: GitRepository,
        commit: str,
        directory: str | None,
        cves: frozenset[str],
        *,
        files: tuple[RepositoryFile, ...] | None = None,
    ) -> _Counts:
        """The entry counts of `cves` in one package state, or `None` when
        it has no `.changes` file."""

        async def read() -> _Counts:
            changelog = await read_changelog(
                self._git, repository, commit=commit, directory=directory, files=files
            )
            if changelog is None:
                return None
            counts = changelog.entry_counts()
            return {cve: counts[cve] for cve in cves if cve in counts}

        key = (repository.full_name.casefold(), commit, directory, cves)
        return await self._cached(self._states, key, read)

    async def pull_requests(
        self, repository: GitRepository, branch: str, state: PullRequestListState
    ) -> tuple[PullRequest, ...]:
        async def read() -> tuple[PullRequest, ...]:
            return await self._git.list_pull_requests(
                repository, base_branch=branch, state=state
            )

        key = (repository.full_name.casefold(), branch, state)
        return await self._cached(self._lists, key, read)

    async def pull_request(
        self, repository: GitRepository, number: int
    ) -> PullRequest | None:
        async def read() -> PullRequest | None:
            return await self._git.get_pull_request(repository, number)

        key = (repository.full_name.casefold(), number)
        return await self._cached(self._pulls, key, read)

    async def search(
        self, codestream: GitRepository, package: GitRepository, number: int
    ) -> tuple[int, ...]:
        async def read() -> tuple[int, ...]:
            return await self._git.search_codestream_pull_requests(
                codestream, package_repository=package, package_number=number
            )

        key = (codestream.full_name.casefold(), package.full_name.casefold(), number)
        return await self._cached(self._searches, key, read)


@dataclass(frozen=True, slots=True)
class _Observation:
    """A complete observation: the fix count and the resulting rows."""

    fix_count: int
    rows: Mapping[_Key, PullRequestRow]


def _targets(pull_request: PullRequest, repository: GitRepository, branch: str) -> bool:
    return pull_request.repository.same_as(repository) and (
        pull_request.base_branch == branch
    )


def _key(pull_request: PullRequest) -> _Key:
    return (pull_request.repository.full_name.casefold(), pull_request.number)


async def _observe(
    reads: _Reads,
    snapshot: GitTrackSnapshot,
    sources: Sequence[_Source],
    cves: frozenset[str],
) -> _Observation:
    """The pull requests of a track over its observed sources (Evidence,
    Pull Requests steps 1 to 4). Raises `_ReadFailedError` for a failed read."""
    observed = [source for source in sources if isinstance(source, _ObservedSource)]
    unknown = any(
        isinstance(source, _UnobservableSource) and source.unknown for source in sources
    )
    cve = snapshot.cve_id
    fix_count = max(source.counts.get(cve, 0) for source in observed)
    stored = {row.key: row for row in snapshot.rows}
    rows: dict[_Key, PullRequestRow] = dict(stored)
    found: set[_Key] = set()
    kept: set[_Key] = set()

    def record(pull_request: PullRequest, kind: GitPullRequestType) -> None:
        key = _key(pull_request)
        found.add(key)
        rows[key] = PullRequestRow(
            pull_request_type=kind,
            repository=pull_request.repository.full_name,
            number=pull_request.number,
            state=GitPullRequestState(pull_request.state),
            upstream_created_at=pull_request.created_at,
            upstream_closed_at=pull_request.closed_at,
        )

    async def addresses(
        source: _ObservedSource, pull_request: PullRequest
    ) -> bool | None:
        """Whether the pull request adds an entry for the CVE; `None` when
        the comparison is not possible.

        In a package directory, the package entry is read at each commit
        first: when the package is not a directory there (absent, or a
        submodule or another type), the comparison is not possible.
        """
        counts: list[Mapping[str, int]] = []
        directory = source.package.directory
        for commit in (pull_request.head_commit, pull_request.merge_base):
            if commit is None:
                return None
            files: tuple[RepositoryFile, ...] | None = None
            if directory is not None:
                entry = await reads.entry(source.package.repository, commit, directory)
                if not isinstance(entry, DirectoryEntry):
                    return None
                files = entry.files
            try:
                state = await reads.counts(
                    source.package.repository, commit, directory, cves, files=files
                )
            except _ReadFailedError as exc:
                if exc.failed.not_found:
                    return None
                raise
            counts.append(state or {})
        head, base = counts
        return head.get(cve, 0) > base.get(cve, 0)

    # Steps 1 and 2: open pull requests, and recently merged ones when this
    # observation changes the track to RELEASED or FIXED.
    with_merged = (
        fix_count >= 1 and snapshot.delivery_status is not DeliveryStatus.RELEASED
    ) or (
        requests_fixed(fix_count, snapshot.fix_evidence_count)
        and snapshot.status in _OPEN_STATUSES
    )
    for source in observed:
        repository = source.package.repository
        branch = source.codestream.branch
        kind = (
            GitPullRequestType.PACKAGE
            if source.submodule
            else GitPullRequestType.CODESTREAM
        )
        for pull_request in await reads.pull_requests(repository, branch, "open"):
            if not _targets(pull_request, repository, branch):
                continue
            verdict = await addresses(source, pull_request)
            key = _key(pull_request)
            if verdict:
                record(pull_request, kind)
            elif (
                verdict is None
                and key in stored
                and stored[key].state is GitPullRequestState.OPEN
            ):
                kept.add(key)
        if not with_merged:
            continue
        for pull_request in await reads.pull_requests(repository, branch, "closed"):
            if (
                pull_request.state != "merged"
                or pull_request.closed_at is None
                or pull_request.closed_at < snapshot.created_at
                or not _targets(pull_request, repository, branch)
            ):
                continue
            if await addresses(source, pull_request):
                record(pull_request, kind)

    # A pull request belongs to an observed source when it targets the
    # source's branch in its package repository (package pull requests) or
    # in its codestream repository (codestream pull requests).
    observed_targets = {
        (repository.full_name.casefold(), source.codestream.branch)
        for source in observed
        for repository in (source.package.repository, source.codestream.repository)
    }

    async def revisit(kind: GitPullRequestType) -> None:
        """Step 3 for the stored open rows of `kind` that no step found."""
        for key, row in sorted(stored.items()):
            if (
                row.state is not GitPullRequestState.OPEN
                or row.pull_request_type is not kind
                or key in found
                or key in kept
            ):
                continue
            pull_request = await reads.pull_request(
                GitRepository.from_full_name(row.repository), row.number
            )
            if pull_request is None:
                del rows[key]
            elif pull_request.state != "open":
                rows[key] = replace(
                    row,
                    state=GitPullRequestState(pull_request.state),
                    upstream_created_at=pull_request.created_at,
                    upstream_closed_at=pull_request.closed_at,
                )
            elif unknown and (
                (
                    pull_request.repository.full_name.casefold(),
                    pull_request.base_branch,
                )
                not in observed_targets
            ):
                continue  # It can belong to the unknown source.
            else:
                del rows[key]

    # Step 3 for the package pull requests, then step 4, then step 3 for the
    # codestream pull requests that step 4 did not find.
    await revisit(GitPullRequestType.PACKAGE)
    submodules = [source for source in observed if source.submodule]
    package_rows = sorted(
        (key, row)
        for key, row in rows.items()
        if row.pull_request_type is GitPullRequestType.PACKAGE
        and row.state in _ACTIVE_PULL_REQUEST_STATES
    )
    for _, row in package_rows:
        repository = GitRepository.from_full_name(row.repository)
        for source in submodules:
            if not source.package.repository.same_as(repository):
                continue
            codestream = source.codestream
            for number in await reads.search(
                codestream.repository, repository, row.number
            ):
                candidate = await reads.pull_request(codestream.repository, number)
                if candidate is None or not _targets(
                    candidate, codestream.repository, codestream.branch
                ):
                    continue
                # A closed one only updates an existing row.
                if candidate.state != "closed" or _key(candidate) in rows:
                    record(candidate, GitPullRequestType.CODESTREAM)
    await revisit(GitPullRequestType.CODESTREAM)

    return _Observation(fix_count=fix_count, rows=rows)


# ---------------------------------------------------------------------------
# Local outcome (Algorithm step 3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _LocalResult:
    kind: Literal["created", "updated", "no_op"] = "no_op"
    wrote: bool = False
    stale: bool = False
    concurrent: bool = False


async def _apply_locally(
    db: AsyncSession, snapshot: GitTrackSnapshot, observation: _Observation
) -> _LocalResult:
    """Lock the Ticket, guard the snapshot, and apply one observation.

    The only function of the detector that takes the Ticket row lock
    (Local Outcome steps 1 to 7). Performs no external I/O and never
    commits or rolls back; flushes its writes. Database exceptions,
    `TicketNotMutableError`, and `InvalidDeliveryStatusTransition`
    propagate.
    """
    ticket = (
        await db.execute(
            select(Ticket)
            .where(Ticket.id == snapshot.ticket_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if (
        ticket is None
        or ticket.status not in ACTIVE_TICKET_STATUSES
        or ticket.cve_id is None
    ):
        return _LocalResult(stale=True)
    cve_id = await db.scalar(select(CVE.cve_id).where(CVE.id == ticket.cve_id))
    loaded = (
        await db.execute(
            select(TicketPackageTrack, TicketPackage.package_name)
            .join(
                TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id
            )
            .where(
                TicketPackageTrack.id == snapshot.track_id,
                TicketPackage.id == snapshot.package_id,
                TicketPackage.ticket_id == ticket.id,
            )
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    if loaded is None:
        return _LocalResult(stale=True)
    track, package_name = loaded
    if (
        track.workflow_type != WorkflowType.GIT.value
        or track.reference != snapshot.reference
        or package_name != snapshot.package_name
        or cve_id != snapshot.cve_id
    ):
        return _LocalResult(stale=True)

    stored = list(
        await db.scalars(
            select(GitTrackPullRequest)
            .where(GitTrackPullRequest.ticket_package_track_id == track.id)
            .execution_options(populate_existing=True)
        )
    )
    current_rows = frozenset(_stored(row) for row in stored)
    wanted_rows = frozenset(observation.rows.values())
    delivery = DeliveryStatus(track.delivery_status)
    status = PackageStatus(track.status)
    evidence = track.fix_evidence_count
    fix_count = observation.fix_count
    target = (
        delivery
        if delivery is DeliveryStatus.RELEASED
        else derive_delivery_status(fix_count, observation.rows.values())
    )
    fixed = requests_fixed(fix_count, evidence)

    # Step 3: another invocation observed the track in the meantime.
    if (delivery, evidence, current_rows) != (
        snapshot.delivery_status,
        snapshot.fix_evidence_count,
        frozenset(snapshot.rows),
    ):
        already = (
            current_rows == wanted_rows
            and target is delivery
            and not (
                fixed and (status in _OPEN_STATUSES or status is PackageStatus.FIXED)
            )
        )
        return _LocalResult() if already else _LocalResult(concurrent=True)

    writes = await _write_observation(
        db,
        ticket_id=snapshot.ticket_id,
        package_id=snapshot.package_id,
        track=track,
        stored=stored,
        rows=observation.rows,
        target=target,
        fixed=fixed,
        fix_count=fix_count,
    )
    return _LocalResult(kind=writes.kind, wrote=writes.wrote)


@dataclass(frozen=True, slots=True)
class _Writes:
    """What `_write_observation()` changed."""

    inserted: int
    changed: int
    delivery_changed: bool
    status_changed: bool
    evidence_changed: bool

    @property
    def kind(self) -> Literal["created", "updated", "no_op"]:
        """`created` with an inserted row; `updated` with a changed or
        deleted row, delivery, or status; otherwise `no_op` (Metrics)."""
        if self.inserted:
            return "created"
        if self.changed or self.delivery_changed or self.status_changed:
            return "updated"
        return "no_op"

    @property
    def wrote(self) -> bool:
        return bool(self.kind != "no_op" or self.evidence_changed)


async def _write_observation(
    db: AsyncSession,
    *,
    ticket_id: uuid.UUID,
    package_id: uuid.UUID,
    track: TicketPackageTrack,
    stored: Sequence[GitTrackPullRequest],
    rows: Mapping[_Key, PullRequestRow],
    target: DeliveryStatus,
    fixed: bool,
    fix_count: int,
) -> _Writes:
    """Local Outcome steps 4 to 7 under the Ticket lock that the caller holds.

    `track` is the locked-current track, `stored` its pull request rows,
    `rows` the wanted rows by key, `target` the derived delivery (the
    persisted `RELEASED` is kept by the caller), and `fixed` the
    affectedness request. Inserts, updates, and deletes the rows; requests
    the delivery through `package_service.set_track_delivery_status()`
    (both forward transitions from `PENDING` to `RELEASED`); requests
    `FIXED` through `package_service.set_track_status()` as the system;
    and stores the fix count when the track is now `FIXED`. Flushes, never
    commits, takes no lock of its own, and performs no I/O.

    Raises:
        RuntimeError: a stored row that is not `open` would be deleted, or
            the system `FIXED` request is rejected; both are prevented by
            the callers' guards.
        InvalidDeliveryStatusTransition, TicketNotMutableError, and
            database exceptions propagate.
    """
    delivery = DeliveryStatus(track.delivery_status)

    # Step 4: the rows.
    inserted = changed = 0
    by_key = {(row.repository.casefold(), row.number): row for row in stored}
    for key, wanted in sorted(rows.items()):
        existing = by_key.pop(key, None)
        if existing is None:
            db.add(
                GitTrackPullRequest(
                    ticket_package_track_id=track.id,
                    pull_request_type=wanted.pull_request_type.value,
                    repository=wanted.repository,
                    number=wanted.number,
                    state=wanted.state.value,
                    upstream_created_at=wanted.upstream_created_at,
                    upstream_closed_at=wanted.upstream_closed_at,
                )
            )
            inserted += 1
        elif _stored(existing) != wanted:
            existing.pull_request_type = wanted.pull_request_type.value
            existing.repository = wanted.repository
            existing.state = wanted.state.value
            existing.upstream_created_at = wanted.upstream_created_at
            existing.upstream_closed_at = wanted.upstream_closed_at
            changed += 1
    for obsolete in by_key.values():
        if obsolete.state != GitPullRequestState.OPEN.value:
            msg = "only open pull request rows are ever deleted"
            raise RuntimeError(msg)
        await db.delete(obsolete)
        changed += 1
    if inserted or changed:
        await db.flush()

    # Step 5: the delivery.
    delivery_changed = False
    if target is not delivery:
        steps = (
            (DeliveryStatus.IN_PROGRESS, DeliveryStatus.RELEASED)
            if (delivery, target) == (DeliveryStatus.PENDING, DeliveryStatus.RELEASED)
            else (target,)
        )
        for step in steps:
            result = await package_service.set_track_delivery_status(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track.id,
                delivery_status=step,
            )
            delivery_changed |= (
                result.outcome is package_service.MutationOutcome.CHANGED
            )

    # Steps 6 and 7: the affectedness and the fix evidence count.
    status_changed = evidence_changed = False
    if fixed:
        outcome = (
            await package_service.set_track_status(
                db,
                ticket_id=ticket_id,
                package_id=package_id,
                track_id=track.id,
                status=PackageStatus.FIXED,
                acting_user_id=None,
                caller=package_service.SYSTEM_INVOCATION,
            )
        ).outcome
        if outcome is package_service.MutationOutcome.REJECTED:
            msg = "the system FIXED request was rejected"
            raise RuntimeError(msg)
        status_changed = outcome is package_service.MutationOutcome.CHANGED
        now = await db.scalar(
            select(TicketPackageTrack.status).where(TicketPackageTrack.id == track.id)
        )
        if now == PackageStatus.FIXED.value:
            track.fix_evidence_count = fix_count
            evidence_changed = True
            await db.flush()

    return _Writes(
        inserted=inserted,
        changed=changed,
        delivery_changed=delivery_changed,
        status_changed=status_changed,
        evidence_changed=evidence_changed,
    )


# ---------------------------------------------------------------------------
# The shared reconciliation
# ---------------------------------------------------------------------------


@dataclass
class _Run:
    """The state of one invocation."""

    reads: _Reads
    session_factory: async_sessionmaker[AsyncSession]
    fetcher_name: str | None
    hook: GitTrackReleaseOutcomeHook | None
    unauthorized: UnauthorizedPolicy
    outcomes: list[GitTrackReleaseOutcome] = field(default_factory=list)
    finished: set[uuid.UUID] = field(default_factory=set)

    async def execute(self, snapshots: Sequence[GitTrackSnapshot]) -> None:
        groups: dict[str, list[GitTrackSnapshot]] = defaultdict(list)
        for snapshot in snapshots:
            groups[snapshot.package_name].append(snapshot)
        try:
            for package_name in sorted(groups):
                await self._package(package_name, groups[package_name])
        except SuseGitUnauthorizedError:
            if self.unauthorized == "raise":
                raise
            for snapshot in snapshots:
                if snapshot.track_id not in self.finished:
                    self._fail(snapshot, _Failed(UNAUTHORIZED_CATEGORY))

    async def _package(
        self, package_name: str, tracks: Sequence[GitTrackSnapshot]
    ) -> None:
        cves = frozenset(track.cve_id for track in tracks)
        results: dict[str, _Source | _Failed] = {}
        for reference in sorted({ref for track in tracks for ref in track.sources}):
            try:
                results[reference] = await self.reads.source(
                    reference, package_name, cves
                )
            except _ReadFailedError as exc:
                results[reference] = exc.failed
        for reference, result in sorted(results.items()):
            if isinstance(result, _UnobservableSource):
                logger.warning(
                    SOURCE_UNOBSERVABLE_EVENT,
                    codestream=reference,
                    package_name=package_name,
                    affected_track_count=sum(
                        1 for track in tracks if reference in track.sources
                    ),
                    reason_category=result.reason,
                )
        for track in tracks:
            await self._track(track, [results[ref] for ref in track.sources], cves)

    async def _track(
        self,
        snapshot: GitTrackSnapshot,
        results: Sequence[_Source | _Failed],
        cves: frozenset[str],
    ) -> None:
        failure = next((r for r in results if isinstance(r, _Failed)), None)
        if failure is not None:
            self._fail(snapshot, failure)
            return
        sources = [r for r in results if not isinstance(r, _Failed)]
        if not any(isinstance(source, _ObservedSource) for source in sources):
            # Unobservable: the track keeps its state.
            self._finish(snapshot, "no_op")
            return
        try:
            observation = await _observe(self.reads, snapshot, sources, cves)
        except _ReadFailedError as exc:
            self._fail(snapshot, exc.failed)
            return
        except SuseGitUnauthorizedError, SoftTimeLimitExceeded, MemoryError:
            raise
        except Exception:
            self._fail(snapshot, _Failed(UNEXPECTED_CATEGORY))
            return
        await self._apply(snapshot, observation)

    async def _apply(
        self, snapshot: GitTrackSnapshot, observation: _Observation
    ) -> None:
        """Run the local outcome of one track as its own transaction."""
        kind: GitTrackReleaseOutcomeKind
        async with self.session_factory() as unit:
            try:
                local = await _apply_locally(unit, snapshot, observation)
            except TicketNotMutableError:
                await unit.rollback()
                self._log_stale(snapshot)
                kind = "no_op"
            except package_service.InvalidDeliveryStatusTransition:
                await unit.rollback()
                kind = self._failed(snapshot, INVALID_DELIVERY_TRANSITION_CATEGORY)
            except SQLAlchemyError:
                await unit.rollback()
                kind = self._failed(snapshot, DATABASE_CATEGORY)
            except SoftTimeLimitExceeded, MemoryError:
                raise
            except Exception:
                await unit.rollback()
                kind = self._failed(snapshot, UNEXPECTED_CATEGORY)
            else:
                kind = await self._finalize(unit, snapshot, local)
            # The result after the commit, before the session is closed.
            self._finish(snapshot, kind)

    async def _finalize(
        self, unit: AsyncSession, snapshot: GitTrackSnapshot, local: _LocalResult
    ) -> GitTrackReleaseOutcomeKind:
        if local.stale:
            await unit.rollback()
            self._log_stale(snapshot)
            return "no_op"
        if local.concurrent:
            await unit.rollback()
            return self._failed(snapshot, CONCURRENT_UPDATE_CATEGORY)
        if not local.wrote:
            await unit.rollback()
            return local.kind
        if pending_ticket_convergence_effects(unit) or detach_post_commit_callbacks(
            unit
        ):
            # Excluded by the specification (Local Outcome): a post-commit
            # effect that this owner would never run must not commit.
            await unit.rollback()
            return self._failed(snapshot, UNEXPECTED_CATEGORY)
        try:
            await unit.commit()
        except DBAPIError as exc:
            if not commit_definitely_failed(exc):
                raise
            await unit.rollback()
            return self._failed(snapshot, DATABASE_CATEGORY)
        return local.kind

    def _fail(self, snapshot: GitTrackSnapshot, failure: _Failed) -> None:
        self._log_failed(snapshot, failure.category, failure.http_status)
        self._finish(snapshot, "failed")

    def _failed(
        self, snapshot: GitTrackSnapshot, category: str
    ) -> GitTrackReleaseOutcomeKind:
        self._log_failed(snapshot, category, None)
        return "failed"

    def _log_failed(
        self, snapshot: GitTrackSnapshot, category: str, http_status: int | None
    ) -> None:
        fields: dict[str, object] = {}
        if self.fetcher_name is not None:
            fields["fetcher_name"] = self.fetcher_name
        if category == HTTP_STATUS_CATEGORY and http_status is not None:
            fields["http_status"] = http_status
        logger.warning(
            TRACK_FAILED_EVENT,
            ticket_id=str(snapshot.ticket_id),
            track_id=str(snapshot.track_id),
            package_name=snapshot.package_name,
            codestream=snapshot.reference,
            reason_category=category,
            **fields,
        )

    def _log_stale(self, snapshot: GitTrackSnapshot) -> None:
        logger.info(
            TRACK_STALE_EVENT,
            ticket_id=str(snapshot.ticket_id),
            track_id=str(snapshot.track_id),
            package_name=snapshot.package_name,
            codestream=snapshot.reference,
        )

    def _finish(
        self, snapshot: GitTrackSnapshot, kind: GitTrackReleaseOutcomeKind
    ) -> None:
        outcome = GitTrackReleaseOutcome(snapshot.track_id, kind)
        self.finished.add(snapshot.track_id)
        self.outcomes.append(outcome)
        if self.hook is not None:
            self.hook(outcome)


async def reconcile_git_track_releases(
    track_ids: Collection[uuid.UUID],
    *,
    http_client: httpx.AsyncClient,
    token: str,
    fetcher_name: str | None = None,
    request_delay: float = 0.0,
    on_outcome: GitTrackReleaseOutcomeHook | None = None,
    unauthorized: UnauthorizedPolicy = "raise",
    ticket_id: uuid.UUID | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> list[GitTrackReleaseOutcome]:
    """Reconcile the pull requests, delivery, and fix of Git tracks.

    Category A workflow owning one read-only snapshot transaction and one
    independent transaction per track (git-track-release-detection.md,
    Shared Reconciliation).

    Q1: `track_ids` is any set of tracks; Scope is applied to them.
    `http_client` is the caller's shared HTTP client, used for SMELT and
    `src.suse.de`; `token` is the non-empty `SUSE_GIT_TOKEN`;
    `fetcher_name` identifies the caller in failure logs (`None` on the
    event path, which logs none); `request_delay`
    separates every two consecutive requests through one `RequestSpacer`;
    `on_outcome` receives each result once, after its commit or rollback;
    `unauthorized` selects the HTTP 401 policy; `ticket_id` is logged in
    the completion event of a catch-up; `session_factory` opens every
    session (the application factory when `None`).

    Q2: acquires no lock outside `_apply_locally()`; every request and wait
    happens outside every transaction.

    Q3: selects and snapshots the tracks, reads their sources and pull
    requests, and applies each complete observation (Local Outcome). An
    unobservable track is a `no_op`; a failed read fails every track that
    needs it; a stale track is a `no_op` with one
    `git_track_release_track_stale`; every failed track logs one
    `git_track_release_track_failed`. A normal return logs one
    `git_track_release_run_completed`.

    Q4: returns one result per selected track, in processing order.
    Creates no audit event itself; `set_track_status()` creates
    `track_status_changed`.

    Q5: re-invocation reads the current state again and converges.

    Q6: raises `GitTrackSelectionError` when the snapshot cannot be read.
    With `unauthorized="raise"`, HTTP 401 propagates as
    `SuseGitUnauthorizedError`. An ambiguous commit, cancellation,
    `SoftTimeLimitExceeded`, and `MemoryError` propagate; the current track
    receives no result, and earlier committed tracks remain committed.
    """
    factory = session_factory or async_session_factory
    try:
        async with factory() as db:
            snapshots = await load_git_track_snapshots(db, track_ids)
            await db.rollback()
    except SQLAlchemyError as exc:
        raise GitTrackSelectionError from exc

    run: _Run | None = None
    if snapshots:
        spacer = RequestSpacer(request_delay)
        git = SuseGitClient(http_client, token=token, waiter=spacer)
        reads = _Reads(http_client, git, spacer)
        run = _Run(
            reads=reads,
            session_factory=factory,
            fetcher_name=fetcher_name,
            hook=on_outcome,
            unauthorized=unauthorized,
        )
        await run.execute(snapshots)

    outcomes = run.outcomes if run is not None else []
    totals = dict.fromkeys(("created", "updated", "no_op", "failed"), 0)
    for outcome in outcomes:
        totals[outcome.kind] += 1
    context = {} if ticket_id is None else {"ticket_id": str(ticket_id)}
    logger.info(RUN_COMPLETED_EVENT, selected=len(snapshots), **totals, **context)
    return outcomes


# ---------------------------------------------------------------------------
# Pull request event selection (RabbitMQ Pull Request Acceleration)
# ---------------------------------------------------------------------------


def _package_repository_name() -> ColumnElement[str]:
    """The package name as `src.suse.de` names its repository, in lower
    case: every `+` replaced by `_` (Package Location)."""
    return func.lower(func.replace(TicketPackage.package_name, "+", "_"))


async def select_pull_request_event_tracks(
    http_client: httpx.AsyncClient,
    *,
    repository: GitRepository,
    number: int,
    base_branch: str,
    named: Collection[GitRepository],
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> list[uuid.UUID]:
    """The tracks that one pull request event selects, in ascending order.

    Category B workflow: one read-only transaction (no lock, write, or
    commit), closed before the first request, then anonymous SMELT lookups
    only (git-track-release-detection.md, RabbitMQ Pull Request
    Acceleration, Selection).

    Q1: `repository` and `number` identify the pull request of the event,
    `base_branch` is its base branch, compared exactly, and `named` holds
    the named repositories of its `PR:` lines; `http_client` is the
    consumer's shared HTTP client; `session_factory` opens the session
    (the application factory when `None`).

    Q3: selects the tracks in Scope that satisfy at least one condition:
    (1) a stored row has the event repository, without regard to letter
    case, and its number; (2) the event repository matches the package;
    (3) a named repository matches the package. A repository matches a
    package when its name equals the package name with every `+` replaced
    by `_`, without regard to letter case. A track of condition 1 is kept
    whatever the base branch. For the other candidates, the location of
    every source is read from SMELT once per codestream, only when
    candidates exist; a candidate is kept when a source has an accepted
    location whose branch equals `base_branch` and, when only condition 3
    selected it, whose repository equals the event repository without
    regard to letter case. A source without a location keeps no
    candidate. No request is sent to `src.suse.de`.

    Q6: database exceptions and `CodestreamLookupError` propagate; a failed
    lookup fails the whole selection, also for the tracks of condition 1.
    """
    factory = session_factory or async_session_factory
    stored = exists().where(
        GitTrackPullRequest.ticket_package_track_id == TicketPackageTrack.id,
        func.lower(GitTrackPullRequest.repository) == repository.full_name.lower(),
        GitTrackPullRequest.number == number,
    )
    by_package = _package_repository_name() == repository.name.lower()
    named_names = sorted({item.name.lower() for item in named})
    # One `varchar[]` parameter, not one per name: a body may name any
    # number of repositories, and the driver binds at most 32,767
    # parameters per statement.
    by_named = (
        _package_repository_name() == any_(literal(named_names, ARRAY(String())))
        if named_names
        else false()
    )
    async with factory() as db:
        rows = (
            await db.execute(
                select(
                    TicketPackageTrack.id,
                    stored.label("stored"),
                    by_package.label("by_package"),
                )
                .select_from(TicketPackageTrack)
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageTrack.ticket_package_id,
                )
                .join(Ticket, Ticket.id == TicketPackage.ticket_id)
                .where(_scope_condition(), or_(stored, by_package, by_named))
                .order_by(TicketPackageTrack.id)
            )
        ).all()
        selected = {track_id for track_id, is_stored, _ in rows if is_stored}
        candidates = {
            track_id: bool(package_match)
            for track_id, is_stored, package_match in rows
            if not is_stored
        }
        snapshots = await load_git_track_snapshots(db, candidates) if candidates else []
        await db.rollback()

    if snapshots:
        locations: dict[str, CodestreamLocation | None] = {}
        for reference in sorted({ref for item in snapshots for ref in item.sources}):
            found = await fetch_codestream_location(
                http_client, codestream_name=reference
            )
            locations[reference] = (
                found if isinstance(found, CodestreamLocation) else None
            )
        for snapshot in snapshots:
            package_match = candidates[snapshot.track_id]
            if any(
                (location := locations[reference]) is not None
                and location.branch == base_branch
                and (package_match or location.repository.same_as(repository))
                for reference in snapshot.sources
            ):
                selected.add(snapshot.track_id)
    return sorted(selected)


# ---------------------------------------------------------------------------
# Trusted observation application (example dataset loader)
# ---------------------------------------------------------------------------

_POSTGRES_INTEGER_MAX: Final = 2_147_483_647
_REPOSITORY_MAX_LENGTH: Final = 255


@dataclass(frozen=True, slots=True)
class GitTrackObservation:
    """One complete observation of a Git track that a trusted caller
    supplies (Trusted Observation Application).

    `fix_count` is the fix count of the track, and `pull_requests` the
    complete set of its pull requests after the observation, with their
    stored fields.
    """

    fix_count: int
    pull_requests: tuple[PullRequestRow, ...]


def _validate_trusted_pull_requests(
    pull_requests: Sequence[PullRequestRow],
) -> dict[_Key, PullRequestRow]:
    """The rows by key; `ValueError` for a row that violates the
    constraints of `GitTrackPullRequest`, or two rows with one key."""
    by_key: dict[_Key, PullRequestRow] = {}
    for row in pull_requests:
        if not isinstance(row.pull_request_type, GitPullRequestType):
            raise ValueError("A pull request has an invalid type.")
        if not isinstance(row.state, GitPullRequestState):
            raise ValueError("A pull request has an invalid state.")
        if (
            not row.repository
            or len(row.repository) > _REPOSITORY_MAX_LENGTH
            or contains_inadmissible_character(row.repository)
        ):
            raise ValueError("A pull request has an invalid repository.")
        if (
            isinstance(row.number, bool)
            or not isinstance(row.number, int)
            or not 1 <= row.number <= _POSTGRES_INTEGER_MAX
        ):
            raise ValueError("A pull request has an invalid number.")
        closed_at = row.upstream_closed_at
        if row.upstream_created_at.utcoffset() is None or (
            closed_at is not None and closed_at.utcoffset() is None
        ):
            raise ValueError("A pull request time is naive.")
        if (row.state is GitPullRequestState.OPEN) != (closed_at is None):
            raise ValueError(
                "A pull request has a closing time exactly when it is not open."
            )
        if row.key in by_key:
            raise ValueError("Two pull requests have the same repository and number.")
        by_key[row.key] = row
    return by_key


async def apply_git_track_observation(
    db: AsyncSession,
    *,
    track_id: uuid.UUID,
    observation: GitTrackObservation,
) -> Literal["created", "updated", "no_op"]:
    """Apply one complete trusted observation to a Git track, without a
    network request (git-track-release-detection.md, Trusted Observation
    Application).

    Its only caller is the example dataset loader; a structural test
    verifies it. Q1: `track_id` is a Git track of an active Ticket with a
    CVE; `observation` holds a non-negative fix count and the complete set
    of the track's pull requests.

    Q2: before any write, raises `ValueError` when the fix count is
    negative, a pull request violates the constraints of
    `GitTrackPullRequest` (type, state, repository, number, timezone-aware
    times, closing time exactly when not `open`), two pull requests share
    a repository (without regard to letter case) and number, the track
    does not exist, its workflow is not `git`, its Ticket is not active or
    has no CVE, or the set lacks a stored `merged` or `closed` row.

    Q3: in the caller's transaction, locks the Ticket, reloads the track
    and its rows, derives the delivery (the persisted `RELEASED` is kept)
    and the affectedness request (Derivation), performs Local Outcome
    steps 4 to 7 (`_write_observation()`; a stored `open` row that the set
    does not contain is deleted), and flushes. Never commits or rolls
    back.

    Q4: creates only the audit events of `package_service.set_track_status()`
    (`track_status_changed`, and a resulting system `status_change`); none
    of its own.

    Q5: returns `created` when it inserted a row; `updated` when it
    inserted none but changed or deleted one, or changed the delivery or
    the status; otherwise `no_op`. The same observation applied again
    returns `no_op`.

    Q6: `ValueError` as in Q2. Database exceptions propagate, and the
    caller rolls back.
    """
    if observation.fix_count < 0:
        raise ValueError("The fix count is negative.")
    rows = _validate_trusted_pull_requests(observation.pull_requests)

    scope = (
        await db.execute(
            select(TicketPackage.ticket_id, TicketPackage.id)
            .join(
                TicketPackageTrack,
                TicketPackageTrack.ticket_package_id == TicketPackage.id,
            )
            .where(TicketPackageTrack.id == track_id)
        )
    ).one_or_none()
    if scope is None:
        raise ValueError("The track does not exist.")
    ticket_id, package_id = scope
    ticket = (
        await db.execute(
            select(Ticket)
            .where(Ticket.id == ticket_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    track = (
        await db.execute(
            select(TicketPackageTrack)
            .where(
                TicketPackageTrack.id == track_id,
                TicketPackageTrack.ticket_package_id == package_id,
            )
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    if track.workflow_type != WorkflowType.GIT.value:
        raise ValueError("The track is not a Git track.")
    if ticket.status not in ACTIVE_TICKET_STATUSES:
        raise ValueError("The Ticket of the track is not active.")
    if ticket.cve_id is None:
        raise ValueError("The Ticket of the track has no CVE.")
    stored = list(
        await db.scalars(
            select(GitTrackPullRequest)
            .where(GitTrackPullRequest.ticket_package_track_id == track.id)
            .execution_options(populate_existing=True)
        )
    )
    if any(
        row.state != GitPullRequestState.OPEN.value
        and (row.repository.casefold(), row.number) not in rows
        for row in stored
    ):
        raise ValueError("The observation lacks a stored merged or closed row.")

    delivery = DeliveryStatus(track.delivery_status)
    target = (
        delivery
        if delivery is DeliveryStatus.RELEASED
        else derive_delivery_status(observation.fix_count, rows.values())
    )
    writes = await _write_observation(
        db,
        ticket_id=ticket_id,
        package_id=package_id,
        track=track,
        stored=stored,
        rows=rows,
        target=target,
        fixed=requests_fixed(observation.fix_count, track.fix_evidence_count),
        fix_count=observation.fix_count,
    )
    return writes.kind
