"""The IBS Product release reconciliation boundary.

Implements docs/features/packages/ibs-product-release-detection.md
(Scope; Release Evidence; Advisory Attribution: the multi-track
occurrence; Product GA Evidence: Pool Repositories and the
pool failure log of Pool Builds; Reconciliation Boundary and its Local
mutation and concurrency; Irreversibility, Audit, and Observability: the
pool repository, track source, occurrence, and run events; Fetcher:
Algorithm, Request Delay, and Error Handling) for the periodic fetcher and
the per-Ticket catch-up of `detect_ibs_product_releases`:

- `load_product_release_candidates()` is the read-only candidate selection:
  occurrences without release evidence below an IBS track of an active
  Ticket with a CVE, each with its semantic locator, the Ticket CVE, the
  package name, the track's codestream, the current and historical
  repository names of its Product, and whether it is a multi-track
  occurrence (Advisory Attribution). VA exclusion, lifecycle, EOL,
  eligibility, affectedness, and delivery never narrow the scope.
- `reconcile_ibs_product_releases()` is the I/O orchestration and never
  takes a lock. The advisory stage observes every selected occurrence
  through one `ProductRepositoryDownloads` context (repository reuse per
  invocation), closes it, and runs each match as one independent
  caller-owned transaction; a multi-track occurrence with candidate
  advisories has no match yet. The IBS stage then opens one `IBSClient` and
  one `ProductPoolExaminations` (pool reuse per invocation, over the same
  anonymous download client) and evaluates the occurrences whose advisory
  evidence completed without a match, and those with candidate advisories
  to attribute, one track source at a time, in code-point order of
  codestream and package, through `IBSTrackEvidence`; the transactions of
  a track source complete before the next track source's IBS I/O
  and pool examinations, so no Ticket lock is ever held during external I/O
  and the outcomes of a track source persist when a
  later one fails or the run ends. One `RequestSpacer` spaces every
  repository, pool, and IBS request of the invocation.
- `_release_occurrence()` is the only function that takes the Ticket row
  lock: it reloads the occurrence under the lock, revalidates the selected
  scope, which a sibling track added since the selection changes for a
  match that was not attributed, treats already-recorded release evidence
  as a concurrent no-op, and otherwise delegates to
  `package_service.record_product_release()` with the `advisory`,
  `track_release`, `product_ga`, or `codestream_ga` evidence, the sole
  owner of the mutation, its `product_released` event, and Ticket
  reconciliation.

After a committed unit, the per-outcome hook (periodic metrics) runs
before the session's Ticket convergence effects are drained; a broker
operational error is absorbed by the automatic policy and any other drain
exception propagates. A commit exception or ambiguous commit outcome
propagates without an outcome and terminates the invocation.
`SoftTimeLimitExceeded`, `MemoryError`, cancellation, and unexpected
exceptions propagate; only `SQLAlchemyError` before finalization becomes
a per-occurrence failure.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, assert_never

import httpx
import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    ACTIVE_TICKET_STATUSES,
    ProductReleaseEvidence,
    WorkflowType,
)
from app.core.exceptions import TicketNotMutableError
from app.database import async_session_factory
from app.models.cve import CVE
from app.models.product import Product
from app.models.product_repository import ProductRepository
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.services import package_service
from app.services.ibs_client import IBSClient, is_valid_ibs_name
from app.services.packages.ibs_product_download import (
    REPOSITORY_FAILED_EVENT,
    ProductOccurrenceCandidate,
    ProductReleaseIncomplete,
    ProductReleaseMatch,
    ProductReleaseObservation,
    ProductReleaseUnattributed,
    ProductRepositoryDownloads,
    RequestSpacer,
)
from app.services.packages.ibs_product_pool import (
    PoolFailure,
    ProductPoolExaminations,
    pool_order,
)
from app.services.packages.ibs_product_track_evidence import (
    SUSE_NAMESPACE,
    CodestreamGAEvidence,
    EvidenceFailure,
    IBSTrackEvidence,
    NoEvidence,
    ProductGAEvidence,
    TrackEvidenceOutcome,
    TrackReleaseEvidence,
    TrackSourceOccurrence,
)
from app.services.packages.ibs_repodata import qualify_repository_name
from app.services.ticket_convergence_publication import drain_ticket_convergence

logger = structlog.get_logger(__name__)

TRACK_SOURCE_FAILED_EVENT: Final = "ibs_product_release_track_source_failed"
OCCURRENCE_FAILED_EVENT: Final = "ibs_product_release_occurrence_failed"
OCCURRENCE_STALE_EVENT: Final = "ibs_product_release_occurrence_stale"
RUN_COMPLETED_EVENT: Final = "ibs_product_release_run_completed"

DATABASE_CATEGORY: Final = "database"
TICKET_NOT_OPERABLE_CATEGORY: Final = "ticket_not_operable"
SCOPE_CHANGED_CATEGORY: Final = "scope_changed"

ProductReleaseOutcomeKind = Literal["updated", "no_op", "failed"]

ReleaseEvidence = (
    ProductReleaseMatch
    | TrackReleaseEvidence
    | ProductGAEvidence
    | CodestreamGAEvidence
)
"""The evidence an occurrence's transaction records."""


@dataclass(frozen=True, slots=True)
class ProductReleaseCandidate:
    """One selected occurrence and the evidence snapshot used to match it.

    `ticket_id`, `package_id`, `track_id`, and `occurrence_id` form the
    semantic locator; `product_id` is the catalog Product, and `codestream`
    the IBS project of the parent track (`TicketPackageTrack.reference`).
    The repository tiers are raw retained names; `ProductRepositoryDownloads`
    qualifies and orders them. `multi_track` marks a multi-track occurrence:
    the same Product also has an occurrence below another IBS track of the
    package (Advisory Attribution).
    """

    occurrence_id: uuid.UUID
    ticket_id: uuid.UUID
    package_id: uuid.UUID
    track_id: uuid.UUID
    product_id: uuid.UUID
    cve_id: str
    package_name: str
    codestream: str
    current_repositories: tuple[str, ...]
    historical_repositories: tuple[str, ...]
    multi_track: bool

    @property
    def product_repositories(self) -> frozenset[str]:
        """The qualified current and historical repository names (Track
        Release Evidence, Applicability: Product repositories)."""
        return frozenset(
            name
            for name in (*self.current_repositories, *self.historical_repositories)
            if qualify_repository_name(name) is not None
        )

    @property
    def pool_repositories(self) -> tuple[str, ...]:
        """The qualified pool names in traversal order (Product GA Evidence,
        Pool Repositories; Pool Builds, step 1)."""
        return pool_order(self.current_repositories, self.historical_repositories)


@dataclass(frozen=True, slots=True)
class ProductReleaseOutcome:
    """The terminal outcome of one selected occurrence."""

    occurrence_id: uuid.UUID
    kind: ProductReleaseOutcomeKind


OutcomeHook = Callable[[ProductReleaseOutcome], None]


@dataclass(frozen=True, slots=True)
class ProductReleaseSummary:
    """Counts of one invocation; `no_op` includes no-match and stale."""

    selected: int
    updated: int
    no_op: int
    failed: int


async def load_product_release_candidates(
    db: AsyncSession, *, ticket_id: uuid.UUID | None = None
) -> list[ProductReleaseCandidate]:
    """The occurrences in the detector's Scope, ordered by occurrence ID.

    Category B (read-only; no lock, write, commit, or rollback). Selects
    every `TicketPackageProduct` with `release_evidence IS NULL` below a track
    with `workflow_type = ibs` of an active Ticket that has a CVE, with the
    track's `reference` as the codestream; with
    `ticket_id`, only that Ticket's occurrences (none for a missing,
    inactive, or CVE-less Ticket). A repository association is current
    when its `catalog_last_seen_at` equals the latest complete catalog
    snapshot (`MAX(Product.catalog_last_seen_at)`), otherwise historical.
    An occurrence is multi-track when its Product has any occurrence, also
    an excluded or released one, below another IBS track of its package.
    Database exceptions propagate.
    """
    statement = (
        select(
            TicketPackageProduct.id,
            Ticket.id,
            TicketPackage.id,
            TicketPackageTrack.id,
            TicketPackageProduct.product_id,
            CVE.cve_id,
            TicketPackage.package_name,
            TicketPackageTrack.reference,
        )
        .select_from(TicketPackageProduct)
        .join(
            TicketPackageTrack,
            TicketPackageTrack.id == TicketPackageProduct.ticket_package_track_id,
        )
        .join(TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id)
        .join(Ticket, Ticket.id == TicketPackage.ticket_id)
        .join(CVE, CVE.id == Ticket.cve_id)
        .where(
            TicketPackageProduct.release_evidence.is_(None),
            TicketPackageTrack.workflow_type == WorkflowType.IBS.value,
            Ticket.status.in_(ACTIVE_TICKET_STATUSES),
        )
        .order_by(TicketPackageProduct.id)
    )
    if ticket_id is not None:
        statement = statement.where(Ticket.id == ticket_id)
    rows = (await db.execute(statement)).all()
    if not rows:
        return []

    # One Product has at most one occurrence below a track, so several
    # occurrences are below several tracks.
    siblings = (
        select(TicketPackageTrack.ticket_package_id, TicketPackageProduct.product_id)
        .join(
            TicketPackageProduct,
            TicketPackageProduct.ticket_package_track_id == TicketPackageTrack.id,
        )
        .join(TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id)
        .join(Ticket, Ticket.id == TicketPackage.ticket_id)
        .where(
            TicketPackageTrack.workflow_type == WorkflowType.IBS.value,
            Ticket.status.in_(ACTIVE_TICKET_STATUSES),
        )
        .group_by(TicketPackageTrack.ticket_package_id, TicketPackageProduct.product_id)
        .having(func.count() > 1)
    )
    if ticket_id is not None:
        siblings = siblings.where(Ticket.id == ticket_id)
    multi_track = {
        (package_id, product_id)
        for package_id, product_id in (await db.execute(siblings)).all()
    }

    product_ids = {row[4] for row in rows}
    snapshot = select(func.max(Product.catalog_last_seen_at)).scalar_subquery()
    repositories = (
        await db.execute(
            select(
                ProductRepository.product_id,
                ProductRepository.repo_name,
                (ProductRepository.catalog_last_seen_at == snapshot).label("current"),
            )
            .where(ProductRepository.product_id.in_(product_ids))
            .order_by(ProductRepository.product_id, ProductRepository.repo_name)
        )
    ).all()
    current: dict[uuid.UUID, list[str]] = {}
    historical: dict[uuid.UUID, list[str]] = {}
    for product_id, repo_name, is_current in repositories:
        tier = current if is_current else historical
        tier.setdefault(product_id, []).append(repo_name)

    return [
        ProductReleaseCandidate(
            occurrence_id=occurrence_id,
            ticket_id=candidate_ticket_id,
            package_id=package_id,
            track_id=track_id,
            product_id=product_id,
            cve_id=cve_id,
            package_name=package_name,
            codestream=codestream,
            current_repositories=tuple(current.get(product_id, ())),
            historical_repositories=tuple(historical.get(product_id, ())),
            multi_track=(package_id, product_id) in multi_track,
        )
        for (
            occurrence_id,
            candidate_ticket_id,
            package_id,
            track_id,
            product_id,
            cve_id,
            package_name,
            codestream,
        ) in rows
    ]


async def reconcile_ibs_product_releases(
    candidates: Iterable[ProductReleaseCandidate],
    *,
    client: httpx.AsyncClient,
    fetcher_name: str,
    on_outcome: OutcomeHook | None = None,
    request_delay: float = 0.0,
) -> ProductReleaseSummary:
    """Reconcile the selected occurrences against their release evidence.

    Category A workflow owning one independent transaction per occurrence
    that established evidence (ibs-product-release-detection.md,
    Reconciliation Boundary).

    Q1: `candidates` come from `load_product_release_candidates()`;
    duplicate occurrence IDs are processed once. `client` is the fetcher's
    shared HTTP client for the anonymous repository downloads;
    `fetcher_name` identifies the caller in per-item logs; `on_outcome`,
    when given, receives each terminal outcome; `request_delay` is the
    seconds waited before every repository or IBS request except the first
    (Request Delay).

    Q2: acquires no lock; each unit serializes on the Ticket row lock in
    `_release_occurrence()`, and no external request runs while a unit is
    open.

    Q3: an empty selection performs no HTTP or database work. The advisory
    stage observes every occurrence and closes the download context; an
    incomplete observation is `failed` (one
    `ibs_product_release_occurrence_failed` naming its repository) and gets
    no IBS evaluation; each match runs as one unit; the candidate advisories
    of a multi-track occurrence go on to the IBS stage. The IBS stage then
    opens one `IBSClient` and one `ProductPoolExaminations` over `client`,
    both closed on every outcome, and evaluates the occurrences without a
    match and those with candidate advisories per track source in ascending
    code-point order of codestream and package: an occurrence without
    evidence is `no_op`; one whose required
    IBS result failed is `failed`, with one
    `ibs_product_release_track_source_failed` per track source and reason
    category and one `ibs_product_release_occurrence_failed` with a `null`
    repository; one whose required pool examination failed is `failed`,
    with one `ibs_product_release_repository_failed` for the pool after the
    track source whose evaluation examined it (counting that track
    source's occurrences that the failure fails) and one
    `ibs_product_release_occurrence_failed` naming the pool, also in later
    track sources; one without an attributed advisory whose traversal an
    incomplete repository stopped is `failed` like an incomplete
    observation; each attributed `advisory`, `track_release`, `product_ga`,
    or `codestream_ga` evidence runs as one unit before the next track
    source's IBS I/O. In a unit, an effective release
    commits and is `updated`; an already-released or
    stale outcome rolls back and is `no_op` (a stale one emits one
    `ibs_product_release_occurrence_stale`); a `SQLAlchemyError` before
    commit rolls back and is `failed`. The hook runs immediately after the
    commit or rollback, before the session is closed; committed effects are
    drained after the close. One `ibs_product_release_run_completed` is
    emitted when the invocation completes.

    Q4: returns the invocation's counts. Creates no audit event itself.

    Q5: re-invocation re-reads repositories, IBS, and PostgreSQL; released
    occurrences are concurrent no-ops.

    Q6: a commit exception or ambiguous outcome, a rollback failure, a
    non-operational drain exception, `SoftTimeLimitExceeded`,
    `MemoryError`, cancellation, and unexpected exceptions propagate;
    earlier committed occurrences, including those of earlier track
    sources, remain committed.
    """
    selected: dict[uuid.UUID, ProductReleaseCandidate] = {}
    for candidate in candidates:
        selected.setdefault(candidate.occurrence_id, candidate)
    ordered = [selected[key] for key in sorted(selected)]

    updated = no_op = failed = 0

    def finish(
        candidate: ProductReleaseCandidate, kind: ProductReleaseOutcomeKind
    ) -> None:
        nonlocal updated, no_op, failed
        if kind == "updated":
            updated += 1
        elif kind == "no_op":
            no_op += 1
        else:
            failed += 1
        if on_outcome is not None:
            on_outcome(ProductReleaseOutcome(candidate.occurrence_id, kind))

    async def settle(
        candidate: ProductReleaseCandidate,
        evidence: ReleaseEvidence,
        *,
        repository: str | None,
    ) -> None:
        """One occurrence's independent transaction; `repository` is the
        matching repository of advisory evidence."""
        committed = False
        kind: ProductReleaseOutcomeKind
        async with async_session_factory() as unit:
            try:
                result = await _release_occurrence(unit, candidate, evidence)
            except SoftTimeLimitExceeded, MemoryError:
                raise
            except TicketNotMutableError:
                await unit.rollback()
                _log_stale(candidate, TICKET_NOT_OPERABLE_CATEGORY)
                kind = "no_op"
            except SQLAlchemyError:
                await unit.rollback()
                _log_failed(
                    candidate,
                    fetcher_name=fetcher_name,
                    repository=repository,
                    reason_category=DATABASE_CATEGORY,
                )
                kind = "failed"
            else:
                if result == "updated":
                    # A commit exception propagates: never a per-item outcome.
                    await unit.commit()
                    committed = True
                    kind = "updated"
                else:
                    await unit.rollback()
                    if result == "stale":
                        _log_stale(candidate, SCOPE_CHANGED_CATEGORY)
                    kind = "no_op"
            # Terminal outcome before any awaitable post-commit action,
            # including the session close.
            finish(candidate, kind)
        if committed:
            await drain_ticket_convergence(unit)

    # Advisory stage.
    spacer = RequestSpacer(request_delay)
    observations: dict[uuid.UUID, ProductReleaseObservation] = {}
    if ordered:
        async with ProductRepositoryDownloads(
            client,
            [_download_candidate(candidate) for candidate in ordered],
            spacer=spacer,
        ) as downloads:
            for candidate in ordered:
                observations[candidate.occurrence_id] = await downloads.observe(
                    candidate.occurrence_id
                )

    matches: list[tuple[ProductReleaseCandidate, ProductReleaseMatch]] = []
    unattributed: dict[uuid.UUID, ProductReleaseUnattributed] = {}
    track_sources: dict[tuple[str, str], list[ProductReleaseCandidate]] = {}
    for candidate in ordered:
        observation = observations[candidate.occurrence_id]
        if isinstance(observation, ProductReleaseMatch):
            matches.append((candidate, observation))
        elif isinstance(observation, ProductReleaseIncomplete):
            _log_failed(
                candidate,
                fetcher_name=fetcher_name,
                repository=observation.repository,
                reason_category=observation.reason_category,
            )
            finish(candidate, "failed")
        else:
            if isinstance(observation, ProductReleaseUnattributed):
                unattributed[candidate.occurrence_id] = observation
            key = (candidate.codestream, candidate.package_name)
            track_sources.setdefault(key, []).append(candidate)

    for candidate, match in matches:
        await settle(candidate, match, repository=match.repository)

    # IBS stage: one track source at a time.
    if track_sources:
        async with (
            IBSClient() as ibs_client,
            ProductPoolExaminations(client, spacer=spacer) as pools,
        ):
            evidence = IBSTrackEvidence(
                ibs_client,
                spacer,
                track_sources=track_sources,
                cves=(c.cve_id for members in track_sources.values() for c in members),
                pools=pools,
            )
            for codestream, package in sorted(track_sources):
                members = track_sources[(codestream, package)]
                outcomes = await evidence.evaluate(
                    codestream,
                    package,
                    [
                        TrackSourceOccurrence(
                            occurrence_id=c.occurrence_id,
                            cve_id=c.cve_id,
                            repositories=c.product_repositories,
                            pools=c.pool_repositories,
                            advisories=unattributed.get(c.occurrence_id),
                        )
                        for c in members
                    ],
                )
                _log_track_source_failures(codestream, package, outcomes.values())
                _log_pool_failures(pools.drain_new_failures(), outcomes.values())
                established: list[tuple[ProductReleaseCandidate, ReleaseEvidence]] = []
                for candidate in members:
                    outcome = outcomes[candidate.occurrence_id]
                    if isinstance(outcome, EvidenceFailure):
                        _log_failed(
                            candidate,
                            fetcher_name=fetcher_name,
                            repository=outcome.repository,
                            reason_category=outcome.reason_category,
                        )
                        finish(candidate, "failed")
                    elif isinstance(outcome, NoEvidence):
                        finish(candidate, "no_op")
                    else:
                        established.append((candidate, outcome))
                for candidate, found in established:
                    await settle(
                        candidate,
                        found,
                        repository=found.repository
                        if isinstance(found, ProductReleaseMatch)
                        else None,
                    )

    summary = ProductReleaseSummary(
        selected=len(ordered), updated=updated, no_op=no_op, failed=failed
    )
    logger.info(
        RUN_COMPLETED_EVENT,
        selected=summary.selected,
        updated=summary.updated,
        no_op=summary.no_op,
        failed=summary.failed,
    )
    return summary


async def _release_occurrence(
    db: AsyncSession,
    candidate: ProductReleaseCandidate,
    evidence: ReleaseEvidence,
) -> Literal["updated", "no_op", "stale"]:
    """Lock the Ticket, revalidate the scope, and release one occurrence.

    The only function of the detector that takes the Ticket row lock
    (ibs-product-release-detection.md, Local mutation and concurrency,
    steps 1-4). Performs no external I/O and never commits.

    Returns `stale` when the Ticket, occurrence, track, codestream,
    package, Product, CVE, or IBS workflow no longer matches the selected
    evidence, or when an advisory matched by name alone is now of a
    multi-track occurrence; `no_op` when release evidence is already
    recorded or the package service observes a concurrent winner; `updated` for an
    effective release, recorded as `advisory` (issued time and advisory
    ID), `track_release` (acceptance time and release request number),
    `product_ga` (release request number, no time), or `codestream_ga` (GA
    project, no time).
    `TicketNotMutableError` and database exceptions propagate.
    """
    ticket = (
        await db.execute(
            select(Ticket)
            .where(Ticket.id == candidate.ticket_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if ticket is None:
        return "stale"
    row = (
        await db.execute(
            select(
                TicketPackageProduct.release_evidence,
                TicketPackageProduct.product_id,
                TicketPackageTrack.workflow_type,
                TicketPackageTrack.reference,
                TicketPackage.package_name,
                CVE.cve_id,
            )
            .select_from(TicketPackageProduct)
            .join(
                TicketPackageTrack,
                TicketPackageTrack.id == TicketPackageProduct.ticket_package_track_id,
            )
            .join(
                TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id
            )
            .join(Ticket, Ticket.id == TicketPackage.ticket_id)
            .outerjoin(CVE, CVE.id == Ticket.cve_id)
            .where(
                TicketPackageProduct.id == candidate.occurrence_id,
                TicketPackageTrack.id == candidate.track_id,
                TicketPackage.id == candidate.package_id,
                Ticket.id == candidate.ticket_id,
            )
        )
    ).one_or_none()
    if (
        row is None
        or row.product_id != candidate.product_id
        or row.workflow_type != WorkflowType.IBS.value
        or row.reference != candidate.codestream
        or row.package_name != candidate.package_name
        or row.cve_id != candidate.cve_id
    ):
        return "stale"
    if row.release_evidence is not None:
        return "no_op"
    if (
        isinstance(evidence, ProductReleaseMatch)
        and not candidate.multi_track
        and await _has_sibling_track(db, candidate)
    ):
        return "stale"

    advisory_id: str | None = None
    release_request_number: int | None = None
    ga_project: str | None = None
    released_at: datetime | None
    if isinstance(evidence, ProductReleaseMatch):
        kind = ProductReleaseEvidence.ADVISORY
        released_at, advisory_id = evidence.issued_at, evidence.advisory_id
    elif isinstance(evidence, TrackReleaseEvidence):
        kind = ProductReleaseEvidence.TRACK_RELEASE
        released_at = evidence.accepted_at
        release_request_number = evidence.release_request_number
    elif isinstance(evidence, ProductGAEvidence):
        kind = ProductReleaseEvidence.PRODUCT_GA
        released_at = None
        release_request_number = evidence.release_request_number
    elif isinstance(evidence, CodestreamGAEvidence):
        kind = ProductReleaseEvidence.CODESTREAM_GA
        released_at, ga_project = None, evidence.ga_project
    else:
        assert_never(evidence)
    result = await package_service.record_product_release(
        db,
        ticket_id=candidate.ticket_id,
        package_id=candidate.package_id,
        track_id=candidate.track_id,
        ticket_package_product_id=candidate.occurrence_id,
        evidence=kind,
        released_at=released_at,
        advisory_id=advisory_id,
        release_request_number=release_request_number,
        ga_project=ga_project,
    )
    if result.outcome is package_service.MutationOutcome.CHANGED:
        return "updated"
    return "no_op"


async def _has_sibling_track(
    db: AsyncSession, candidate: ProductReleaseCandidate
) -> bool:
    """Whether the Product of `candidate` has an occurrence below another IBS
    track of its package (Advisory Attribution). Read-only; stable while the
    caller holds the Ticket lock, under which every occurrence is created."""
    return bool(
        await db.scalar(
            select(
                select(TicketPackageProduct.id)
                .join(
                    TicketPackageTrack,
                    TicketPackageTrack.id
                    == TicketPackageProduct.ticket_package_track_id,
                )
                .where(
                    TicketPackageTrack.ticket_package_id == candidate.package_id,
                    TicketPackageTrack.id != candidate.track_id,
                    TicketPackageTrack.workflow_type == WorkflowType.IBS.value,
                    TicketPackageProduct.product_id == candidate.product_id,
                )
                .exists()
            )
        )
    )


def _download_candidate(
    candidate: ProductReleaseCandidate,
) -> ProductOccurrenceCandidate:
    return ProductOccurrenceCandidate(
        occurrence_id=candidate.occurrence_id,
        cve_id=candidate.cve_id,
        package_name=candidate.package_name,
        current_repositories=candidate.current_repositories,
        historical_repositories=candidate.historical_repositories,
        multi_track=candidate.multi_track,
    )


def _log_track_source_failures(
    codestream: str, package: str, outcomes: Iterable[TrackEvidenceOutcome]
) -> None:
    """One `ibs_product_release_track_source_failed` per reason category of
    the track source's occurrences failed by an IBS result, in category
    order; `codestream` only when it is a `SUSE:` project (an IBS name in
    that namespace). A failed pool examination never emits this event."""
    affected = Counter(
        outcome.reason_category
        for outcome in outcomes
        if isinstance(outcome, EvidenceFailure) and outcome.repository is None
    )
    fields: dict[str, object] = {"package_name": package}
    if codestream.startswith(SUSE_NAMESPACE) and is_valid_ibs_name(codestream):
        fields["codestream"] = codestream
    for category in sorted(affected):
        logger.warning(
            TRACK_SOURCE_FAILED_EVENT,
            **fields,
            affected_occurrence_count=affected[category],
            reason_category=category,
        )


def _log_pool_failures(
    failures: Iterable[tuple[str, PoolFailure]],
    outcomes: Iterable[TrackEvidenceOutcome],
) -> None:
    """One `ibs_product_release_repository_failed` per pool whose
    examination failed during the evaluation of the track source whose
    `outcomes` are given, in examination order: `affected_occurrence_count`
    counts that track source's occurrences that the failure fails, and
    `http_status` is present only when known (Pool Builds; Error
    Handling)."""
    affected = Counter(
        outcome.repository
        for outcome in outcomes
        if isinstance(outcome, EvidenceFailure) and outcome.repository is not None
    )
    for pool, failure in failures:
        fields: dict[str, object] = {
            "repository": pool,
            "affected_occurrence_count": affected[pool],
            "reason_category": failure.category,
        }
        if failure.http_status is not None:
            fields["http_status"] = failure.http_status
        logger.warning(REPOSITORY_FAILED_EVENT, **fields)


def _log_failed(
    candidate: ProductReleaseCandidate,
    *,
    fetcher_name: str,
    repository: str | None,
    reason_category: str,
) -> None:
    logger.warning(
        OCCURRENCE_FAILED_EVENT,
        ticket_package_product_id=str(candidate.occurrence_id),
        ticket_id=str(candidate.ticket_id),
        fetcher_name=fetcher_name,
        repository=repository,
        reason_category=reason_category,
    )


def _log_stale(candidate: ProductReleaseCandidate, reason_category: str) -> None:
    logger.warning(
        OCCURRENCE_STALE_EVENT,
        ticket_package_product_id=str(candidate.occurrence_id),
        ticket_id=str(candidate.ticket_id),
        reason_category=reason_category,
    )
