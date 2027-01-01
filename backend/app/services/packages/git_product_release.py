"""The Git Product release reconciliation boundary.

Implements docs/features/packages/git-product-release-detection.md (Scope;
Release Evidence; Product Repositories; Reconciliation Boundary and its
Local Mutation and Concurrency; Irreversibility, Audit, and Observability:
the repository, occurrence, and run events; Fetcher: Algorithm, Request
Delay, and Error Handling) for the periodic fetcher and the per-Ticket
catch-up of `detect_git_product_releases`:

- `load_git_product_release_candidates()` is the read-only candidate
  selection: occurrences without release evidence below a Git track of an
  active Ticket with a CVE, each with its semantic locator, the Ticket
  CVE, the package name, its Product's CPE and Product repositories, and
  its sibling Products (those of its track and of every Git track of the
  same package that covers it) with theirs. VA exclusion, lifecycle,
  EOL, eligibility, affectedness, and delivery never narrow the scope.
- `reconcile_git_product_releases()` is the I/O orchestration and never
  takes a lock. One `GitProductExaminations` serves both stages (each
  examination at most once per invocation). The advisory stage evaluates
  every selected occurrence, then runs each match as one independent
  caller-owned transaction. The build stage evaluates the occurrences
  whose advisory evidence completed without a match one Product at a
  time, in code-point order of CPE, under the shipped build evidence and,
  for those that it completed without evidence, the shipped changelog
  evidence; the transactions of a Product
  complete before the next Product's examinations, so no Ticket lock is
  ever held during external I/O and the outcomes of a Product persist when
  a later one fails or the run ends. One `RequestSpacer` spaces every
  request of the invocation.
- `_record_occurrence_release()` is the only function that takes the
  Ticket row lock: it reloads the occurrence under the lock, revalidates the selected
  scope, treats already-recorded release evidence as a concurrent no-op,
  and otherwise delegates to `package_service.record_product_release()`
  with the `advisory`, `shipped_build`, or `shipped_changelog` evidence,
  the sole owner of the
  mutation, its `product_released` event, and Ticket reconciliation.

After a committed unit, the per-outcome hook (periodic metrics) runs
before the session is closed and its Ticket convergence effects are
drained; a broker operational error is absorbed by the automatic policy
and any other drain exception propagates. Every commit exception
propagates without an outcome and ends the invocation.
`SoftTimeLimitExceeded`, `MemoryError`, cancellation, and unexpected
exceptions propagate; only `SQLAlchemyError` before finalization becomes a
per-occurrence failure.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, assert_never

import httpx
import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import any_, func, literal, select
from sqlalchemy.dialects.postgresql import ARRAY, UUID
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
from app.services.packages.git_product_release_evidence import (
    AdvisoryEvidence,
    EvidenceFailure,
    NoEvidence,
    ShippedBuildEvidence,
    ShippedBuildOutcome,
    ShippedChangelogEvidence,
    SiblingProduct,
    evaluate_advisory,
    evaluate_shipped_build,
    evaluate_shipped_changelog,
)
from app.services.packages.git_product_repositories import (
    GitProductExaminations,
    NewFailure,
    product_repository_order,
)
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.ticket_convergence_publication import drain_ticket_convergence

logger = structlog.get_logger(__name__)

REPOSITORY_FAILED_EVENT: Final = "git_product_release_repository_failed"
OCCURRENCE_FAILED_EVENT: Final = "git_product_release_occurrence_failed"
OCCURRENCE_STALE_EVENT: Final = "git_product_release_occurrence_stale"
RUN_COMPLETED_EVENT: Final = "git_product_release_run_completed"

DATABASE_CATEGORY: Final = "database"
TICKET_NOT_OPERABLE_CATEGORY: Final = "ticket_not_operable"
SCOPE_CHANGED_CATEGORY: Final = "scope_changed"

GitProductReleaseOutcomeKind = Literal["updated", "no_op", "failed"]

ReleaseEvidence = AdvisoryEvidence | ShippedBuildEvidence | ShippedChangelogEvidence
"""The evidence an occurrence's transaction records."""


@dataclass(frozen=True, slots=True)
class GitProductReleaseCandidate:
    """One selected occurrence and the snapshot used to evaluate it.

    `ticket_id`, `package_id`, `track_id`, and `occurrence_id` form the
    semantic locator; `product_id` and `product_cpe` identify the catalog
    Product. `repositories` are the qualified Product repositories of the
    Product in tier order; `siblings` are the Products of every occurrence
    below the track, this one included, and below every Git track of the
    same package that covers it, in ascending code-point order of CPE
    (Track Advisories).
    """

    occurrence_id: uuid.UUID
    ticket_id: uuid.UUID
    package_id: uuid.UUID
    track_id: uuid.UUID
    product_id: uuid.UUID
    product_cpe: str
    cve_id: str
    package_name: str
    repositories: tuple[str, ...]
    siblings: tuple[SiblingProduct, ...]


@dataclass(frozen=True, slots=True)
class GitProductReleaseOutcome:
    """The terminal outcome of one selected occurrence."""

    occurrence_id: uuid.UUID
    kind: GitProductReleaseOutcomeKind


OutcomeHook = Callable[[GitProductReleaseOutcome], None]


@dataclass(frozen=True, slots=True)
class GitProductReleaseSummary:
    """Counts of one invocation; `no_op` includes no evidence and stale."""

    selected: int
    updated: int
    no_op: int
    failed: int


async def load_git_product_release_candidates(
    db: AsyncSession, *, ticket_id: uuid.UUID | None = None
) -> list[GitProductReleaseCandidate]:
    """The occurrences in the detector's Scope, ordered by occurrence ID.

    Category B (read-only; no lock, write, commit, or rollback). Selects
    every `TicketPackageProduct` with `release_evidence IS NULL` below a
    track with `workflow_type = git` of an active Ticket that has a CVE;
    with `ticket_id`, only that Ticket's occurrences (none for a missing,
    inactive, or CVE-less Ticket). The sibling Products of a track are the
    Products of all its occurrences and of those of every Git track of the
    same package that covers it, whatever their exclusion, eligibility,
    lifecycle, or release evidence. A repository association
    is current when its `catalog_last_seen_at` equals the latest complete
    catalog snapshot (`MAX(Product.catalog_last_seen_at)`), otherwise
    historical. Database exceptions propagate.
    """
    statement = (
        select(
            TicketPackageProduct.id,
            Ticket.id,
            TicketPackage.id,
            TicketPackageTrack.id,
            TicketPackageProduct.product_id,
            Product.cpe,
            CVE.cve_id,
            TicketPackage.package_name,
        )
        .select_from(TicketPackageProduct)
        .join(
            TicketPackageTrack,
            TicketPackageTrack.id == TicketPackageProduct.ticket_package_track_id,
        )
        .join(TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id)
        .join(Ticket, Ticket.id == TicketPackage.ticket_id)
        .join(CVE, CVE.id == Ticket.cve_id)
        .join(Product, Product.id == TicketPackageProduct.product_id)
        .where(
            TicketPackageProduct.release_evidence.is_(None),
            TicketPackageTrack.workflow_type == WorkflowType.GIT.value,
            Ticket.status.in_(ACTIVE_TICKET_STATUSES),
        )
        .order_by(TicketPackageProduct.id)
    )
    if ticket_id is not None:
        statement = statement.where(Ticket.id == ticket_id)
    rows = (await db.execute(statement)).all()
    if not rows:
        return []

    package_ids = sorted({row[2] for row in rows})
    # Every occurrence of every Git track of the selected packages: the
    # selected tracks and the tracks that can cover them. One `uuid[]`
    # parameter, not one per package: the selection is not bounded and the
    # driver binds at most 32,767 parameters per statement.
    occurrence_rows = (
        await db.execute(
            select(
                TicketPackageTrack.ticket_package_id,
                TicketPackageProduct.ticket_package_track_id,
                TicketPackageProduct.product_id,
                Product.cpe,
            )
            .select_from(TicketPackageProduct)
            .join(
                TicketPackageTrack,
                TicketPackageTrack.id == TicketPackageProduct.ticket_package_track_id,
            )
            .join(Product, Product.id == TicketPackageProduct.product_id)
            .where(
                TicketPackageTrack.ticket_package_id
                == any_(literal(package_ids, ARRAY(UUID(as_uuid=True)))),
                TicketPackageTrack.workflow_type == WorkflowType.GIT.value,
            )
        )
    ).all()
    cpe_of = {product_id: cpe for _, _, product_id, cpe in occurrence_rows}
    siblings_of = _sibling_products(
        (
            (package_id, track_id, product_id)
            for package_id, track_id, product_id, _ in occurrence_rows
        ),
        tracks={row[3] for row in rows},
    )

    product_ids = {
        product_id for members in siblings_of.values() for product_id in members
    }
    snapshot = select(func.max(Product.catalog_last_seen_at)).scalar_subquery()
    repositories = (
        await db.execute(
            select(
                ProductRepository.product_id,
                ProductRepository.repo_name,
                (ProductRepository.catalog_last_seen_at == snapshot).label("current"),
            ).where(ProductRepository.product_id.in_(product_ids))
        )
    ).all()
    current: dict[uuid.UUID, list[str]] = {}
    historical: dict[uuid.UUID, list[str]] = {}
    for product_id, repo_name, is_current in repositories:
        tier = current if is_current else historical
        tier.setdefault(product_id, []).append(repo_name)
    ordered = {
        product_id: product_repository_order(
            current.get(product_id, ()), historical.get(product_id, ())
        )
        for product_id in product_ids
    }
    by_members: dict[frozenset[uuid.UUID], tuple[SiblingProduct, ...]] = {}
    for members in siblings_of.values():
        if members not in by_members:
            by_members[members] = tuple(
                SiblingProduct(cpe=cpe, repositories=ordered[product_id])
                for cpe, product_id in sorted(
                    (cpe_of[product_id], product_id) for product_id in members
                )
            )
    siblings = {
        track_id: by_members[members] for track_id, members in siblings_of.items()
    }

    return [
        GitProductReleaseCandidate(
            occurrence_id=occurrence_id,
            ticket_id=candidate_ticket_id,
            package_id=package_id,
            track_id=track_id,
            product_id=product_id,
            product_cpe=cpe,
            cve_id=cve_id,
            package_name=package_name,
            repositories=ordered[product_id],
            siblings=siblings[track_id],
        )
        for (
            occurrence_id,
            candidate_ticket_id,
            package_id,
            track_id,
            product_id,
            cpe,
            cve_id,
            package_name,
        ) in rows
    ]


def _sibling_products(
    occurrences: Iterable[tuple[uuid.UUID, uuid.UUID, uuid.UUID]],
    *,
    tracks: Iterable[uuid.UUID],
) -> dict[uuid.UUID, frozenset[uuid.UUID]]:
    """The sibling Product IDs of each of `tracks` (Track Advisories).

    `occurrences` are the `(package, track, Product)` IDs of every
    occurrence below every Git track of the packages of `tracks`. The
    sibling Products of a track are its own Products and those of every
    other Git track of the same package whose Products contain all of its
    own, which covers it (git-track-release-detection.md, Tracks That
    Serve the Same Products). Tracks with equal Product sets cover each
    other and add nothing, so coverage compares the distinct Product sets
    of each package rather than its tracks.
    """
    products_of: dict[uuid.UUID, set[uuid.UUID]] = {}
    package_of: dict[uuid.UUID, uuid.UUID] = {}
    for package_id, track_id, product_id in occurrences:
        products_of.setdefault(track_id, set()).add(product_id)
        package_of[track_id] = package_id
    sets_of: dict[uuid.UUID, set[frozenset[uuid.UUID]]] = {}
    for track_id, members in products_of.items():
        sets_of.setdefault(package_of[track_id], set()).add(frozenset(members))

    siblings: dict[uuid.UUID, frozenset[uuid.UUID]] = {}
    for track_id in tracks:
        own = frozenset(products_of[track_id])
        covered = set(own)
        for other in sets_of[package_of[track_id]]:
            if other > own:
                covered |= other
        siblings[track_id] = frozenset(covered)
    return siblings


async def reconcile_git_product_releases(
    candidates: Iterable[GitProductReleaseCandidate],
    *,
    client: httpx.AsyncClient,
    fetcher_name: str,
    on_outcome: OutcomeHook | None = None,
    request_delay: float = 0.0,
    base_url: str | None = None,
) -> GitProductReleaseSummary:
    """Reconcile the selected occurrences against their release evidence.

    Category A workflow owning one independent transaction per occurrence
    that established evidence (git-product-release-detection.md,
    Reconciliation Boundary).

    Q1: `candidates` come from `load_git_product_release_candidates()`;
    duplicate occurrence IDs are processed once. `client` is the fetcher's
    shared HTTP client for the anonymous repository downloads;
    `fetcher_name` identifies the caller in per-item logs; `on_outcome`,
    when given, receives each terminal outcome; `request_delay` is the
    seconds waited before every repository request except the first
    (Request Delay); `base_url` defaults to `IBS_DOWNLOAD_BASE_URL`.

    Q2: acquires no lock; each unit serializes on the Ticket row lock in
    `_record_occurrence_release()`, and no external request runs while a
    unit is open.

    Q3: an empty selection performs no HTTP or database work. Advisory
    stage: every occurrence's advisory traversal completes; then one
    `git_product_release_repository_failed` per newly failed examination
    (counting the occurrences that requested it), one
    `git_product_release_occurrence_failed` per failed occurrence, which
    gets no shipped build evaluation, and one unit per match. Build stage:
    per Product in ascending code-point order of CPE, the shipped build
    evaluation of its remaining occurrences and the shipped changelog
    evaluation of those that it completed without evidence, then the
    failure logs of the examinations that failed for that Product, then
    each occurrence: a
    failure is `failed`, no evidence is `no_op`, and each established
    evidence runs as one unit before the next Product's I/O. In a unit, an
    effective release commits and is `updated`; an already-released or
    stale outcome rolls back and is `no_op` (a stale one emits one
    `git_product_release_occurrence_stale`); a `SQLAlchemyError` before
    commit rolls back and is `failed`. The hook runs immediately after the
    commit or rollback, before the session is closed; committed effects
    are drained after the close. One `git_product_release_run_completed`
    is emitted when the invocation completes.

    Q4: returns the invocation's counts. Creates no audit event itself.

    Q5: re-invocation re-reads repositories and PostgreSQL; released
    occurrences are concurrent no-ops.

    Q6: a commit exception, a rollback failure, a non-operational drain
    exception, `SoftTimeLimitExceeded`, `MemoryError`, cancellation, and
    unexpected exceptions propagate; earlier committed occurrences,
    including those of earlier Products, remain committed.
    """
    selected: dict[uuid.UUID, GitProductReleaseCandidate] = {}
    for candidate in candidates:
        selected.setdefault(candidate.occurrence_id, candidate)
    ordered = [selected[key] for key in sorted(selected)]

    updated = no_op = failed = 0

    def finish(
        candidate: GitProductReleaseCandidate, kind: GitProductReleaseOutcomeKind
    ) -> None:
        nonlocal updated, no_op, failed
        if kind == "updated":
            updated += 1
        elif kind == "no_op":
            no_op += 1
        else:
            failed += 1
        if on_outcome is not None:
            on_outcome(GitProductReleaseOutcome(candidate.occurrence_id, kind))

    def fail(candidate: GitProductReleaseCandidate, outcome: EvidenceFailure) -> None:
        _log_failed(
            candidate,
            fetcher_name=fetcher_name,
            repository=outcome.repository,
            reason_category=outcome.reason_category,
        )
        finish(candidate, "failed")

    async def settle(
        candidate: GitProductReleaseCandidate, evidence: ReleaseEvidence
    ) -> None:
        """One occurrence's independent transaction."""
        committed = False
        kind: GitProductReleaseOutcomeKind
        async with async_session_factory() as unit:
            try:
                result = await _record_occurrence_release(unit, candidate, evidence)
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
                    repository=None,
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

    if ordered:
        async with GitProductExaminations(
            client,
            spacer=RequestSpacer(request_delay),
            package_filter={candidate.package_name for candidate in ordered},
            base_url=base_url,
        ) as examinations:
            # Advisory stage.
            advisory_outcomes = [
                (
                    candidate,
                    await evaluate_advisory(
                        examinations,
                        occurrence_id=candidate.occurrence_id,
                        repositories=candidate.repositories,
                        cve_id=candidate.cve_id,
                        package_name=candidate.package_name,
                    ),
                )
                for candidate in ordered
            ]
            _log_repository_failures(examinations.drain_new_failures())
            matches: list[tuple[GitProductReleaseCandidate, AdvisoryEvidence]] = []
            products: dict[str, list[GitProductReleaseCandidate]] = {}
            for candidate, outcome in advisory_outcomes:
                if isinstance(outcome, AdvisoryEvidence):
                    matches.append((candidate, outcome))
                elif isinstance(outcome, EvidenceFailure):
                    fail(candidate, outcome)
                else:
                    products.setdefault(candidate.product_cpe, []).append(candidate)
            for candidate, match in matches:
                await settle(candidate, match)

            # Build stage: one Product at a time.
            for cpe in sorted(products):
                members = products[cpe]
                outcomes: list[
                    tuple[
                        GitProductReleaseCandidate,
                        ShippedBuildOutcome | ShippedChangelogEvidence,
                    ]
                ] = []
                for candidate in members:
                    build = await evaluate_shipped_build(
                        examinations,
                        occurrence_id=candidate.occurrence_id,
                        siblings=candidate.siblings,
                        repositories=candidate.repositories,
                        cve_id=candidate.cve_id,
                        package_name=candidate.package_name,
                    )
                    if isinstance(build, NoEvidence):
                        outcomes.append(
                            (
                                candidate,
                                await evaluate_shipped_changelog(
                                    examinations,
                                    occurrence_id=candidate.occurrence_id,
                                    siblings=candidate.siblings,
                                    repositories=candidate.repositories,
                                    cve_id=candidate.cve_id,
                                    package_name=candidate.package_name,
                                ),
                            )
                        )
                    else:
                        outcomes.append((candidate, build))
                _log_repository_failures(examinations.drain_new_failures())
                established: list[
                    tuple[
                        GitProductReleaseCandidate,
                        ShippedBuildEvidence | ShippedChangelogEvidence,
                    ]
                ] = []
                for candidate, result in outcomes:
                    if isinstance(result, EvidenceFailure):
                        fail(candidate, result)
                    elif isinstance(result, NoEvidence):
                        finish(candidate, "no_op")
                    else:
                        established.append((candidate, result))
                for candidate, found in established:
                    await settle(candidate, found)

    summary = GitProductReleaseSummary(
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


async def _record_occurrence_release(
    db: AsyncSession,
    candidate: GitProductReleaseCandidate,
    evidence: ReleaseEvidence,
) -> Literal["updated", "no_op", "stale"]:
    """Lock the Ticket, revalidate the scope, and release one occurrence.

    The only function of the detector that takes the Ticket row lock
    (git-product-release-detection.md, Local Mutation and Concurrency,
    steps 1-4). Performs no external I/O and never commits.

    Returns `stale` when the Ticket, occurrence, track, package, Product,
    CVE, or Git workflow no longer matches the selection; `no_op` when
    release evidence is already recorded or the package service observes a
    concurrent winner; `updated` for an effective release, recorded as
    `advisory` (issued time and advisory ID), `shipped_build` (no time,
    the advisory ID of the context), or `shipped_changelog` (no time, the
    deciding repository as context). `TicketNotMutableError` and database
    exceptions propagate.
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
        or row.workflow_type != WorkflowType.GIT.value
        or row.package_name != candidate.package_name
        or row.cve_id != candidate.cve_id
    ):
        return "stale"
    if row.release_evidence is not None:
        return "no_op"

    kind: ProductReleaseEvidence
    released_at: datetime | None = None
    advisory_id: str | None = None
    repository: str | None = None
    if isinstance(evidence, AdvisoryEvidence):
        kind = ProductReleaseEvidence.ADVISORY
        released_at = evidence.issued_at
        advisory_id = evidence.advisory_id
    elif isinstance(evidence, ShippedBuildEvidence):
        kind = ProductReleaseEvidence.SHIPPED_BUILD
        advisory_id = evidence.advisory_id
    elif isinstance(evidence, ShippedChangelogEvidence):
        kind = ProductReleaseEvidence.SHIPPED_CHANGELOG
        repository = evidence.repository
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
        repository=repository,
    )
    if result.outcome is package_service.MutationOutcome.CHANGED:
        return "updated"
    return "no_op"


def _log_repository_failures(failures: Iterable[NewFailure]) -> None:
    """One `git_product_release_repository_failed` per newly failed
    examination, in examination order; `http_status` only when known."""
    for item in failures:
        fields: dict[str, object] = {
            "repository": item.repository,
            "data_type": item.data_type,
            "affected_occurrence_count": item.requesters,
            "reason_category": item.failure.category,
        }
        if item.failure.http_status is not None:
            fields["http_status"] = item.failure.http_status
        logger.warning(REPOSITORY_FAILED_EVENT, **fields)


def _log_failed(
    candidate: GitProductReleaseCandidate,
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


def _log_stale(candidate: GitProductReleaseCandidate, reason_category: str) -> None:
    logger.warning(
        OCCURRENCE_STALE_EVENT,
        ticket_package_product_id=str(candidate.occurrence_id),
        ticket_id=str(candidate.ticket_id),
        reason_category=reason_category,
    )
