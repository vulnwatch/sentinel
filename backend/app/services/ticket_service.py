"""Ticket reads, lifecycle operations, and cross-domain Ticket compositions.

See `docs/features/tickets/ticket-service.md` for the full
specification. This module implements the consumer-facing
Ticket locator resolution (Ticket Query Operations > Ticket locator
resolution), the Ticket list (`list_tickets()`), and the Ticket detail
read in its consumer and mutation-assembly modes (Ticket Query
Operations > `get_ticket_detail()`), Ticket creation
(`create_ticket()`), the Ticket's own title and description
(`update_ticket()`, a supplementary editorial metadata opt-out from
`ensure_ticket_operable()`), CVE association (`associate_cve()`), explicit
assignment (`assign_ticket()`), self-unassignment (`unassign_ticket()`),
and the manual priority override
(`set_priority_override()`), the manual-zone entries (`ignore_ticket()`,
`mark_as_duplicate()`, and the trusted system boundaries of the CVE
rejection, `ignore_new_for_rejected_cve()`, and of the CNA auto-ignore
policy, `ignore_new_for_cna_policy()`), and the manual-zone exits
(`reopen_from_ignored()` with its trusted system form
`reopen_from_ignored_as_system()`, and `revert_duplicate()`), which
compose the package-owned eligibility convergence with one final
reconciliation, and the Confidentiality Management operations
`set_confidentiality()`, `set_coordinated_release_date()`, and the
explicit access grants (`grant_access()`, `revoke_access()`,
`list_access_grants()`), and the explicit operator Ticket convergence
dispatch (`dispatch_ticket_convergence()`).

Every operation accepts the caller's `AsyncSession` and never commits or
rolls back; database exceptions propagate unchanged (Transaction
ownership). The one exception is the orchestration boundary
`dispatch_ticket_convergence()`, which owns one short session from a
factory and publishes only after its commit.

Ticket detail. Both modes run one SQL statement, and therefore observe
one PostgreSQL snapshot, that selects the Ticket root, its resolved
severity and priority fields, the override setter, the current assignee,
the expanded CVE with
its KEV, EPSS, SSVC, CWE, and external-identifier evidence, the duplicate
target's `sequence_id`, and the package-owned complete tree
(`package_service.ticket_package_tree_column()`). The consumer mode
(`get_ticket_detail()`) constrains that statement by the canonical
visibility predicate; the mutation-assembly mode
(`assemble_ticket_detail()`) selects the caller's transaction-owned or
locked Ticket by internal UUID and applies no second visibility decision.
Both return the same semantic projection; no Pydantic type enters this
layer.

Ticket list. `list_tickets()` also runs one SQL statement (a CTE chain:
visible and filtered Tickets, their total, the requested page, then the
page's one-to-one assignee, override setter, CVE with its KEV, SSVC, and
EPSS evidence, and duplicate target plus the included package names), so
rows, total, resolved users, severity, the priority basis, sorting, and
pagination derive from one PostgreSQL observation. Due dates, milestone
statuses, the Ticket current phase, and resolved severity come from the
shared SQL expressions of `ticket_deadline_expressions` and
`ticket_severity`; User filters use the user-domain matching condition of
`user_service`.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any, Final
from uuid import UUID

import structlog
from celery.exceptions import OperationalError  # kombu.exceptions.OperationalError
from pydantic import MISSING
from sqlalchemy import (
    CTE,
    ColumnElement,
    DateTime,
    Select,
    String,
    and_,
    case,
    cast,
    delete,
    exists,
    false,
    func,
    literal,
    not_,
    or_,
    select,
    true,
)
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.engine import Row
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased, joinedload, selectinload

from app.core.enums import (
    ACTIVE_TICKET_STATUSES,
    USER_IGNORE_REASONS,
    CurrentPhase,
    CVESourceType,
    CveState,
    ExploitationLevel,
    MilestonePhase,
    MilestoneStatus,
    Severity,
    SortOrder,
    TicketAuditEventType,
    TicketIgnoreReason,
    TicketPriority,
    TicketSortField,
    TicketStatus,
)
from app.core.exceptions import (
    InactiveUserError,
    InvalidTransitionError,
    ServiceError,
    SeverityDerivedError,
    TicketNotFoundError,
    UserNotFoundError,
)
from app.core.identifiers import format_ticket_id, is_valid_cve_id, parse_ticket_id
from app.models.cve import CVE
from app.models.cve_external_identifier import CVEExternalIdentifier
from app.models.product import Product
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_maintainer import TicketPackageMaintainer
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.models.user import User
from app.services import cna_service, cve_service, package_service
from app.services.cve_projection import (
    CNASummaryProjection,
    CVEDetailProjection,
    cna_summary_columns,
    cna_summary_from_row,
    cve_detail_columns,
    cve_detail_from_row,
    cve_priority_evidence_columns,
    join_cve_evidence,
)
from app.services.package_service import PackageProjection
from app.services.sql_patterns import LIKE_ESCAPE, escape_like
from app.services.ticket_audit_log import (
    CNA_POLICY_COMMENT,
    CVE_REJECTED_COMMENT,
    CVE_SOURCE_AUDIT_LABELS,
    MANUAL_TICKET_CREATED_COMMENT,
    TicketAuditLog,
)
from app.services.ticket_convergence_publication import (
    BROKER_OPERATIONAL_ERROR,
    allocate_task_id,
    publish_ticket_convergence,
)
from app.services.ticket_convergence_registry import register_ticket_convergence
from app.services.ticket_deadline_expressions import (
    TicketCurrentPhaseExpressions,
    TicketDueDateExpressions,
    ticket_current_due_date_expression,
    ticket_current_phase_expressions,
    ticket_due_date_expressions,
    track_milestone_status_expression,
)
from app.services.ticket_deadlines import (
    CURRENT_PHASE_TICKET_STATUSES,
    TRIAGE_OPEN_TICKET_STATUSES,
    DueDates,
    TicketCurrentPhase,
    compute_due_dates,
    resolve_ticket_current_phase,
)
from app.services.ticket_mutations import (
    AssigneeIneligibility,
    CVSSChainMode,
    auto_assign_actor,
    clear_ineligible_assignee,
    ensure_ticket_operable,
    lock_accessible_ticket,
    recalculate_cvss_chain,
    reconcile_ticket_status,
    refresh_priority_auto,
    stabilize_acting_user,
    stabilized_ineligibility,
)
from app.services.ticket_priority import ExploitationEvidence, classify_exploitation
from app.services.ticket_severity import (
    resolved_severity_expression,
    severity_rank_expression,
)
from app.services.ticket_visibility import TicketCaller, ticket_visibility_condition
from app.services.user_service import user_identifier_condition, user_search_condition

logger = structlog.get_logger(__name__)

_CODE_POINT_COLLATION: Final = "C"

_ASSIGNEE = aliased(User, name="detail_assignee")
_OVERRIDE_SETTER = aliased(User, name="detail_override_setter")
_DUPLICATE_TARGET = aliased(Ticket, name="detail_duplicate_target")


@dataclass(frozen=True, slots=True)
class ResolvedTicket:
    """An accessible Ticket selected by its public `SNTL-{n}` locator.

    `id` is the internal Ticket UUID, usable only as an internal service
    locator; it is never a consumer response field. `sequence_id` is the
    `n` of the public identifier.
    """

    id: UUID
    sequence_id: int


# ---------------------------------------------------------------------------
# Ticket detail semantic projection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TicketUserProjection:
    """The current profile of a referenced User (api-spec.md, User
    References in Responses): selected from the current `User` row, never
    a historical snapshot."""

    id: UUID
    username: str
    full_name: str | None
    active: bool
    bot: bool
    avatar_url: str | None


@dataclass(frozen=True, slots=True)
class PriorityBasisProjection:
    """What the automatic priority of a Ticket is based on (ticket-priority.md,
    Automatic Priority Basis).

    `severity` is the resolved severity and `exploitation` the level, the
    Decision Table column and row of `priority_auto`; `evidence` is the
    level's deciding evidence in the order KEV, SSVC, EPSS. Derived at read
    time from the same observation as `priority_auto`, never persisted.
    """

    severity: Severity | None
    exploitation: ExploitationLevel
    evidence: tuple[ExploitationEvidence, ...]


@dataclass(frozen=True, slots=True)
class TicketDetailProjection:
    """The semantic projection represented by `TicketDetail`.

    `ticket_id` is the public `SNTL-{n}` identity; the internal Ticket
    UUID is deliberately absent. `ignore_reason` is `None` unless `status`
    is `Ignored` (tickets.md, Ignore Reason). `severity` is the resolved
    severity (tickets.md, Severity Resolution). `priority` is the effective
    priority `COALESCE(priority_override, priority_automatic)`,
    `priority_override_by` and `priority_override_at` the override
    provenance (both `None` without an override), and `priority_basis`
    what `priority_automatic` is based on.
    `due_dates` is `None` when no SLA applies (every Ticket-level due
    date is then `null`). `current_phase` is the Ticket current phase and
    its milestone status, derived from the tree's track milestones.
    `title` and `description` are the Ticket's own text as stored, `None`
    when it has none (tickets.md, Title and Description).
    `duplicate_of_ticket_id` is the direct target's `SNTL-{n}` identity
    only. `packages` is the package-owned complete tree for the same
    evaluation date and instant.
    """

    ticket_id: str
    status: TicketStatus
    ignore_reason: TicketIgnoreReason | None
    severity: Severity | None
    priority: TicketPriority | None
    priority_automatic: TicketPriority | None
    priority_override: TicketPriority | None
    priority_override_by: TicketUserProjection | None
    priority_override_at: datetime | None
    priority_basis: PriorityBasisProjection
    assignee: TicketUserProjection | None
    title: str | None
    description: str | None
    cve: CVEDetailProjection | None
    duplicate_of_ticket_id: str | None
    is_confidential: bool
    coordinated_release_at: datetime | None
    due_dates: DueDates | None
    current_phase: TicketCurrentPhase
    packages: tuple[PackageProjection, ...]
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Ticket list semantic projection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CVESummaryProjection:
    """The compact current CVE of a Ticket (`CVESummary`), with the CNA
    that owns its record, `None` while none is recorded. A list carries no
    CVE description (tickets.md, Title and Description, No description in
    a list)."""

    cve_id: str
    title: str | None
    cna: CNASummaryProjection | None


@dataclass(frozen=True, slots=True)
class TicketSummaryProjection:
    """The semantic projection represented by `TicketSummary`.

    `ticket_id` is the public `SNTL-{n}` identity; the internal Ticket
    UUID is deliberately absent. `ignore_reason` is `None` unless `status`
    is `Ignored`. `severity` is the resolved severity and
    `priority` the effective priority, the same values the list filtered
    and sorted by; `priority_override_by` and `priority_override_at` are
    the override provenance, and `priority_basis` is what
    `priority_automatic` is based on. `due_dates` is `None` when no SLA
    applies.
    `current_phase` is the Ticket current phase and its milestone status,
    the values the list filtered by. `title` is the Ticket's own title as
    stored; a list carries no description. `package_names` are the directly
    included package names in ascending Unicode code-point order.
    """

    ticket_id: str
    status: TicketStatus
    ignore_reason: TicketIgnoreReason | None
    severity: Severity | None
    priority: TicketPriority | None
    priority_automatic: TicketPriority | None
    priority_override: TicketPriority | None
    priority_override_by: TicketUserProjection | None
    priority_override_at: datetime | None
    priority_basis: PriorityBasisProjection
    assignee: TicketUserProjection | None
    title: str | None
    cve: CVESummaryProjection | None
    duplicate_of_ticket_id: str | None
    is_confidential: bool
    coordinated_release_at: datetime | None
    due_dates: DueDates | None
    current_phase: TicketCurrentPhase
    package_names: tuple[str, ...]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class TicketPage:
    """One page of Ticket summaries and the total of visible, filtered
    Tickets (computed before page slicing)."""

    items: tuple[TicketSummaryProjection, ...]
    total: int
    page: int
    per_page: int


@dataclass(frozen=True, slots=True)
class TicketAssigneePage:
    """One page of the users who are the assignee of a visible Ticket and
    the total of such users matching the search (computed before page
    slicing)."""

    items: tuple[TicketUserProjection, ...]
    total: int
    page: int
    per_page: int


# ---------------------------------------------------------------------------
# Clock
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    """The current instant in UTC (patched by controlled-clock tests)."""
    return datetime.now(UTC)


# ---------------------------------------------------------------------------
# Ticket detail statement
# ---------------------------------------------------------------------------


def _detail_statement(evaluation_date: date) -> Select[*tuple[Any, ...]]:
    """The single detail statement rooted at `Ticket`, without a filter.

    Every joined relation is at most one row per Ticket (`User.id` of the
    assignee and of the override setter, `Ticket.id`, and `CVE.id` are
    keys; KEV, EPSS, and SSVC are unique by `cve_id`), and every collection
    is a correlated scalar subquery, so
    the statement yields exactly one row per selected Ticket. The
    duplicate target contributes only its `sequence_id`. The caller adds
    the `WHERE` clause that owns the Ticket selection.
    """
    tree = package_service.ticket_package_tree_column(Ticket.id, evaluation_date)
    statement = (
        select(
            Ticket.sequence_id.label("sequence_id"),
            Ticket.ignore_reason.label("ignore_reason"),
            Ticket.title.label("title"),
            Ticket.description.label("description"),
            Ticket.priority_auto.label("priority_automatic"),
            Ticket.priority_override.label("priority_override"),
            func.coalesce(Ticket.priority_override, Ticket.priority_auto).label(
                "priority"
            ),
            *_override_provenance_columns(_OVERRIDE_SETTER),
            Ticket.is_confidential.label("is_confidential"),
            Ticket.coordinated_release_at.label("coordinated_release_at"),
            Ticket.updated_at.label("updated_at"),
            _ASSIGNEE.id.label("assignee_id"),
            _ASSIGNEE.username.label("assignee_username"),
            _ASSIGNEE.full_name.label("assignee_full_name"),
            _ASSIGNEE.active.label("assignee_active"),
            _ASSIGNEE.bot.label("assignee_bot"),
            _ASSIGNEE.avatar_url.label("assignee_avatar_url"),
            _DUPLICATE_TARGET.sequence_id.label("duplicate_sequence_id"),
            *cve_detail_columns(),
            *package_service.ticket_tree_context_columns(),
            tree.label("packages"),
        )
        .select_from(Ticket)
        .outerjoin(_ASSIGNEE, _ASSIGNEE.id == Ticket.assignee_id)
        .outerjoin(
            _OVERRIDE_SETTER, _OVERRIDE_SETTER.id == Ticket.priority_override_by_id
        )
        .outerjoin(_DUPLICATE_TARGET, _DUPLICATE_TARGET.id == Ticket.duplicate_of_id)
        .outerjoin(CVE, CVE.id == Ticket.cve_id)
    )
    return join_cve_evidence(statement)


# ---------------------------------------------------------------------------
# Ticket detail assembly
# ---------------------------------------------------------------------------


def _priority(value: str | None) -> TicketPriority | None:
    return TicketPriority(value) if value is not None else None


def _ignore_reason(value: str | None) -> TicketIgnoreReason | None:
    return TicketIgnoreReason(value) if value is not None else None


def _override_provenance_columns(setter: Any) -> tuple[ColumnElement[Any], ...]:
    """The override provenance columns of the detail and list statements:
    `priority_override_at` and the current profile of the `setter` alias,
    which the caller outer-joins on `Ticket.priority_override_by_id`
    (ticket-priority.md, Persistence and Effective Priority)."""
    return (
        Ticket.priority_override_at.label("priority_override_at"),
        setter.id.label("override_by_id"),
        setter.username.label("override_by_username"),
        setter.full_name.label("override_by_full_name"),
        setter.active.label("override_by_active"),
        setter.bot.label("override_by_bot"),
        setter.avatar_url.label("override_by_avatar_url"),
    )


def _override_setter(row: Row[*tuple[Any, ...]]) -> TicketUserProjection | None:
    """The current profile of the User who set the row's override, or
    `None` without an override. Pure."""
    if row.override_by_id is None:
        return None
    return TicketUserProjection(
        id=row.override_by_id,
        username=row.override_by_username,
        full_name=row.override_by_full_name,
        active=row.override_by_active,
        bot=row.override_by_bot,
        avatar_url=row.override_by_avatar_url,
    )


def _priority_basis(
    severity: Severity | None, row: Row[*tuple[Any, ...]]
) -> PriorityBasisProjection:
    """The automatic priority basis from the resolved `severity` and the
    row's persisted evidence columns (`kev_date_added`,
    `ssvc_exploitation`, `epss_percentile`), classified exactly as
    `refresh_priority_auto()` classifies them (ticket-priority.md,
    Automatic Priority Basis). Pure."""
    classification = classify_exploitation(
        kev_date_added=row.kev_date_added,
        ssvc_exploitation=row.ssvc_exploitation,
        epss_percentile=row.epss_percentile,
    )
    return PriorityBasisProjection(
        severity=severity,
        exploitation=classification.level,
        evidence=classification.evidence,
    )


def _project(
    row: Row[*tuple[Any, ...]], *, evaluation_instant: datetime
) -> TicketDetailProjection:
    """Assemble the projection from one `_detail_statement()` row.

    The Ticket-level due dates and the per-track dates share the same
    Ticket context (resolved severity, status, `created_at`) selected in
    the row; the Ticket current phase is resolved from the milestones of
    every track of the assembled tree with the same instant
    (ticket-service.md, `get_ticket_detail()` step 6). Pure.
    """
    context = package_service.ticket_tree_context_from_row(row)
    due_dates = compute_due_dates(
        created_at=context.created_at,
        severity=context.severity,
        ticket_status=context.status,
        coordinated_release_at=context.coordinated_release_at,
    )
    packages = package_service.assemble_ticket_packages(
        row.packages, ticket=context, evaluation_instant=evaluation_instant
    )
    assignee = (
        TicketUserProjection(
            id=row.assignee_id,
            username=row.assignee_username,
            full_name=row.assignee_full_name,
            active=row.assignee_active,
            bot=row.assignee_bot,
            avatar_url=row.assignee_avatar_url,
        )
        if row.assignee_id is not None
        else None
    )
    duplicate_sequence_id: int | None = row.duplicate_sequence_id
    return TicketDetailProjection(
        ticket_id=format_ticket_id(row.sequence_id),
        status=context.status,
        ignore_reason=_ignore_reason(row.ignore_reason),
        severity=context.severity,
        priority=_priority(row.priority),
        priority_automatic=_priority(row.priority_automatic),
        priority_override=_priority(row.priority_override),
        priority_override_by=_override_setter(row),
        priority_override_at=row.priority_override_at,
        priority_basis=_priority_basis(context.severity, row),
        assignee=assignee,
        title=row.title,
        description=row.description,
        cve=cve_detail_from_row(row),
        duplicate_of_ticket_id=(
            format_ticket_id(duplicate_sequence_id)
            if duplicate_sequence_id is not None
            else None
        ),
        is_confidential=row.is_confidential,
        coordinated_release_at=row.coordinated_release_at,
        due_dates=due_dates,
        current_phase=resolve_ticket_current_phase(
            due_dates=due_dates,
            ticket_status=context.status,
            track_milestones=[
                track.milestones for package in packages for track in package.tracks
            ],
            evaluation_instant=evaluation_instant,
        ),
        packages=packages,
        created_at=context.created_at,
        updated_at=row.updated_at,
    )


# ---------------------------------------------------------------------------
# Query operations
# ---------------------------------------------------------------------------


async def resolve_ticket_locator(
    db: AsyncSession, ticket_id: str, caller: TicketCaller
) -> ResolvedTicket:
    """Resolve a consumer `SNTL-{n}` locator to an accessible Ticket.

    Category B read (ticket-service.md, Ticket locator resolution;
    api-spec.md, Ticket Identifier Resolution).

    Q1: `ticket_id` is the raw consumer locator (a path value);
    `caller` is the request-resolved caller information.

    Q3: parses the value with `core.identifiers.parse_ticket_id()` (no
    trimming or normalization), then selects the Ticket by
    `Ticket.sequence_id` in one statement constrained by the canonical
    visibility predicate. Creates no event, acquires no lock, and never
    commits or rolls back.

    Q4: returns the selected Ticket's internal UUID and sequence number.
    This is a preliminary decision only: it never authorizes a later
    unconstrained query. Reads re-apply visibility in the selection that
    returns data, and mutations revalidate against locked-current state.

    Q6: raises `TicketNotFoundError` when the locator is malformed
    (including a Ticket UUID), no Ticket has that sequence number, or the
    Ticket is inaccessible to `caller` — without distinguishing the
    causes. Malformed input performs no database query. Database
    exceptions propagate unchanged.
    """
    sequence_id = parse_ticket_id(ticket_id)
    if sequence_id is None:
        raise TicketNotFoundError()
    row = (
        await db.execute(
            select(Ticket.id, Ticket.sequence_id).where(
                Ticket.sequence_id == sequence_id,
                ticket_visibility_condition(caller),
            )
        )
    ).one_or_none()
    if row is None:
        raise TicketNotFoundError()
    return ResolvedTicket(id=row.id, sequence_id=row.sequence_id)


async def get_ticket_detail(
    db: AsyncSession, *, ticket_id: str, caller: TicketCaller
) -> TicketDetailProjection:
    """Return the detail of one accessible Ticket (consumer mode).

    Category B read (ticket-service.md, Ticket Query Operations >
    `get_ticket_detail()`; tickets.md, TicketDetail and Get Ticket).

    Q1: `ticket_id` is the raw public `SNTL-{n}` locator; `caller` is the
    request-resolved caller information.

    Q3: captures one UTC evaluation instant exactly once at entry and
    uses its UTC calendar date as the read's `evaluation_date`
    (ticket-deadlines.md, Evaluation Instant); a read-only request
    accepts no separately selected date. Parses the locator without
    normalization, then, in one SQL statement and therefore one
    PostgreSQL snapshot, selects the Ticket by `sequence_id` under the
    canonical visibility predicate together with every component of the
    detail: root fields (including the Ticket's own `title` and
    `description`), resolved severity, effective, automatic, and
    override priority, the current assignee, the expanded CVE with its
    KEV, EPSS, SSVC, grouped CWE, and ordered external-identifier
    evidence (no inline CVSS), the automatic priority basis classified
    from that severity and evidence, the duplicate target's `sequence_id` only
    (no chain following, no target content, no second protected lookup),
    and the package-owned complete tree for that date. Ticket-level due
    dates come from `compute_due_dates()`; per-track milestones compare
    against the same instant, and the Ticket current phase comes from
    `resolve_ticket_current_phase()` over them. The tree names the
    maintainers of each package; no source maintainership data is
    loaded. Creates no event, acquires no lock, and never commits or
    rolls back.

    Q4: returns the `TicketDetailProjection`.

    Q6: raises `TicketNotFoundError` when the locator is malformed
    (including a Ticket UUID; no query is run), no Ticket has that
    sequence number, or the Ticket is inaccessible to `caller` — without
    distinguishing the causes. Database exceptions propagate unchanged.
    """
    evaluation_instant = _utc_now()
    sequence_id = parse_ticket_id(ticket_id)
    if sequence_id is None:
        raise TicketNotFoundError()
    statement = _detail_statement(evaluation_instant.astimezone(UTC).date()).where(
        Ticket.sequence_id == sequence_id, ticket_visibility_condition(caller)
    )
    row = (await db.execute(statement)).one_or_none()
    if row is None:
        raise TicketNotFoundError()
    return _project(row, evaluation_instant=evaluation_instant)


async def assemble_ticket_detail(
    db: AsyncSession, *, ticket_id: UUID, evaluation_date: date
) -> TicketDetailProjection:
    """Return the post-mutation detail of a Ticket (mutation-assembly mode).

    Category B read (ticket-service.md, Ticket Query Operations >
    `get_ticket_detail()`, mutation assembly) used by every mutation that
    returns `TicketDetail`, inside its caller-owned transaction after the
    mutation has produced the post-state.

    Q1: `ticket_id` is the internal UUID of the transaction-owned new
    Ticket (creation) or of the mutation's locked Ticket whose
    locked-pre-state authorization already succeeded; it is never a
    consumer locator. `evaluation_date` is the workflow's existing UTC
    date, reused for lifecycle and actionability and never recaptured.

    Q3: captures the evaluation instant at projection entry for milestone
    comparisons (ticket-deadlines.md, Evaluation Instant), so a
    projection crossing UTC midnight after the workflow date was captured
    keeps the workflow date for actionability and compares milestones
    against the later instant. Runs the same single detail statement as
    `get_ticket_detail()`, selected by `Ticket.id` in the caller's
    session (observing its flushed, uncommitted post-state) and without
    the visibility predicate: a mutation that removes the actor's final
    visibility path still returns its post-mutation detail. Creates no
    event, acquires no lock, and never commits or rolls back.

    Q4: returns the `TicketDetailProjection`.

    Q6: raises `sqlalchemy.exc.NoResultFound` when no Ticket has that UUID
    — an invariant violation of the calling workflow, which then rolls
    back its mutation and audit events. Database exceptions propagate
    unchanged.
    """
    evaluation_instant = _utc_now()
    statement = _detail_statement(evaluation_date).where(Ticket.id == ticket_id)
    row = (await db.execute(statement)).one()
    return _project(row, evaluation_instant=evaluation_instant)


# ---------------------------------------------------------------------------
# Ticket list
# ---------------------------------------------------------------------------

MAX_PER_PAGE: Final = 100
ASSIGNEE_NONE: Final = "none"
"""The literal `assignee` filter value selecting unassigned Tickets; it is
handled before User resolution and is a reserved username (docs/api-spec.md,
User Identifier Resolution)."""

_SNTL_PREFIX: Final = "sntl-"
_CVE_PREFIX: Final = "CVE-"
_DIGITS: Final = re.compile(r"[0-9]+")
_YEAR_NUMBER: Final = re.compile(r"[0-9]{4}-[0-9]+")

_TRIAGE_OPEN_STATUSES: Final = tuple(
    sorted(status.value for status in TRIAGE_OPEN_TICKET_STATUSES)
)
_ACTIVE_STATUSES: Final = tuple(
    sorted(status.value for status in ACTIVE_TICKET_STATUSES)
)

# Semantic ranks (docs/api-spec.md, Semantic Sort Fields). SQL `NULL` is
# not ranked, so it sorts last under Nullable Sort Field Ordering. `case()`
# reads a mapping as `WHEN` value pairs only when it is a `dict`, so the sort
# keys pass `dict(...)` (docs/conventions.md, Constant Mappings).
_PRIORITY_RANK: Final[frozendict[str, int]] = frozendict(
    {
        TicketPriority.P4.value: 0,
        TicketPriority.P3.value: 1,
        TicketPriority.P2.value: 2,
        TicketPriority.P1.value: 3,
    }
)
_STATUS_RANK: Final[frozendict[str, int]] = frozendict(
    {
        TicketStatus.NEW.value: 0,
        TicketStatus.ANALYSIS.value: 1,
        TicketStatus.ANALYZED.value: 2,
        TicketStatus.RESOLVED.value: 3,
        TicketStatus.IGNORED.value: 4,
        TicketStatus.DUPLICATED.value: 5,
    }
)

_LIST_ASSIGNEE = aliased(User, name="list_assignee")
_LIST_OVERRIDE_SETTER = aliased(User, name="list_override_setter")
_LIST_DUPLICATE_TARGET = aliased(Ticket, name="list_duplicate_target")
_LIST_ORIGINAL = aliased(Ticket, name="list_original")


def _sequence_prefix(term: str) -> str | None:
    """The digits searched in the SNTL identifier field, or `None` when
    the field does not apply (tickets.md, Search): an optional
    case-insensitive `SNTL-` prefix followed by one or more ASCII
    digits."""
    head = term[: len(_SNTL_PREFIX)]
    remainder = (
        term[len(_SNTL_PREFIX) :]
        if head.isascii() and head.lower() == _SNTL_PREFIX
        else term
    )
    return remainder if _DIGITS.fullmatch(remainder) else None


def _cve_prefix(term: str) -> str:
    """The CVE-ID prefix searched for `term`: a year-number term (four
    ASCII digits, a hyphen, one or more ASCII digits) is searched as if
    prefixed by `CVE-`; any other term as given (tickets.md, Search)."""
    return f"{_CVE_PREFIX}{term}" if _YEAR_NUMBER.fullmatch(term) else term


def _search_condition(term: str) -> ColumnElement[bool]:
    """The multi-field OR search condition on `Ticket` for a normalized,
    non-empty term. Every one-to-many field uses existence semantics, so
    the condition never multiplies Ticket rows. The Ticket's own title and
    the current CVE's title match as case-insensitive substrings; neither
    description is searched (tickets.md, Search)."""
    escaped = escape_like(term)
    branches: list[ColumnElement[bool]] = []
    digits = _sequence_prefix(term)
    if digits is not None:
        branches.append(cast(Ticket.sequence_id, String).like(f"{digits}%"))
    branches.append(
        exists(
            select(CVE.id).where(
                CVE.id == Ticket.cve_id,
                CVE.cve_id.ilike(
                    f"{escape_like(_cve_prefix(term))}%", escape=LIKE_ESCAPE
                ),
            )
        ).correlate(Ticket)
    )
    branches.append(
        exists(
            select(TicketPackage.id).where(
                TicketPackage.ticket_id == Ticket.id,
                TicketPackage.deleted_at.is_(None),
                TicketPackage.package_name.ilike(f"%{escaped}%", escape=LIKE_ESCAPE),
            )
        ).correlate(Ticket)
    )
    branches.append(
        exists(
            select(CVEExternalIdentifier.id).where(
                CVEExternalIdentifier.cve_id == Ticket.cve_id,
                CVEExternalIdentifier.identifier.ilike(
                    f"{escaped}%", escape=LIKE_ESCAPE
                ),
            )
        ).correlate(Ticket)
    )
    branches.append(Ticket.title.ilike(f"%{escaped}%", escape=LIKE_ESCAPE))
    branches.append(
        exists(
            select(CVE.id).where(
                CVE.id == Ticket.cve_id,
                CVE.title.ilike(f"%{escaped}%", escape=LIKE_ESCAPE),
            )
        ).correlate(Ticket)
    )
    return or_(*branches)


def _nullable_member_condition(
    expression: ColumnElement[str | None], members: Collection[StrEnum | None]
) -> ColumnElement[bool]:
    """OR over enum members of a nullable expression; a `None` member
    matches SQL `NULL` (the `unresolved` filter value). A supplied but
    empty collection matches nothing."""
    values = sorted({member.value for member in members if member is not None})
    branches: list[ColumnElement[bool]] = []
    if values:
        branches.append(expression.in_(values))
    if None in members:
        branches.append(expression.is_(None))
    return or_(*branches) if branches else false()


def _overdue_condition(
    phases: Collection[MilestonePhase],
    *,
    due: TicketDueDateExpressions,
    evaluation_date: date,
    evaluation_instant: datetime,
) -> ColumnElement[bool]:
    """The Ticket-level `overdue` filter (ticket-deadlines.md,
    Ticket-Level Overdue Filter), OR over `phases`: `triage` is past due
    for a `New` or `Analysis` Ticket; a later phase matches a Ticket that
    is not `Resolved` when at least one of its tracks has that milestone
    `overdue` (existence semantics over aliased package and track).

    A later phase reads the tracks of an active Ticket only: `Ignored`
    and `Duplicated` have no SLA and never match. The status test and
    the existence check share a `CASE`, so that PostgreSQL evaluates the
    check per remaining Ticket instead of turning it into a semi-join
    over every track."""
    instant = literal(evaluation_instant, DateTime(timezone=True))
    branches: list[ColumnElement[bool]] = []
    for phase in MilestonePhase:
        if phase not in phases:
            continue
        if phase is MilestonePhase.TRIAGE:
            branches.append(
                and_(Ticket.status.in_(_TRIAGE_OPEN_STATUSES), due.triage < instant)
            )
            continue
        package = aliased(TicketPackage)
        track = aliased(TicketPackageTrack)
        milestone = track_milestone_status_expression(
            phase,
            evaluation_date=evaluation_date,
            evaluation_instant=evaluation_instant,
            ticket=Ticket,
            package=package,
            track=track,
            due_dates=due,
        )
        has_overdue_track = exists(
            select(track.id)
            .join(package, package.id == track.ticket_package_id)
            .where(
                package.ticket_id == Ticket.id,
                milestone == MilestoneStatus.OVERDUE.value,
            )
        ).correlate(Ticket)
        branches.append(
            case(
                (Ticket.status.in_(_ACTIVE_STATUSES), has_overdue_track),
                else_=false(),
            )
        )
    return or_(*branches) if branches else false()


def _current_phase_condition(
    phases: Collection[CurrentPhase], *, current: TicketCurrentPhaseExpressions
) -> ColumnElement[bool]:
    """The `current_phase` filter (ticket-deadlines.md, Current Phase
    Filter), OR over `phases`; a `null` current phase matches no value and
    a supplied but empty collection matches nothing.

    The only statuses that can have the supplied values are tested too:
    the cheaper condition, which PostgreSQL evaluates first, so the
    current phase is evaluated only for the remaining Tickets."""
    values = sorted({phase.value for phase in phases})
    if not values:
        return false()
    statuses = sorted(
        {
            status.value
            for phase in phases
            for status in CURRENT_PHASE_TICKET_STATUSES[phase]
        }
    )
    return and_(Ticket.status.in_(statuses), current.phase.in_(values))


def _occurrence_condition(
    product: str | None, track: str | None
) -> ColumnElement[bool]:
    """The `product` and `track` filters (tickets.md, List Tickets) as one
    existence check on `Ticket`, for at least one supplied value.

    A Ticket matches through a track of an included package that is not
    itself excluded, whose `reference` equals `track` when supplied and
    which holds, when `product` is supplied, a Product occurrence that is
    not excluded and whose catalog `cpe` equals `product`. Supplying both
    therefore correlates them on the same occurrence. Both values compare
    exactly; lifecycle, eligibility, affectedness, delivery, and release
    are not inputs, and existence semantics never multiply Ticket rows."""
    statement = (
        select(TicketPackageTrack.id)
        .join(TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id)
        .where(
            TicketPackage.ticket_id == Ticket.id,
            TicketPackage.deleted_at.is_(None),
            TicketPackageTrack.deleted_at.is_(None),
        )
    )
    if track is not None:
        statement = statement.where(TicketPackageTrack.reference == track)
    if product is not None:
        statement = (
            statement.join(
                TicketPackageProduct,
                TicketPackageProduct.ticket_package_track_id == TicketPackageTrack.id,
            )
            .join(Product, Product.id == TicketPackageProduct.product_id)
            .where(TicketPackageProduct.deleted_at.is_(None), Product.cpe == product)
        )
    return exists(statement).correlate(Ticket)


def _duplicate_of_condition(sequence_id: int) -> ColumnElement[bool]:
    """The `duplicate_of_ticket_id` filter (tickets.md, List Tickets >
    Duplicate filter): the Tickets whose `duplicate_of_id` is the Ticket
    with `sequence_id`. That original is looked up without a visibility
    check, which the listed rows receive instead; an unknown sequence
    yields `NULL`, which matches nothing. Served by the unique
    `sequence_id` and the partial `ix_ticket_duplicate_of_id` indexes."""
    original = (
        select(_LIST_ORIGINAL.id)
        .where(_LIST_ORIGINAL.sequence_id == sequence_id)
        .scalar_subquery()
    )
    return Ticket.duplicate_of_id == original


def _coordinated_release_passed_condition(
    passed: bool, *, evaluation_instant: datetime
) -> ColumnElement[bool]:
    """The `coordinated_release_passed` filter (tickets.md, List Tickets >
    Embargo filters): `True` matches a confidential Ticket whose
    Coordinated Release Date is at or before `evaluation_instant`, in any
    status; `False` matches every other Ticket. A date retained on a
    non-confidential Ticket is inert and never matches `True`.

    The explicit `IS NOT NULL` keeps the predicate two-valued, so that its
    negation also matches a confidential Ticket without a date instead of
    evaluating to SQL `NULL`."""
    instant = literal(evaluation_instant, DateTime(timezone=True))
    has_passed = and_(
        Ticket.is_confidential.is_(true()),
        Ticket.coordinated_release_at.is_not(None),
        Ticket.coordinated_release_at <= instant,
    )
    return has_passed if passed else not_(has_passed)


def _user_filter_ids(identifier: str) -> Select[UUID]:
    """The `User.id` matching a UUID-or-username filter value (at most
    one), resolved inside the list statement through the user-domain
    matching rules."""
    return select(User.id).where(user_identifier_condition(identifier))


@dataclass(frozen=True, slots=True)
class _SortKey:
    """One key of the list order. A key `against_order` runs in the
    direction opposite to `sort_order`."""

    expression: ColumnElement[Any]
    against_order: bool = False


def _sort_keys(
    sort_by: TicketSortField,
    *,
    severity: ColumnElement[str | None],
    priority: ColumnElement[str | None],
    due: TicketDueDateExpressions,
    current_due: ColumnElement[datetime | None],
) -> tuple[_SortKey, ...]:
    """The sort keys for `sort_by` on `Ticket`, most significant first."""
    match sort_by:
        case TicketSortField.CREATED_AT:
            return (_SortKey(Ticket.created_at.expression),)
        case TicketSortField.UPDATED_AT:
            return (_SortKey(Ticket.updated_at.expression),)
        case TicketSortField.TICKET_ID:
            return (_SortKey(Ticket.sequence_id.expression),)
        case TicketSortField.SEVERITY:
            return (_SortKey(severity_rank_expression(severity)),)
        case TicketSortField.PRIORITY:
            return (_SortKey(case(dict(_PRIORITY_RANK), value=priority)),)
        case TicketSortField.STATUS:
            return (_SortKey(case(dict(_STATUS_RANK), value=Ticket.status)),)
        case TicketSortField.TRIAGE_DUE_AT:
            return (_SortKey(due.triage),)
        case TicketSortField.SUBMISSION_DUE_AT:
            return (_SortKey(due.submission),)
        case TicketSortField.UM_DUE_AT:
            return (_SortKey(due.um),)
        case TicketSortField.QA_DUE_AT:
            return (_SortKey(due.qa),)
        case TicketSortField.RELEASE_DUE_AT:
            return (_SortKey(due.release),)
        case TicketSortField.CURRENT_DUE_AT:
            return (_SortKey(current_due),)
        case TicketSortField.PRIORITY_THEN_CURRENT_DUE:
            # `desc` lists the most urgent first: the highest priority, then
            # the earliest current due date (ticket-deadlines.md, Current
            # Due Date).
            return (
                _SortKey(case(dict(_PRIORITY_RANK), value=priority)),
                _SortKey(current_due, against_order=True),
            )
        case TicketSortField.COORDINATED_RELEASE_AT:
            # The stored value, a retained one of a non-confidential Ticket
            # included (tickets.md, List Tickets > Embargo filters).
            return (_SortKey(Ticket.coordinated_release_at.expression),)


def _sort_label(index: int) -> str:
    """The column label of the sort key at `index` in the list CTEs."""
    return f"sort_key_{index}"


def _sort_columns(keys: Sequence[_SortKey], source: CTE) -> tuple[_SortKey, ...]:
    """`keys` as the sort-key columns that `source` materializes."""
    return tuple(
        _SortKey(source.c[_sort_label(index)], key.against_order)
        for index, key in enumerate(keys)
    )


def _ordered(
    keys: Sequence[_SortKey], ticket_id: ColumnElement[Any], sort_order: SortOrder
) -> list[ColumnElement[Any]]:
    """Each key with `NULL` last in both directions, in the direction of
    `sort_order` or, for a key against it, the opposite one; then the
    internal `Ticket.id` tie-breaker in the direction of `sort_order`."""
    ascending = sort_order is SortOrder.ASC
    ordered: list[ColumnElement[Any]] = [
        (
            key.expression.asc()
            if ascending != key.against_order
            else key.expression.desc()
        ).nulls_last()
        for key in keys
    ]
    ordered.append(ticket_id.asc() if ascending else ticket_id.desc())
    return ordered


def _summary(row: Row[*tuple[Any, ...]]) -> TicketSummaryProjection:
    """Assemble one summary from a list-statement row. Pure."""
    status = TicketStatus(row.status)
    severity = Severity(row.severity) if row.severity is not None else None
    duplicate_sequence_id: int | None = row.duplicate_sequence_id
    return TicketSummaryProjection(
        ticket_id=format_ticket_id(row.sequence_id),
        status=status,
        ignore_reason=_ignore_reason(row.ignore_reason),
        severity=severity,
        priority=_priority(row.priority),
        priority_automatic=_priority(row.priority_automatic),
        priority_override=_priority(row.priority_override),
        priority_override_by=_override_setter(row),
        priority_override_at=row.priority_override_at,
        priority_basis=_priority_basis(severity, row),
        assignee=(
            TicketUserProjection(
                id=row.assignee_id,
                username=row.assignee_username,
                full_name=row.assignee_full_name,
                active=row.assignee_active,
                bot=row.assignee_bot,
                avatar_url=row.assignee_avatar_url,
            )
            if row.assignee_id is not None
            else None
        ),
        title=row.title,
        cve=(
            CVESummaryProjection(
                cve_id=row.cve_id,
                title=row.cve_title,
                cna=cna_summary_from_row(row),
            )
            if row.cve_id is not None
            else None
        ),
        duplicate_of_ticket_id=(
            format_ticket_id(duplicate_sequence_id)
            if duplicate_sequence_id is not None
            else None
        ),
        is_confidential=row.is_confidential,
        coordinated_release_at=row.coordinated_release_at,
        due_dates=_due_dates(row),
        current_phase=TicketCurrentPhase(
            phase=(
                CurrentPhase(row.current_phase)
                if row.current_phase is not None
                else None
            ),
            milestone=(
                MilestoneStatus(row.current_phase_milestone)
                if row.current_phase_milestone is not None
                else None
            ),
        ),
        package_names=tuple(row.package_names or ()),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _due_dates(row: Row[*tuple[Any, ...]]) -> DueDates | None:
    """The row's SQL-derived Ticket-level due dates; all five are `NULL`
    together exactly when no SLA applies."""
    if row.triage_due_at is None:
        return None
    return DueDates(
        triage=row.triage_due_at,
        submission=row.submission_due_at,
        um=row.um_due_at,
        qa=row.qa_due_at,
        release=row.release_due_at,
    )


async def list_tickets(
    db: AsyncSession,
    *,
    caller: TicketCaller,
    search: str | None = None,
    status: Collection[TicketStatus] | None = None,
    ignore_reason: Collection[TicketIgnoreReason] | None = None,
    cna: Collection[UUID] | None = None,
    assignee: str | None = None,
    severity: Collection[Severity | None] | None = None,
    priority: Collection[TicketPriority | None] | None = None,
    overdue: Collection[MilestonePhase] | None = None,
    current_phase: Collection[CurrentPhase] | None = None,
    maintainer: str | None = None,
    product: str | None = None,
    track: str | None = None,
    duplicate_of_ticket_id: str | None = None,
    is_confidential: bool | None = None,
    coordinated_release_passed: bool | None = None,
    sort_by: TicketSortField = TicketSortField.CREATED_AT,
    sort_order: SortOrder = SortOrder.DESC,
    page: int = 1,
    per_page: int = 20,
) -> TicketPage:
    """List the visible Tickets matching the filters, one page at a time.

    Category B read (ticket-service.md, Ticket Query Operations >
    `list_tickets()`; tickets.md, Search, TicketSummary, List Tickets).

    Q1: `caller` is the request-resolved caller information. `search` is
    the raw multi-field search. For each repeatable filter (`status`,
    `ignore_reason`, `severity`, `priority`, `overdue`, `current_phase`),
    `None` means
    omitted (no filter) and a collection holds the valid supplied members,
    so an empty collection (every supplied value was invalid) matches
    nothing. A
    `None` member of `severity` or `priority` is the `unresolved` value
    (SQL `NULL`). `cna` holds the CNA `org_id` values that the API already
    validated, `None` when omitted (OR within the filter). `assignee` is a
    User UUID, exact username, or the literal `none`; `maintainer` a User
    UUID or exact username. `product`
    is a canonical Product CPE and `track` a track reference, each `None`
    when omitted. `duplicate_of_ticket_id` is the canonical `SNTL-{n}` of
    an original Ticket, `None` when omitted. `is_confidential` and
    `coordinated_release_passed` are the values of the embargo filters,
    each `None` when omitted. `page` is positive and `per_page` is 1-100.

    Q3: captures one UTC evaluation instant and derives the read
    `evaluation_date` from its UTC date. Then, in one SQL statement and
    therefore one PostgreSQL snapshot:
    1. selects the Tickets satisfying the canonical visibility predicate;
    2. trims `search` once and, when non-empty, matches it by the
       field-specific OR rules of tickets.md (Search) with `%`, `_`, and
       backslash literal: SNTL numeric prefix, case-insensitive CVE-ID
       prefix, included package-name substring, case-insensitive
       external-identifier prefix, and case-insensitive substring of the
       Ticket's own title and of the current CVE's title; neither
       description is searched;
    3. applies the supplied filters with AND semantics and OR within a
       repeatable filter; `assignee=none` selects unassigned Tickets
       before any User resolution; an unknown assignee or maintainer
       matches nothing; maintainer matching uses an included package;
       `product` and `track` match exact values through occurrences that
       are not effectively excluded, correlated on the same occurrence
       when both are supplied, and an unknown value matches nothing;
       `duplicate_of_ticket_id` matches the duplicates of the Ticket with
       that sequence, whatever that Ticket's visibility, and an unknown
       value matches nothing; `ignore_reason` compares the stored reason,
       so a Ticket outside `Ignored` matches no value; `cna` matches a
       Ticket whose current CVE's CNA has one of the `org_id` values, so a
       Ticket without a CVE or whose CVE has no CNA matches none, and an
       unknown value matches nothing; `is_confidential` matches the Ticket's
       confidentiality; `coordinated_release_passed=True` matches a
       confidential Ticket whose Coordinated Release Date is at or before
       the one instant, and `False` every other Ticket, a `NULL` date
       included; Ticket status is not an input of either;
    4. resolves severity once per Ticket through the canonical cascade,
       the effective priority as `COALESCE(priority_override,
       priority_auto)`, the override provenance of the page rows with the
       current profile of its setter, the automatic priority basis of the
       page rows from that severity and the CVE's KEV, SSVC, and EPSS rows
       (unique per CVE) through `classify_exploitation()`, and the five due
       dates through
       `ticket_due_date_expressions()`; filters, the sort keys, and the
       projection use these same expressions; `overdue` applies the
       Ticket-level rules at the one instant with existence semantics;
       the Ticket current phase and its milestone come from
       `ticket_current_phase_expressions()` with the same due dates and
       instant, evaluated in the filter only when `current_phase` is
       supplied, in the sort key only when it is the current due date
       (`ticket_current_due_date_expression()`), and in the projection
       for the page rows only;
    5. never multiplies a Ticket row: every one-to-many relation is an
       existence check or a correlated aggregate;
    6. projects `package_names` from directly included packages in
       ascending Unicode code-point order (unique per Ticket by
       `(ticket_id, package_name)`), the Ticket's own `title` as stored, and
       the CVE summary without its description;
    7. orders by the requested keys with `NULL` last in both directions
       (semantic ranks for status, severity, and priority; numeric
       `sequence_id` for `ticket_id`; for `priority_then_current_due`
       the priority rank in the direction of `sort_order`, then the
       current due date in the opposite one; the stored date for
       `coordinated_release_at`), then by `Ticket.id` in the direction of
       `sort_order`;
    8. counts after visibility and every filter, before page slicing.
    Creates no event, acquires no lock, and never commits or rolls back.

    Q4: returns the page items, the total, and the echoed `page` and
    `per_page`. A page beyond the last is empty with the correct total.

    Q6: raises `ValueError` before any query for `page < 1`, `per_page`
    outside 1-100, or a `duplicate_of_ticket_id` outside the canonical
    grammar and range. Database exceptions propagate unchanged.
    """
    if page < 1:
        raise ValueError("page must be at least 1")
    if not 1 <= per_page <= MAX_PER_PAGE:
        raise ValueError(f"per_page must be between 1 and {MAX_PER_PAGE}")
    duplicate_of_sequence_id: int | None = None
    if duplicate_of_ticket_id is not None:
        duplicate_of_sequence_id = parse_ticket_id(duplicate_of_ticket_id)
        if duplicate_of_sequence_id is None:
            raise ValueError(
                "duplicate_of_ticket_id must be a canonical SNTL-{n} identifier"
            )
    evaluation_instant = _utc_now()
    evaluation_date = evaluation_instant.astimezone(UTC).date()

    resolved_severity = resolved_severity_expression()
    effective_priority: ColumnElement[str | None] = func.coalesce(
        Ticket.priority_override, Ticket.priority_auto
    )
    due = ticket_due_date_expressions(severity=resolved_severity)
    current = ticket_current_phase_expressions(
        evaluation_date=evaluation_date,
        evaluation_instant=evaluation_instant,
        due_dates=due,
    )

    conditions: list[ColumnElement[bool]] = [ticket_visibility_condition(caller)]
    normalized_search = search.strip() if search is not None else ""
    if normalized_search:
        conditions.append(_search_condition(normalized_search))
    if status is not None:
        values = sorted({member.value for member in status})
        conditions.append(Ticket.status.in_(values) if values else false())
    if ignore_reason is not None:
        reasons = sorted({member.value for member in ignore_reason})
        conditions.append(Ticket.ignore_reason.in_(reasons) if reasons else false())
    if cna is not None:
        conditions.append(
            Ticket.cve_id.in_(
                select(CVE.id).where(cna_service.cna_filter_condition(CVE.cna_id, cna))
            )
        )
    if severity is not None:
        conditions.append(_nullable_member_condition(resolved_severity, severity))
    if priority is not None:
        conditions.append(_nullable_member_condition(effective_priority, priority))
    if overdue is not None:
        conditions.append(
            _overdue_condition(
                overdue,
                due=due,
                evaluation_date=evaluation_date,
                evaluation_instant=evaluation_instant,
            )
        )
    if current_phase is not None:
        conditions.append(_current_phase_condition(current_phase, current=current))
    if assignee is not None:
        conditions.append(
            Ticket.assignee_id.is_(None)
            if assignee == ASSIGNEE_NONE
            else Ticket.assignee_id.in_(_user_filter_ids(assignee))
        )
    if maintainer is not None:
        conditions.append(
            exists(
                select(TicketPackageMaintainer.id)
                .join(
                    TicketPackage,
                    TicketPackage.id == TicketPackageMaintainer.ticket_package_id,
                )
                .where(
                    TicketPackage.ticket_id == Ticket.id,
                    TicketPackage.deleted_at.is_(None),
                    TicketPackageMaintainer.user_id.in_(_user_filter_ids(maintainer)),
                )
            ).correlate(Ticket)
        )
    if product is not None or track is not None:
        conditions.append(_occurrence_condition(product, track))
    if duplicate_of_sequence_id is not None:
        conditions.append(_duplicate_of_condition(duplicate_of_sequence_id))
    if is_confidential is not None:
        conditions.append(
            Ticket.is_confidential.is_(true() if is_confidential else false())
        )
    if coordinated_release_passed is not None:
        conditions.append(
            _coordinated_release_passed_condition(
                coordinated_release_passed, evaluation_instant=evaluation_instant
            )
        )

    # Only the identity and the sort keys are materialized for every
    # candidate; the display projections (resolved severity, priority, due
    # dates, the current phase) are evaluated for the page rows alone, in
    # the same statement. A current-due-date key evaluates the current
    # phase for every candidate.
    sort_keys = _sort_keys(
        sort_by,
        severity=resolved_severity,
        priority=effective_priority,
        due=due,
        current_due=ticket_current_due_date_expression(current=current, due_dates=due),
    )
    filtered = (
        select(
            Ticket.id.label("id"),
            *(
                key.expression.label(_sort_label(index))
                for index, key in enumerate(sort_keys)
            ),
        )
        .where(*conditions)
        .cte("filtered")
    )
    total = select(func.count().label("total")).select_from(filtered).cte("total")
    page_rows = (
        select(filtered)
        .order_by(
            *_ordered(_sort_columns(sort_keys, filtered), filtered.c.id, sort_order)
        )
        .limit(per_page)
        .offset((page - 1) * per_page)
        .cte("page")
    )
    package_names = (
        select(
            func.array_agg(
                aggregate_order_by(
                    TicketPackage.package_name,
                    TicketPackage.package_name.collate(_CODE_POINT_COLLATION),
                )
            )
        )
        .where(
            TicketPackage.ticket_id == Ticket.id,
            TicketPackage.deleted_at.is_(None),
        )
        .scalar_subquery()
    )
    statement = join_cve_evidence(
        select(
            total.c.total,
            Ticket.id.label("ticket_pk"),
            Ticket.sequence_id,
            Ticket.status,
            Ticket.ignore_reason,
            Ticket.title,
            resolved_severity.label("severity"),
            effective_priority.label("priority"),
            Ticket.priority_auto.label("priority_automatic"),
            Ticket.priority_override.label("priority_override"),
            *_override_provenance_columns(_LIST_OVERRIDE_SETTER),
            *cve_priority_evidence_columns(),
            Ticket.is_confidential,
            Ticket.coordinated_release_at,
            Ticket.created_at,
            Ticket.updated_at,
            due.triage.label("triage_due_at"),
            due.submission.label("submission_due_at"),
            due.um.label("um_due_at"),
            due.qa.label("qa_due_at"),
            due.release.label("release_due_at"),
            current.phase.label("current_phase"),
            current.milestone.label("current_phase_milestone"),
            _LIST_ASSIGNEE.id.label("assignee_id"),
            _LIST_ASSIGNEE.username.label("assignee_username"),
            _LIST_ASSIGNEE.full_name.label("assignee_full_name"),
            _LIST_ASSIGNEE.active.label("assignee_active"),
            _LIST_ASSIGNEE.bot.label("assignee_bot"),
            _LIST_ASSIGNEE.avatar_url.label("assignee_avatar_url"),
            _LIST_DUPLICATE_TARGET.sequence_id.label("duplicate_sequence_id"),
            CVE.cve_id.label("cve_id"),
            CVE.title.label("cve_title"),
            *cna_summary_columns(),
            package_names.label("package_names"),
        )
        .select_from(total)
        .outerjoin(page_rows, true())
        .outerjoin(Ticket, Ticket.id == page_rows.c.id)
        .outerjoin(_LIST_ASSIGNEE, _LIST_ASSIGNEE.id == Ticket.assignee_id)
        .outerjoin(
            _LIST_OVERRIDE_SETTER,
            _LIST_OVERRIDE_SETTER.id == Ticket.priority_override_by_id,
        )
        .outerjoin(
            _LIST_DUPLICATE_TARGET,
            _LIST_DUPLICATE_TARGET.id == Ticket.duplicate_of_id,
        )
        .outerjoin(CVE, CVE.id == Ticket.cve_id)
    ).order_by(
        *_ordered(_sort_columns(sort_keys, page_rows), page_rows.c.id, sort_order)
    )
    rows = (await db.execute(statement)).all()
    return TicketPage(
        items=tuple(_summary(row) for row in rows if row.ticket_pk is not None),
        total=rows[0].total,
        page=page,
        per_page=per_page,
    )


async def list_ticket_assignees(
    db: AsyncSession,
    *,
    caller: TicketCaller,
    search: str | None = None,
    page: int = 1,
    per_page: int = 20,
) -> TicketAssigneePage:
    """List the users who are the assignee of a visible Ticket.

    Category B read (ticket-service.md, Ticket Query Operations >
    `list_ticket_assignees()`; tickets.md, List Ticket Assignees).

    Q1: `caller` is the request-resolved caller information; `search` the
    raw directory search term, `None` when omitted; `page` is positive and
    `per_page` is 1-100.

    Q3: in one SQL statement, and therefore one PostgreSQL snapshot:
    1. selects each `User` that is the `assignee_id` of at least one
       Ticket satisfying the canonical visibility predicate, whatever its
       status, through an existence test (served by
       `ix_ticket_assignee_id`), so each user appears once and an
       unassigned Ticket adds nothing;
    2. applies `user_service.user_search_condition()` unchanged when
       `search` is non-empty, as `list_users()` does;
    3. counts after visibility and the search, before page slicing;
    4. orders by `username` in code-point order (`id` breaks no real tie,
       since usernames are unique, but keeps the order total) and returns
       the requested page with the current User reference of each user.
    A page beyond the last is empty with the correct total. Creates no
    event, acquires no lock, and never commits or rolls back.

    Q6: raises `ValueError` before any query for `page < 1` or `per_page`
    outside 1-100. Database exceptions propagate unchanged.
    """
    if page < 1:
        raise ValueError("page must be at least 1")
    if not 1 <= per_page <= MAX_PER_PAGE:
        raise ValueError(f"per_page must be between 1 and {MAX_PER_PAGE}")

    conditions: list[ColumnElement[bool]] = [
        exists(
            select(Ticket.id).where(
                Ticket.assignee_id == User.id,
                ticket_visibility_condition(caller),
            )
        ).correlate(User)
    ]
    if search:
        conditions.append(user_search_condition(search))

    candidates = (
        select(User.id.label("id"), User.username.label("username"))
        .where(*conditions)
        .cte("candidates")
    )
    total = select(func.count().label("total")).select_from(candidates).cte("total")
    order = (candidates.c.username.collate(_CODE_POINT_COLLATION), candidates.c.id)
    page_rows = (
        select(candidates)
        .order_by(*order)
        .limit(per_page)
        .offset((page - 1) * per_page)
        .cte("page")
    )
    statement = (
        select(
            total.c.total,
            User.id,
            User.username,
            User.full_name,
            User.active,
            User.bot,
            User.avatar_url,
        )
        .select_from(total)
        .outerjoin(page_rows, true())
        .outerjoin(User, User.id == page_rows.c.id)
        .order_by(page_rows.c.username.collate(_CODE_POINT_COLLATION), page_rows.c.id)
    )
    rows = (await db.execute(statement)).all()
    return TicketAssigneePage(
        items=tuple(
            TicketUserProjection(
                id=row.id,
                username=row.username,
                full_name=row.full_name,
                active=row.active,
                bot=row.bot,
                avatar_url=row.avatar_url,
            )
            for row in rows
            if row.id is not None
        ),
        total=rows[0].total,
        page=page,
        per_page=per_page,
    )


# ---------------------------------------------------------------------------
# Service exceptions (ticket-service.md, Service Exceptions)
# ---------------------------------------------------------------------------


class TicketServiceError(ServiceError):
    """Base of the module-owned `ticket_service` exceptions. Shared
    exceptions (`TicketNotFoundError`, `SeverityDerivedError`, ...) inherit
    from `ServiceError` directly and are caught explicitly."""


class TicketCVEConflictError(TicketServiceError):
    """The requested CVE is already associated with another Ticket.

    Carries the conflicting Ticket's canonical `SNTL-{n}` identity, which
    the API returns as `existing_ticket_id` even when that Ticket is
    otherwise inaccessible (tickets.md, Identifier Disclosure Boundary).
    Maps to `409 TICKET_CVE_CONFLICT`. The message is static.
    """

    def __init__(self, existing_ticket_id: str) -> None:
        self.existing_ticket_id = existing_ticket_id
        super().__init__("CVE is already associated with another Ticket.")


class TicketCVEAlreadySetError(TicketServiceError):
    """The Ticket already has a CVE associated. Maps to
    `400 TICKET_CVE_ALREADY_SET`. The message is static."""

    def __init__(self) -> None:
        super().__init__("Ticket already has a CVE associated.")


class TicketCVENotRejectedError(TicketServiceError):
    """The ignore reason `cve_rejected` is requested for a Ticket without
    a CVE or whose CVE is not `REJECTED` (tickets.md, Ignore Reason). Maps
    to `409 TICKET_CVE_NOT_REJECTED`. The message is static."""

    def __init__(self) -> None:
        super().__init__("The Ticket has no rejected CVE.")


class AssigneeNotEligibleError(TicketServiceError):
    """The active assignment target is not eligible to be the assignee of
    the Ticket (rbac.md, Business Rule 10): a bot account, without
    `triage_ticket`, or without effective scope `all` for a confidential
    Ticket. Maps to `400 TICKET_ASSIGNEE_NOT_ELIGIBLE`.

    Carries the first failing `condition`, never `INACTIVE` (which raises
    `AssigneeInactiveError`), from which the API selects a
    condition-specific `detail`. The message is static per condition and
    never echoes request input."""

    _MESSAGES: Final = {
        AssigneeIneligibility.BOT: "Assignee is a bot account.",
        AssigneeIneligibility.NO_TRIAGE_TICKET: (
            "Assignee lacks the triage_ticket capability."
        ),
        AssigneeIneligibility.CONFIDENTIAL: (
            "Assignee cannot be assigned a confidential Ticket."
        ),
    }

    def __init__(self, condition: AssigneeIneligibility) -> None:
        if condition is AssigneeIneligibility.INACTIVE:
            raise ValueError("an inactive target raises AssigneeInactiveError.")
        self.condition = condition
        super().__init__(self._MESSAGES[condition])


class AssigneeInactiveError(TicketServiceError):
    """The assignment target is inactive. Maps to
    `409 TICKET_ASSIGNEE_INACTIVE`. The message is static."""

    def __init__(self) -> None:
        super().__init__("Assignee is inactive.")


class AssigneeNotCallerError(TicketServiceError):
    """Self-unassignment is requested while another user is the assignee.
    Maps to `409 TICKET_ASSIGNEE_NOT_CALLER`. The message is static."""

    def __init__(self) -> None:
        super().__init__("Only the current assignee can unassign themselves.")


class AssigneeChangedError(TicketServiceError):
    """An assignment or self-unassignment that would change the assignee
    expects an assignee other than the current one. Maps to
    `409 TICKET_ASSIGNEE_CHANGED`. The message is static."""

    def __init__(self) -> None:
        super().__init__("The assignee of the Ticket has changed.")


class SelfDuplicateError(TicketServiceError):
    """A Ticket cannot be marked as a duplicate of itself. Maps to
    `400 TICKET_SELF_DUPLICATE`. The message is static."""

    def __init__(self) -> None:
        super().__init__("Ticket cannot be marked as a duplicate of itself.")


class DuplicateTargetIsDuplicatedError(TicketServiceError):
    """The duplicate target is itself `Duplicated`. Maps to
    `409 TICKET_DUPLICATE_TARGET_DUPLICATED`. The message is static."""

    def __init__(self) -> None:
        super().__init__("Duplicate target is itself a duplicate.")


class DuplicateConcurrentModificationError(TicketServiceError):
    """A Ticket pointing to the source is locked by a concurrent
    operation, so the `NOWAIT` dependent lock failed. Maps to
    `409 TICKET_DUPLICATE_CONCURRENT_MODIFICATION`. The message is
    static."""

    def __init__(self) -> None:
        super().__init__("A duplicate dependent is being modified concurrently.")


class TicketNotConfidentialError(TicketServiceError):
    """The operation requires a confidential Ticket, but the locked-current
    Ticket is not confidential (for the Coordinated Release Date: neither
    confidential nor carrying a CRD). Maps to `409 TICKET_NOT_CONFIDENTIAL`.
    The message is static."""

    def __init__(self) -> None:
        super().__init__("Operation requires a confidential Ticket.")


class CoordinatedReleaseBeforeCreationError(TicketServiceError):
    """The requested Coordinated Release Date is before the Ticket's
    creation instant (`created_at`). Maps to
    `422 TICKET_COORDINATED_RELEASE_BEFORE_CREATION`. The message is
    static."""

    def __init__(self) -> None:
        super().__init__(
            "The Coordinated Release Date must not be before the Ticket's creation."
        )


async def _ensure_cve_unassociated(db: AsyncSession, cve: CVE) -> None:
    """Read the association of the locked `cve` and reject an existing one.

    Runs under the CVE `FOR NO KEY UPDATE` lock and before any write, so
    it observes an association committed by a creator or associator this
    transaction waited for (cve-service.md, CVE Upsert Serialization >
    Ticket creation winner). Raises `TicketCVEConflictError` carrying the
    conflicting Ticket's `SNTL-{n}`, even when that Ticket is
    inaccessible. The `Ticket.cve_id` UNIQUE constraint stays a backstop:
    its violation is never translated.
    """
    existing_sequence = (
        await db.execute(select(Ticket.sequence_id).where(Ticket.cve_id == cve.id))
    ).scalar_one_or_none()
    if existing_sequence is not None:
        raise TicketCVEConflictError(format_ticket_id(existing_sequence))


# ---------------------------------------------------------------------------
# Ticket creation (ticket-service.md, `create_ticket`)
# ---------------------------------------------------------------------------


class TicketCreationSource(StrEnum):
    """Origin of a Ticket creation (service-layer only; not persisted)."""

    MANUAL = "manual"
    CVE_INGESTION = "cve_ingestion"


def _format_utc_instant(value: datetime) -> str:
    """Render an aware instant as UTC ISO 8601 with a `Z` suffix, the
    `coordinated_release_changed` value format (ticket-audit-log.md,
    Event Type Contract). Sub-second precision is kept when present."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


TICKET_TITLE_MAX_LENGTH: Final = 256
"""The longest Ticket title in characters (tickets.md, Title and
Description; `Ticket.title` is `VARCHAR(256)`)."""
TICKET_DESCRIPTION_MAX_LENGTH: Final = 4096
"""The longest Ticket description in characters (`VARCHAR(4096)`)."""


def _validate_ticket_text(value: str | None, *, field: str, max_length: int) -> None:
    """Reject an invalid non-null Ticket title or description (tickets.md,
    Title and Description): it must be a string of 1 through `max_length`
    characters that is not whitespace-only (`str.strip()` empty). The value
    is never trimmed. Raises `ValueError` whose message never contains the
    submitted text; `None` is valid. Pure."""
    if value is None:
        return
    if not isinstance(value, str):
        raise ValueError(f"Ticket {field} must be a string or None.")
    if not 1 <= len(value) <= max_length:
        raise ValueError(
            f"Ticket {field} must be between 1 and {max_length} characters."
        )
    if not value.strip():
        raise ValueError(f"Ticket {field} must not be whitespace-only.")


def _creation_comment(
    source: TicketCreationSource, ingestion_source: CVESourceType | None
) -> str:
    """The exact canonical `ticket_created.comment` (ticket-audit-log.md,
    Canonical Automatic Comment Vocabulary)."""
    if ingestion_source is None:
        return MANUAL_TICKET_CREATED_COMMENT
    return f"CVE ingested from {CVE_SOURCE_AUDIT_LABELS[ingestion_source]}"


def _validate_creation_input(
    *,
    acting_user_id: UUID | None,
    cve_id: str | None,
    title: str | None,
    description: str | None,
    severity_manual: Severity | None,
    is_confidential: bool,
    coordinated_release_at: datetime | None,
    source: TicketCreationSource,
    ingestion_source: CVESourceType | None,
) -> None:
    """Input-only guards of `create_ticket()`; no database access."""
    manual = source is TicketCreationSource.MANUAL
    if manual == (ingestion_source is not None):
        raise ValueError("ingestion_source is required exactly for cve_ingestion.")
    if manual == (acting_user_id is None):
        raise ValueError(
            "manual creation requires an acting user; cve_ingestion is a system action."
        )
    if not manual and (title is not None or description is not None):
        raise ValueError("title and description require a manual creation.")
    _validate_ticket_text(title, field="title", max_length=TICKET_TITLE_MAX_LENGTH)
    _validate_ticket_text(
        description, field="description", max_length=TICKET_DESCRIPTION_MAX_LENGTH
    )
    if coordinated_release_at is not None:
        if not is_confidential or not manual:
            raise ValueError(
                "coordinated_release_at requires a confidential manual creation."
            )
        if coordinated_release_at.tzinfo is None:
            raise ValueError("coordinated_release_at must be timezone-aware.")
    if not manual and (cve_id is None or is_confidential):
        raise ValueError(
            "cve_ingestion creates a non-confidential Ticket with its CVE set."
        )
    if cve_id is not None and severity_manual is not None:
        raise SeverityDerivedError()
    if cve_id is not None and not is_valid_cve_id(cve_id):
        raise cve_service.CVEIdFormatError()


async def create_ticket(
    db: AsyncSession,
    *,
    acting_user_id: UUID | None,
    cve_id: str | None = None,
    title: str | None = None,
    description: str | None = None,
    severity_manual: Severity | None = None,
    is_confidential: bool = False,
    coordinated_release_at: datetime | None = None,
    source: TicketCreationSource,
    ingestion_source: CVESourceType | None = None,
) -> Ticket:
    """Create a Ticket, optionally associated with a CVE.

    Category A lifecycle operation (ticket-service.md, `create_ticket`;
    tickets.md, Ticket Creation, CVE Resolution Behavior).

    Q1: `source = MANUAL` requires the authenticated `acting_user_id` and
    forbids `ingestion_source`; `source = CVE_INGESTION` is the system
    path (`acting_user_id = None`, `ingestion_source` set, `cve_id` set,
    not confidential). `cve_id` is a pre-validated CVE-ID string.
    `title` and `description` are the Ticket's own text (tickets.md,
    Title and Description), permitted only for a manual creation, with or
    without a CVE, and stored as received. `severity_manual` is only for
    CVE-less Tickets.
    `coordinated_release_at` is an aware instant, permitted only for a
    confidential manual creation. The API has already enforced
    `manage_confidentiality` for a supplied `is_confidential`.

    Q2: the caller owns the transaction. Locks, in order: the manual
    acting User `FOR SHARE` (`stabilize_acting_user()`), then the CVE
    `FOR NO KEY UPDATE` through the lock-aware `ensure_cve_exists()`. A
    system creation has no User root. The new Ticket is transaction-owned.

    Q3: (1) manual: stabilizes the creator and reads from the locked row
    whether it is eligible to be the assignee of the new Ticket (rbac.md,
    Business Rule 10), with the requested `is_confidential` as the
    Ticket's confidentiality. (2) With a CVE: resolves it (a placeholder
    is created if absent) under the CVE lock, then reads the existing
    association under that lock, before any INSERT. (3)-(4) Inserts the
    Ticket with its initial fields: `Analysis` assigned to an eligible
    creator, otherwise `New` unassigned, with its `title` and
    `description`. (5)-(11) Creates, in order, `ticket_created` (exact
    canonical comment), optional `assignment`, optional `title_changed`
    (`NULL -> title`), optional `description_changed`
    (`NULL -> description`), optional `severity_changed`
    (`NULL -> label`), optional `coordinated_release_changed`
    (`NULL -> UTC ISO 8601`), and optional `cve_associated`, attributed to
    the creating user (system for ingestion); every comment but the first
    is `NULL`. (12) Manual only: `refresh_priority_auto()`, whose optional
    system `priority_changed` follows every creation event; ingestion
    leaves the refresh to its caller. (13) Manual creation with a CVE
    only, last: prepares the
    all-source freshness refresh through
    `cve_service.prepare_freshness_refresh()` under the held locks, which
    registers its database-free publication as a post-commit effect or
    logs the no-eligible-source outcome and registers nothing; ingestion
    creation skips it. Never reconciles, assigns through
    `auto_assign_actor()`, registers convergence, or commits. A
    locked-current `REJECTED` CVE changes nothing (no automatic `CVE
    rejected` status).

    Q4: returns the new, flushed Ticket; its server-generated columns
    (`sequence_id`, timestamps) are not loaded.

    Q6: before any database access, raises `ValueError` for a
    source/actor/`ingestion_source` mismatch, a title or description
    with the ingestion source, a title that is not 1-256 or a description
    that is not 1-4096 characters or either whitespace-only (the message
    never contains the text), a CRD without confidential
    manual creation or without a timezone, and an ingestion creation
    without a CVE or marked confidential; `SeverityDerivedError` when both
    `cve_id` and `severity_manual` are given; `CVEIdFormatError` (from
    `cve_service`) for a malformed `cve_id`, which the lock-aware
    `ensure_cve_exists()` would also reject. Then, before any lock,
    raises `CoordinatedReleaseBeforeCreationError` when the CRD is before
    the transaction's `now()`, the `created_at` the INSERT receives.
    Raises `TicketCVEConflictError` with the conflicting Ticket's `SNTL-{n}`
    (even an inaccessible one) when the CVE is already associated. A
    `Ticket.cve_id` unique violation is an invariant failure and escapes
    untranslated; the caller rolls back without further queries. Audit,
    database, flush, freshness-preparation (`FetcherConfigMissingError`),
    and registration exceptions propagate and roll back the caller's
    transaction. After commit, freshness publication failure is best effort
    and logged by the registered effect.
    """
    _validate_creation_input(
        acting_user_id=acting_user_id,
        cve_id=cve_id,
        title=title,
        description=description,
        severity_manual=severity_manual,
        is_confidential=is_confidential,
        coordinated_release_at=coordinated_release_at,
        source=source,
        ingestion_source=ingestion_source,
    )
    if coordinated_release_at is not None:
        # `created_at` is the transaction's `now()` (its server default),
        # so the check and the Ticket CHECK compare the same instant.
        creation_instant = (await db.execute(select(func.now()))).scalar_one()
        if coordinated_release_at < creation_instant:
            raise CoordinatedReleaseBeforeCreationError()

    acting_user: User | None = None
    if acting_user_id is not None:
        acting_user = await stabilize_acting_user(db, acting_user_id)

    cve: CVE | None = None
    if cve_id is not None:
        cve = await cve_service.ensure_cve_exists(db, cve_id, lock=True)
        await _ensure_cve_unassociated(db, cve)

    assignee = (
        acting_user
        if acting_user is not None
        and stabilized_ineligibility(acting_user, is_confidential=is_confidential)
        is None
        else None
    )
    ticket = Ticket(
        cve_id=cve.id if cve is not None else None,
        title=title,
        description=description,
        severity_manual=severity_manual.value if severity_manual is not None else None,
        is_confidential=is_confidential,
        coordinated_release_at=coordinated_release_at,
        status=(
            TicketStatus.ANALYSIS if assignee is not None else TicketStatus.NEW
        ).value,
        assignee_id=assignee.id if assignee is not None else None,
    )
    db.add(ticket)
    await db.flush()

    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.TICKET_CREATED,
        user_id=acting_user_id,
        comment=_creation_comment(source, ingestion_source),
    )
    if assignee is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.ASSIGNMENT,
            user_id=assignee.id,
            new_value=assignee.username,
        )
    if title is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.TITLE_CHANGED,
            user_id=acting_user_id,
            new_value=title,
        )
    if description is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.DESCRIPTION_CHANGED,
            user_id=acting_user_id,
            new_value=description,
        )
    if severity_manual is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.SEVERITY_CHANGED,
            user_id=acting_user_id,
            new_value=severity_manual.value,
        )
    if coordinated_release_at is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.COORDINATED_RELEASE_CHANGED,
            user_id=acting_user_id,
            new_value=_format_utc_instant(coordinated_release_at),
        )
    if cve is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.CVE_ASSOCIATED,
            user_id=acting_user_id,
            new_value=cve.cve_id,
        )
    if source is TicketCreationSource.MANUAL:
        await refresh_priority_auto(db, ticket=ticket)
        if cve is not None:
            await cve_service.prepare_freshness_refresh(
                db,
                cve_id=cve.cve_id,
                trigger=cve_service.OnDemandFetchTrigger.TICKET_CREATE,
            )
    return ticket


# ---------------------------------------------------------------------------
# CVE association (ticket-service.md, `associate_cve`)
# ---------------------------------------------------------------------------


async def associate_cve(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    cve_id: str,
    acting_user_id: UUID,
    caller: TicketCaller,
    evaluation_date: date | None = None,
) -> Ticket:
    """Associate a CVE with a Ticket that has none.

    Category A lifecycle operation (ticket-service.md, `associate_cve`;
    tickets.md, Associating a CVE Later, CVE Resolution Behavior).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `cve_id` is the CVE-ID string the
    caller pre-validated. `acting_user_id` is the authenticated acting
    user; `caller` is the request-resolved caller information whose
    `user_id` must identify `acting_user_id`. `evaluation_date` is the
    workflow's UTC date, shared with any `TicketDetail` response; one UTC
    date is captured at entry when omitted.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks, in the global order: the acting User `FOR SHARE`
    (`stabilize_acting_user()`), the CVE `FOR NO KEY UPDATE` through the
    lock-aware `ensure_cve_exists()` (an existing CVE is locked by its
    resolution query; a placeholder is the locked root), then the Ticket
    `FOR UPDATE`. The CVE lock is retained. No Ticket lock is taken
    before the CVE lock, and no external, Redis, or Celery I/O occurs.

    Q3: (5) revalidates accessibility from the locked-current Ticket
    (`TicketNotFoundError` even though the CVE was locked first); (6)
    `ensure_ticket_operable()`; (7) rejects a Ticket that already has a
    CVE, then reads the CVE's association under its lock and rejects an
    existing one; (8) `auto_assign_actor()` with the stabilized User; (9)
    captures `severity_manual`; (10) sets `cve_id` and clears
    `severity_manual` in one UPDATE; (11) creates `cve_associated`
    attributed to the acting user; (12) `recalculate_cvss_chain()` in
    association mode with the captured severity and the one date, which
    confirms CVE-owned severity, emits the optional system handover
    `severity_changed`, recalculates every automatic Product with
    `reason = cvss`, and refreshes the automatic priority; (13) exactly
    one `reconcile_ticket_status()` with the same date and no second
    assignment; (14) last, prepares the all-source freshness refresh
    through `cve_service.prepare_freshness_refresh()` under the held locks,
    which registers its database-free publication as a post-commit effect
    or logs the no-eligible-source outcome and registers nothing. A
    locked-current `REJECTED` CVE changes nothing extra (no automatic `CVE
    rejected` status).

    Q4: returns the locked Ticket in its post-mutation state.

    Q6: before any database operation, raises `ValueError` when `caller`
    does not identify `acting_user_id`, and `CVEIdFormatError` for a
    malformed `cve_id`. Raises `TicketNotFoundError` for a missing or
    inaccessible Ticket, before any other Ticket decision;
    `TicketNotMutableError` for `Ignored` or `Duplicated`;
    `TicketCVEAlreadySetError`; `TicketCVEConflictError` with the
    conflicting Ticket's `SNTL-{n}` (even an inaccessible one). Settings,
    database, eligibility, audit, flush, reconciliation,
    freshness-preparation (`FetcherConfigMissingError`), and registration
    exceptions propagate and roll back the caller's transaction, including
    a placeholder CVE this call inserted. A `Ticket.cve_id` unique
    violation is an invariant failure and escapes untranslated. After
    commit, freshness publication failure is best effort and logged by the
    registered effect.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")
    if not is_valid_cve_id(cve_id):
        raise cve_service.CVEIdFormatError()
    if evaluation_date is None:
        evaluation_date = _utc_now().astimezone(UTC).date()

    acting_user = await stabilize_acting_user(db, acting_user_id)
    cve = await cve_service.ensure_cve_exists(db, cve_id, lock=True)
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    ensure_ticket_operable(ticket)
    if ticket.cve_id is not None:
        raise TicketCVEAlreadySetError()
    await _ensure_cve_unassociated(db, cve)

    await auto_assign_actor(ticket, acting_user, db)
    previous_severity = (
        Severity(ticket.severity_manual) if ticket.severity_manual is not None else None
    )
    ticket.cve_id = cve.id
    ticket.severity_manual = None
    await db.flush()

    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.CVE_ASSOCIATED,
        user_id=acting_user_id,
        new_value=cve.cve_id,
    )
    await recalculate_cvss_chain(
        db,
        cve_id=cve.id,
        mode=CVSSChainMode.ASSOCIATION,
        association_previous_severity=previous_severity,
        evaluation_date=evaluation_date,
    )
    await reconcile_ticket_status(ticket, db, evaluation_date=evaluation_date)
    await cve_service.prepare_freshness_refresh(
        db,
        cve_id=cve.cve_id,
        trigger=cve_service.OnDemandFetchTrigger.CVE_ASSOCIATE,
    )
    return ticket


# ---------------------------------------------------------------------------
# Explicit assignment (ticket-service.md, `assign_ticket`)
# ---------------------------------------------------------------------------


class _TargetLockPurpose(StrEnum):
    """Why a target User is locked, which fixes the lock mode and loads.

    - `ASSIGNMENT` (`assign_ticket()`): `FOR SHARE`, with the role origins
      loaded under the lock for the user's side of the assignment
      eligibility decision (ticket-service.md, Concurrency control;
      `docs/conventions.md`, Cross-Domain Root Lock Order).
    - `ACCESS_GRANT` (`grant_access()`, `revoke_access()`): `FOR NO KEY
      UPDATE`, stabilizing the target's ID, username, and active state
      against deactivation, reactivation, and rename without conflicting
      with foreign-key `FOR KEY SHARE` validation (ticket-service.md,
      `grant_access` step 1). No roles are loaded: grants never evaluate
      them.
    """

    ASSIGNMENT = "assignment"
    ACCESS_GRANT = "access_grant"


async def _lock_target_user(
    db: AsyncSession, identifier: str, *, purpose: _TargetLockPurpose
) -> User | None:
    """Resolve and lock a target User before the Ticket, preserving absence.

    The lock-aware, deferred-error form of the user-domain matching
    boundary (ticket-service.md, Concurrency control; user-service.md,
    `resolve_user_identifier()`): one statement selects the User matched
    by `user_identifier_condition(identifier)` with the lock mode of
    `purpose`, refreshing any identity-map copy. Called before the Ticket
    lock (`docs/conventions.md`, Cross-Domain Root Lock Order), so the
    locked state stays stable until the transaction ends.

    Returns the locked User, or `None` when no User matches; it never
    raises for absence, so the caller reports it only after its
    locked-current Ticket checks.
    """
    statement = (
        select(User)
        .where(user_identifier_condition(identifier))
        .execution_options(populate_existing=True)
    )
    if purpose is _TargetLockPurpose.ASSIGNMENT:
        statement = statement.options(selectinload(User.roles)).with_for_update(
            read=True
        )
    else:
        statement = statement.with_for_update(key_share=True)
    return (await db.execute(statement)).scalar_one_or_none()


async def assign_ticket(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    assignee: str,
    acting_user_id: UUID,
    caller: TicketCaller,
    expected_assignee_id: UUID | MISSING | None = MISSING,
    evaluation_date: date | None = None,
) -> Ticket:
    """Assign or reassign a Ticket to a user eligible to be its assignee.

    Category A lifecycle operation (ticket-service.md, `assign_ticket`;
    tickets.md, Reassignment, Assign Ticket; rbac.md, Business Rule 10).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `assignee` is the target User's
    raw UUID-or-username identifier. `acting_user_id` is the
    authenticated acting user; `caller` is the request-resolved caller
    information whose `user_id` must identify `acting_user_id`.
    `expected_assignee_id` is the assignee that the caller expects to
    replace (tickets.md, Reassignment, Expected assignee): `MISSING`
    applies no check, `None` expects no assignee, and a UUID expects that
    User; it is compared, never resolved or locked. `evaluation_date` is
    the workflow's UTC date, shared with any `TicketDetail` response; one
    UTC date is captured at entry when omitted.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks, in order: the target User `FOR SHARE` (absence preserved), then
    the Ticket `FOR UPDATE`. The acting User is not locked: this operation
    never auto-assigns the actor.

    Q3: (1) resolves and locks the target; (2)-(3) locks the Ticket and
    revalidates accessibility from locked-current state; (4)
    `ensure_ticket_operable()`; (5) reports the deferred target result
    from the locked row and the locked-current confidentiality: absent,
    then inactive, then not eligible (a bot account, without
    `triage_ticket`, or without effective scope `all` for a confidential
    Ticket); (6) an unchanged assignee is a no-op with no write, event, or
    reconciliation, whatever the expectation; (7) a supplied expectation
    that differs from the locked-current assignee raises
    `AssigneeChangedError` with no effect; (8)-(9) sets the assignee and
    creates one `assignment` event attributed to the acting user
    (`old_value` the previous assignee's username from one unlocked
    observation or `NULL`, `new_value` the target's username); (10) a
    `New` Ticket moves to `Analysis` with the explicit system
    `status_change`; (11) exactly one `reconcile_ticket_status()` with the
    one date, which may promote further. Never calls
    `auto_assign_actor()`, reads audit history, or commits.

    Q4: returns the locked Ticket in its post-mutation state.

    Q5: re-invocation with the same target is the step-6 no-op, so a
    retry of an applied request succeeds whatever its expectation.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` for
    a missing or inaccessible Ticket before any target result;
    `TicketNotMutableError` for `Ignored` or `Duplicated`;
    `UserNotFoundError`, `AssigneeInactiveError`, then
    `AssigneeNotEligibleError` carrying the first failing condition; then
    `AssigneeChangedError`. Audit, database, flush, and reconciliation
    exceptions propagate and roll back the caller's transaction.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")
    if evaluation_date is None:
        evaluation_date = _utc_now().astimezone(UTC).date()

    target = await _lock_target_user(
        db, assignee, purpose=_TargetLockPurpose.ASSIGNMENT
    )
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    ensure_ticket_operable(ticket)
    if target is None:
        raise UserNotFoundError()
    condition = stabilized_ineligibility(target, is_confidential=ticket.is_confidential)
    if condition is AssigneeIneligibility.INACTIVE:
        raise AssigneeInactiveError()
    if condition is not None:
        raise AssigneeNotEligibleError(condition)
    if ticket.assignee_id == target.id:
        return ticket
    if (
        expected_assignee_id is not MISSING
        and expected_assignee_id != ticket.assignee_id
    ):
        raise AssigneeChangedError()

    previous_username: str | None = None
    if ticket.assignee_id is not None:
        previous_username = (
            await db.execute(select(User.username).where(User.id == ticket.assignee_id))
        ).scalar_one()
    ticket.assignee_id = target.id
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.ASSIGNMENT,
        user_id=acting_user_id,
        old_value=previous_username,
        new_value=target.username,
    )
    if ticket.status == TicketStatus.NEW:
        ticket.status = TicketStatus.ANALYSIS.value
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.STATUS_CHANGE,
            user_id=None,
            old_value=TicketStatus.NEW.value,
            new_value=TicketStatus.ANALYSIS.value,
        )
    await reconcile_ticket_status(ticket, db, evaluation_date=evaluation_date)
    return ticket


# ---------------------------------------------------------------------------
# Self-unassignment (ticket-service.md, `unassign_ticket`)
# ---------------------------------------------------------------------------


async def unassign_ticket(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    acting_user_id: UUID,
    caller: TicketCaller,
    expected_assignee_id: UUID | MISSING | None = MISSING,
) -> Ticket:
    """Clear the acting user's own assignment of a Ticket.

    Category A consumer mutation (ticket-service.md, `unassign_ticket`;
    tickets.md, Self-Unassignment, Assign Ticket).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `acting_user_id` is the
    authenticated caller; `caller` is the request-resolved caller
    information whose `user_id` must identify `acting_user_id`.
    `expected_assignee_id` has the meaning that it has for
    `assign_ticket()`.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks only the Ticket `FOR UPDATE`: no User becomes the assignee, so
    no User root is taken (`docs/conventions.md`, Cross-Domain Root Lock
    Order).

    Q3: (1)-(2) locks the Ticket and revalidates accessibility from
    locked-current state; (3) `ensure_ticket_operable()`; (4) a Ticket
    without an assignee is a no-op with no write or event, whatever the
    expectation; (5) another assignee raises `AssigneeNotCallerError`;
    (6) a supplied expectation other than the caller, the locked-current
    assignee, raises `AssigneeChangedError` with no effect; (7) observes
    the caller's username with one unlocked read under the Ticket lock,
    as the event-time snapshot; (8)-(9) clears the assignee and creates
    one `assignment` event attributed to the caller (`old_value` that
    username, `new_value` `NULL`). Never changes the status, calls
    `reconcile_ticket_status()` or `auto_assign_actor()`, registers a
    convergence effect, reads audit history, or commits.

    Q4: returns the locked Ticket in its post-mutation state.

    Q5: re-invocation is the step-4 no-op.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` for
    a missing or inaccessible Ticket, `TicketNotMutableError` for
    `Ignored` or `Duplicated`, `AssigneeNotCallerError`, then
    `AssigneeChangedError`. Audit, database, and flush exceptions
    propagate and roll back the caller's transaction.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    ensure_ticket_operable(ticket)
    if ticket.assignee_id is None:
        return ticket
    if ticket.assignee_id != acting_user_id:
        raise AssigneeNotCallerError()
    if (
        expected_assignee_id is not MISSING
        and expected_assignee_id != ticket.assignee_id
    ):
        raise AssigneeChangedError()

    username = (
        await db.execute(select(User.username).where(User.id == acting_user_id))
    ).scalar_one()
    ticket.assignee_id = None
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.ASSIGNMENT,
        user_id=acting_user_id,
        old_value=username,
        new_value=None,
    )
    return ticket


# ---------------------------------------------------------------------------
# Manual priority override (ticket-priority.md, `set_priority_override()`)
# ---------------------------------------------------------------------------


def _override_action(old: str | None, new: str | None) -> str:
    """Classify an effective override change from the locked pre-state."""
    if old is None:
        return "set"
    if new is None:
        return "cleared"
    return "changed"


async def set_priority_override(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    priority: TicketPriority | None,
    acting_user_id: UUID,
    caller: TicketCaller,
    evaluation_date: date | None = None,
) -> Ticket:
    """Set, change, or clear the sticky manual priority override.

    Category A consumer mutation (ticket-priority.md,
    `set_priority_override()`; ticket-service.md, `set_priority_override`;
    tickets.md, Set Priority Override).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `priority` is the requested
    override, or `None` to clear it. `acting_user_id` is the authenticated
    acting user (there is no system caller); `caller` is the
    request-resolved caller information whose `user_id` must identify
    `acting_user_id`. `evaluation_date` is the workflow's UTC date, shared
    with any `TicketDetail` response; one UTC date is captured at entry
    when omitted.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks, in order: the acting User `FOR SHARE`
    (`stabilize_acting_user()`), then the Ticket `FOR UPDATE`.

    Q3: (2) revalidates accessibility from locked-current state; (3)
    `ensure_ticket_operable()`; (4) a request equal to the current
    override (including `None` without an override) is a no-op with no
    assignment, write, event, or reconciliation; (5) `auto_assign_actor()`
    with the stabilized User; (6) classifies `set`, `changed`, or
    `cleared` from the locked pre-state and persists `priority_override`
    with its provenance: `acting_user_id` and the transaction's `now()` for
    `set` and `changed`, both `None` for `cleared`; (7) creates one
    `priority_changed` attributed to the acting user with the old and new
    effective priorities (`COALESCE(priority_override, priority_auto)`,
    possibly equal) and `detail = {"override_action": ...}`, whose
    `created_at` is the same `now()`; (8) exactly one
    `reconcile_ticket_status()` with the one date (required by the
    auto-assignment rule; priority is not a gate input). Never writes
    `priority_auto`, reads audit history, or commits.

    Q4: returns the locked Ticket in its post-mutation state.

    Q5: re-invocation with the same value is the step-4 no-op, which keeps
    the provenance of the earlier change whoever sends it.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` for
    a missing or inaccessible Ticket, before any other decision;
    `TicketNotMutableError` for `Ignored` or `Duplicated`.
    `UserNotFoundError` (an invariant violation for an authenticated
    caller), audit, database, flush, and reconciliation exceptions
    propagate and roll back the override, assignment, status, and every
    event together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")
    if evaluation_date is None:
        evaluation_date = _utc_now().astimezone(UTC).date()

    acting_user = await stabilize_acting_user(db, acting_user_id)
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    ensure_ticket_operable(ticket)
    new_override = priority.value if priority is not None else None
    old_override = ticket.priority_override
    if new_override == old_override:
        return ticket

    await auto_assign_actor(ticket, acting_user, db)
    action = _override_action(old_override, new_override)
    automatic = ticket.priority_auto
    old_effective = old_override if old_override is not None else automatic
    new_effective = new_override if new_override is not None else automatic
    # The transaction's `now()`, which is also the `created_at` of the event
    # below (ticket-priority.md, `set_priority_override()`). Read before the
    # override is assigned, so that its autoflush never writes the override
    # without its provenance.
    set_at = (
        None
        if new_override is None
        else (await db.execute(select(func.now()))).scalar_one()
    )
    ticket.priority_override = new_override
    ticket.priority_override_by_id = None if new_override is None else acting_user_id
    ticket.priority_override_at = set_at
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.PRIORITY_CHANGED,
        user_id=acting_user_id,
        old_value=old_effective,
        new_value=new_effective,
        detail={"override_action": action},
    )
    await reconcile_ticket_status(ticket, db, evaluation_date=evaluation_date)
    return ticket


# ---------------------------------------------------------------------------
# Manual-zone entry (ticket-service.md, `ignore_ticket`, `mark_as_duplicate`)
# ---------------------------------------------------------------------------

_IGNORABLE: Final = frozenset({TicketStatus.NEW.value, TicketStatus.ANALYSIS.value})
_LOCK_NOT_AVAILABLE: Final = "55P03"
"""PostgreSQL SQLSTATE `lock_not_available`, raised by `FOR UPDATE NOWAIT`."""


async def ignore_ticket(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    acting_user_id: UUID,
    caller: TicketCaller,
    reason: TicketIgnoreReason,
) -> Ticket:
    """Move a `New` or `Analysis` Ticket into `Ignored` with its reason
    (manual-zone entry).

    Category A lifecycle operation (ticket-service.md, `ignore_ticket`;
    tickets.md, Status Transitions, Ignore Reason, Ignore Ticket).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `acting_user_id` is the
    authenticated acting user (there is no system caller); `caller` is the
    request-resolved caller information whose `user_id` must identify
    `acting_user_id`. `reason` is one of `USER_IGNORE_REASONS`. No
    `evaluation_date`: nothing here reconciles.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks, in order: the acting User `FOR SHARE`
    (`stabilize_acting_user()`), then the Ticket `FOR UPDATE`. The
    `cve_rejected` check reads the CVE without locking it, so the root
    order is unchanged.

    Q3: (3) revalidates accessibility from locked-current state; (4)
    `ensure_ticket_operable()` rejects `Ignored` and `Duplicated` before
    (5) the source-status guard, which accepts only `New` and `Analysis`
    (the ordering is contractual); (6) for `cve_rejected`, reads the
    CVE's `cve_state` in a statement issued after the Ticket lock, so it
    observes the state committed while this transaction waited; (7)
    `auto_assign_actor()` with the stabilized User, so an actor eligible
    to be the assignee of an unassigned `New` Ticket records `assignment`
    and the system `New → Analysis` first; (8)-(9) sets `Ignored` and the
    reason together, before anything may flush
    (`chk_ticket_ignore_reason_status_coherence`), and creates one
    `status_change` attributed to the acting user from the status after
    any auto-assignment (`comment NULL`, `detail = {"ignore_reason":
    reason}`). Every guard precedes every write. Never reconciles,
    registers convergence, reads audit history, or commits.

    Q4: returns the locked Ticket in its post-mutation state.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id` or `reason` is not one of
    `USER_IGNORE_REASONS`. Raises `TicketNotFoundError` for a missing or
    inaccessible Ticket, before any other decision;
    `TicketNotMutableError` for `Ignored` or `Duplicated`;
    `InvalidTransitionError` for `Analyzed` or `Resolved`;
    `TicketCVENotRejectedError` for `cve_rejected` when the Ticket has no
    CVE or its CVE is not `REJECTED`. `UserNotFoundError` (an invariant
    violation for an authenticated caller), audit, database, and flush
    exceptions propagate and roll back the status, reason, assignment,
    and every event together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")
    if not isinstance(reason, TicketIgnoreReason) or reason not in USER_IGNORE_REASONS:
        raise ValueError("reason must be a reason that a user may choose.")

    acting_user = await stabilize_acting_user(db, acting_user_id)
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    ensure_ticket_operable(ticket)
    if ticket.status not in _IGNORABLE:
        raise InvalidTransitionError()
    if reason is TicketIgnoreReason.CVE_REJECTED and not await _cve_is_rejected(
        db, ticket
    ):
        raise TicketCVENotRejectedError()

    await auto_assign_actor(ticket, acting_user, db)
    previous_status = ticket.status
    ticket.status = TicketStatus.IGNORED.value
    ticket.ignore_reason = reason.value
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.STATUS_CHANGE,
        user_id=acting_user_id,
        old_value=previous_status,
        new_value=TicketStatus.IGNORED.value,
        detail={"ignore_reason": reason.value},
    )
    return ticket


async def _cve_is_rejected(db: AsyncSession, ticket: Ticket) -> bool:
    """Whether the locked Ticket's CVE is `REJECTED`; `False` for a
    CVE-less Ticket. One column statement issued after the Ticket lock,
    never a CVE entity the session may already hold, and no CVE lock
    (ticket-service.md, `ignore_ticket`, step 6)."""
    if ticket.cve_id is None:
        return False
    state = (
        await db.execute(select(CVE.cve_state).where(CVE.id == ticket.cve_id))
    ).scalar_one()
    return state == CveState.REJECTED


async def ignore_new_for_rejected_cve(
    db: AsyncSession,
    *,
    cve_id: UUID,
    ticket: Ticket,
) -> Ticket:
    """Apply the automatic Ticket consequence of a rejected associated CVE.

    Category A trusted system-only lifecycle boundary (ticket-service.md,
    `ignore_new_for_rejected_cve()`; cve-tracking.md, Rejection handling;
    tickets.md, Status Transitions). Its only caller is
    `cve_service.upsert_cve()`; it is never an API, task, CLI, or
    general-purpose ignore operation and has no actor parameter.

    Q1: `cve_id` is the internal UUID of the CVE root the caller locked;
    `ticket` is its unique associated Ticket, already locked by the caller.

    Q2: trusted preconditions, not rediscovered: the caller explicitly uses
    this boundary and holds the CVE root then the Ticket `FOR UPDATE`.
    Acquires no lock and does not call `ensure_ticket_operable()`.

    Q3: (1) reads the supplied locked-current status without any query or
    audit-history read. (2) `New` becomes `Ignored` with the reason
    `cve_rejected`, set together before anything may flush, and exactly
    one system `status_change` (`New` to `Ignored`, `comment = "CVE
    rejected"`, `detail = {"ignore_reason": "cve_rejected"}`). (3) Every
    other status returns unchanged with no event; an `Ignored` Ticket
    keeps its reason. Never assigns, reconciles, registers convergence,
    or changes another field. (4) Flushes an effective transition. Never
    commits, rolls back, or performs network, Redis, or Celery I/O.

    Q4: returns the supplied Ticket.

    Q5: idempotent from current state: after one effective transition a
    re-invocation observes `Ignored` and is a no-op.

    Q6: raises `ValueError` before any mutation when `ticket` is not
    associated with `cve_id` (including a missing `cve_id` or a CVE-less
    Ticket). Database, audit, flush, cancellation, and programming
    exceptions propagate and roll back the caller's per-CVE transaction.
    """
    if cve_id is None or ticket.cve_id != cve_id:
        raise ValueError("ticket must be the unique association of the locked CVE.")
    if ticket.status != TicketStatus.NEW:
        return ticket

    ticket.status = TicketStatus.IGNORED.value
    ticket.ignore_reason = TicketIgnoreReason.CVE_REJECTED.value
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.STATUS_CHANGE,
        user_id=None,
        old_value=TicketStatus.NEW.value,
        new_value=TicketStatus.IGNORED.value,
        comment=CVE_REJECTED_COMMENT,
        detail={"ignore_reason": TicketIgnoreReason.CVE_REJECTED.value},
    )
    await db.flush()
    return ticket


async def ignore_new_for_cna_policy(
    db: AsyncSession,
    *,
    cve_id: UUID,
    ticket: Ticket,
) -> Ticket:
    """Apply the CNA auto-ignore policy to the locked Ticket of a CVE.

    Category A trusted system-only lifecycle boundary (ticket-service.md,
    `ignore_new_for_cna_policy()`; cna.md, Auto-Ignore Policy; tickets.md,
    Status Transitions). Its only caller is `cve_service.upsert_cve()`, in
    step 7 of its composition, which has decided that the policy applies
    (published CVE, CNA under the policy, Ticket created or CNA recorded or
    changed by the invocation). It is never an API, task, CLI, or
    general-purpose ignore operation and has no actor parameter.

    Q1: `cve_id` is the internal UUID of the CVE root the caller locked;
    `ticket` is its unique associated Ticket, already locked by the caller.

    Q2: trusted preconditions, not rediscovered: the caller explicitly uses
    this boundary and holds the CVE root then the Ticket `FOR UPDATE`.
    Acquires no lock and does not call `ensure_ticket_operable()`.

    Q3: (1) reads the supplied locked-current status and `is_confidential`
    without any query or audit-history read. (2) A non-confidential `New`
    Ticket becomes `Ignored` with the reason `cna_policy`, set together
    before anything may flush, with exactly one system `status_change`
    (`New` to `Ignored`, `comment = "CNA auto-ignore policy"`,
    `detail = {"ignore_reason": "cna_policy"}`). (3) A confidential Ticket
    and every other status return unchanged with no event; an `Ignored`
    Ticket keeps its reason. Never assigns, reconciles, registers
    convergence, or changes another field. (4) Flushes an effective
    transition. Never commits, rolls back, or performs network, Redis, or
    Celery I/O.

    Q4: returns the supplied Ticket.

    Q5: idempotent from current state: after one effective transition a
    re-invocation observes `Ignored` and is a no-op.

    Q6: raises `ValueError` before any mutation when `ticket` is not
    associated with `cve_id` (including a missing `cve_id` or a CVE-less
    Ticket). Database, audit, flush, cancellation, and programming
    exceptions propagate and roll back the caller's per-CVE transaction.
    """
    if cve_id is None or ticket.cve_id != cve_id:
        raise ValueError("ticket must be the unique association of the locked CVE.")
    if ticket.status != TicketStatus.NEW or ticket.is_confidential:
        return ticket

    ticket.status = TicketStatus.IGNORED.value
    ticket.ignore_reason = TicketIgnoreReason.CNA_POLICY.value
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.STATUS_CHANGE,
        user_id=None,
        old_value=TicketStatus.NEW.value,
        new_value=TicketStatus.IGNORED.value,
        comment=CNA_POLICY_COMMENT,
        detail={"ignore_reason": TicketIgnoreReason.CNA_POLICY.value},
    )
    await db.flush()
    return ticket


async def _lock_ticket_row(db: AsyncSession, ticket_id: UUID) -> Ticket | None:
    """Lock one Ticket row `FOR UPDATE` (blocking), refreshing any
    identity-map copy; `None` when no Ticket has `ticket_id`."""
    statement = (
        select(Ticket)
        .where(Ticket.id == ticket_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return (await db.execute(statement)).scalar_one_or_none()


async def _accessible_ticket_ids(
    db: AsyncSession, ticket_ids: Collection[UUID], caller: TicketCaller
) -> set[UUID]:
    """The subset of `ticket_ids` visible to `caller`, evaluated in one
    statement issued after every root lock is held, so it observes the
    visibility state committed while this transaction waited."""
    statement = select(Ticket.id).where(
        Ticket.id.in_(ticket_ids), ticket_visibility_condition(caller)
    )
    return set((await db.execute(statement)).scalars())


def _is_lock_not_available(exc: DBAPIError) -> bool:
    """Whether `exc` is PostgreSQL `lock_not_available` (`55P03`). The
    asyncpg dialect exposes the SQLSTATE on the wrapped DBAPI error."""
    return getattr(exc.orig, "sqlstate", None) == _LOCK_NOT_AVAILABLE


async def mark_as_duplicate(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    duplicate_of_id: UUID,
    acting_user_id: UUID,
    caller: TicketCaller,
) -> Ticket:
    """Mark a Ticket as a duplicate of another non-`Duplicated` Ticket.

    Category A lifecycle operation (ticket-service.md, `mark_as_duplicate`;
    tickets.md, Duplicate Handling, Mark Ticket as Duplicate). Tickets
    currently pointing to the source are repointed to the target in the
    same transaction.

    Q1: `ticket_id` is the internal UUID of the source and
    `duplicate_of_id` that of the target (the API resolves both public
    `SNTL-{n}` identifiers first; those preliminary decisions authorize
    nothing). `acting_user_id` is the authenticated acting user (there is
    no system caller); `caller` is the request-resolved caller
    information whose `user_id` must identify `acting_user_id`.

    Q2: the caller has verified `triage_ticket`, owns the transaction, and
    holds no Ticket row lock in it (Constraint). Locks, in order: the
    acting User `FOR SHARE` (`stabilize_acting_user()`); Phase 1, both
    roots with blocking `FOR UPDATE` in ascending UUID order regardless of
    which one is the source (one row when they are equal); Phase 2, every
    dependent (`duplicate_of_id = source`) in UUID order with
    `FOR UPDATE NOWAIT`.

    Q3: after both roots are locked, one statement revalidates
    accessibility for both from locked-current state; then, in order,
    `ensure_ticket_operable(source)`, the non-`Duplicated` target guard,
    and the self guard. Phase 2 follows. The mutations are
    `auto_assign_actor(source)` with the stabilized User; `Duplicated` and
    `duplicate_of_id` set together (preserving
    `chk_ticket_duplicate_status_coherence`); an acting-user
    `status_change` from the status after any auto-assignment; an
    acting-user `duplicate_set` whose `new_value` is the target's
    `SNTL-{n}`; then, per dependent in locked UUID order, the repoint and
    one system `duplicate_target_changed` (`old_value` the source's and
    `new_value` the target's `SNTL-{n}`, `detail = {"triggered_by_ticket":
    source SNTL}`). Dependents are a trusted system consequence and are
    not visibility-checked. Never reconciles, registers a post-commit
    effect, reads audit history, commits, or rolls back.

    Q4: returns the locked source Ticket in its post-mutation state.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` when
    either root is missing or inaccessible, before any other decision;
    `TicketNotMutableError` for a manual-zone source;
    `DuplicateTargetIsDuplicatedError`; `SelfDuplicateError`;
    `DuplicateConcurrentModificationError` when a dependent is locked by
    another transaction (the database transaction is then aborted and the
    caller rolls it back). `UserNotFoundError` (an invariant violation for
    an authenticated caller), audit, database, and flush exceptions
    propagate and roll back the status, link, repoints, assignment, and
    every event together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    acting_user = await stabilize_acting_user(db, acting_user_id)
    roots: dict[UUID, Ticket | None] = {}
    for root_id in sorted({ticket_id, duplicate_of_id}):
        roots[root_id] = await _lock_ticket_row(db, root_id)
    source = roots[ticket_id]
    target = roots[duplicate_of_id]
    if source is None or target is None:
        raise TicketNotFoundError()
    if await _accessible_ticket_ids(db, roots.keys(), caller) != roots.keys():
        raise TicketNotFoundError()
    ensure_ticket_operable(source)
    if target.status == TicketStatus.DUPLICATED:
        raise DuplicateTargetIsDuplicatedError()
    if source.id == target.id:
        raise SelfDuplicateError()

    try:
        dependents = (
            (
                await db.execute(
                    select(Ticket)
                    .where(Ticket.duplicate_of_id == source.id)
                    .order_by(Ticket.id)
                    .with_for_update(nowait=True)
                    .execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
    except DBAPIError as exc:
        if _is_lock_not_available(exc):
            raise DuplicateConcurrentModificationError() from exc
        raise

    await auto_assign_actor(source, acting_user, db)
    previous_status = source.status
    source_identifier = format_ticket_id(source.sequence_id)
    target_identifier = format_ticket_id(target.sequence_id)
    source.status = TicketStatus.DUPLICATED.value
    source.duplicate_of_id = target.id
    await TicketAuditLog.log_event(
        db,
        ticket_id=source.id,
        event_type=TicketAuditEventType.STATUS_CHANGE,
        user_id=acting_user_id,
        old_value=previous_status,
        new_value=TicketStatus.DUPLICATED.value,
    )
    await TicketAuditLog.log_event(
        db,
        ticket_id=source.id,
        event_type=TicketAuditEventType.DUPLICATE_SET,
        user_id=acting_user_id,
        new_value=target_identifier,
    )
    for dependent in dependents:
        dependent.duplicate_of_id = target.id
        await TicketAuditLog.log_event(
            db,
            ticket_id=dependent.id,
            event_type=TicketAuditEventType.DUPLICATE_TARGET_CHANGED,
            user_id=None,
            old_value=source_identifier,
            new_value=target_identifier,
            detail={"triggered_by_ticket": source_identifier},
        )
    return source


# ---------------------------------------------------------------------------
# Manual-zone exits (ticket-service.md, Manual-Zone Exit Operations)
# ---------------------------------------------------------------------------


async def _complete_manual_zone_exit(
    db: AsyncSession,
    *,
    ticket: Ticket,
    original_status: TicketStatus,
    evaluation_date: date,
    floor_transition_recorded: bool,
) -> None:
    """Shared finalization of `reopen_from_ignored()` and `revert_duplicate()`.

    Category A private composition (ticket-service.md,
    `_complete_manual_zone_exit()`; ticket-mutations.md, Manual-zone exit
    composition). Called only by the two exit workflows.

    Q1: `ticket` is locked `FOR UPDATE` by the calling workflow, which has
    validated its exact source state and set the `Analysis` floor (and,
    for `Duplicated`, already cleared `duplicate_of_id`).
    `original_status` is that preserved source status; `evaluation_date`
    the workflow's one UTC date. `floor_transition_recorded` is true only
    after a user's reopen, which has already recorded the acting user's
    `status_change` from `original_status` to `Analysis`.

    Q2: the caller holds its roots (acting User `FOR SHARE` for a consumer
    exit, then the Ticket) through this call. Acquires no lock.

    Q3: (1) the package-owned synchronous eligibility convergence
    (`package_service.converge_manual_zone_exit_eligibility()`), whose
    changed Product events use the system actor and `reason =
    reactivation` in occurrence-ID order; (2) exactly one
    `reconcile_ticket_status()` with the same date, which records the
    optional sanitation `assignment` and then the final system
    `status_change`: with `previous_status = original_status` its one
    transition from the source status, the `Analysis` floor included;
    when the floor transition is recorded, with no `previous_status`, only
    a gate result above it, from `Analysis`; (3) registers the one
    transaction-local Ticket convergence effect of the exit for every final
    status, including `Resolved` (registration is deduplicated per Ticket,
    so a reconciliation that received `previous_status` and registered it
    already leaves one effect). No CVE write or lock, external I/O, Redis
    command, publication, commit, or rollback.

    Q4: returns `None`; the Ticket holds its final evaluated status.

    Q6: settings, database, eligibility, audit, flush, and reconciliation
    errors propagate and roll back the complete caller-owned transaction.
    """
    await package_service.converge_manual_zone_exit_eligibility(
        db, ticket=ticket, evaluation_date=evaluation_date
    )
    await reconcile_ticket_status(
        ticket,
        db,
        previous_status=None if floor_transition_recorded else original_status,
        evaluation_date=evaluation_date,
    )
    register_ticket_convergence(db, ticket.id)


async def _reopen_locked_ticket(
    db: AsyncSession,
    *,
    ticket: Ticket,
    acting_user: User | None,
    evaluation_date: date | None,
) -> Ticket:
    """Steps 2-4 of `reopen_from_ignored()` for an already locked Ticket.

    The `Analysis` floor and the cleared `ignore_reason` are set together,
    before anything may flush (`chk_ticket_ignore_reason_status_coherence`);
    the cleared reason creates no event of its own. A user's reopen
    (`acting_user` not `None`) then records the acting user's
    `status_change` `Ignored -> Analysis`, whether or not the assignee
    changed, and the reconciliation records only a gate result above the
    floor; the system reopen leaves the one transition from `Ignored` to
    the reconciliation."""
    if ticket.status != TicketStatus.IGNORED:
        raise InvalidTransitionError()
    if evaluation_date is None:
        evaluation_date = _utc_now().astimezone(UTC).date()

    await auto_assign_actor(ticket, acting_user, db, force=True)
    ticket.status = TicketStatus.ANALYSIS.value
    ticket.ignore_reason = None
    if acting_user is not None:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.STATUS_CHANGE,
            user_id=acting_user.id,
            old_value=TicketStatus.IGNORED.value,
            new_value=TicketStatus.ANALYSIS.value,
        )
    await _complete_manual_zone_exit(
        db,
        ticket=ticket,
        original_status=TicketStatus.IGNORED,
        evaluation_date=evaluation_date,
        floor_transition_recorded=acting_user is not None,
    )
    return ticket


async def reopen_from_ignored(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    acting_user_id: UUID,
    caller: TicketCaller,
    evaluation_date: date | None = None,
) -> Ticket:
    """Reopen an `Ignored` Ticket for a consumer (manual-zone exit).

    Category A lifecycle composition (ticket-service.md,
    `reopen_from_ignored()`; tickets.md, Ignored, Reopen Ticket). The
    trusted system form is the separate `reopen_from_ignored_as_system()`
    boundary: this consumer signature cannot express a system call.

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `acting_user_id` is the
    authenticated acting user; `caller` is the request-resolved caller
    information whose `user_id` must identify `acting_user_id`.
    `evaluation_date` is the one UTC date shared by the eligibility
    convergence, reconciliation, and the caller's `TicketDetail`; captured
    once after the locks when omitted.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks, in order and retained until the transaction ends: the acting
    User `FOR SHARE` (`stabilize_acting_user()`), then the Ticket `FOR
    UPDATE`. Does not call `ensure_ticket_operable()` (dedicated exit).

    Q3: (1) revalidates accessibility from locked-current state before
    the exact `Ignored` check; (2) preserves the source status and
    resolves the date; (3) `auto_assign_actor(force=True)`: an actor
    eligible to be the assignee of the locked-current Ticket becomes the
    assignee (replacing a different one), otherwise the assignee is
    unchanged; (4) sets the `Analysis` floor, clears `ignore_reason`,
    records the acting user's `status_change` `Ignored -> Analysis`, and
    completes the exit (`_complete_manual_zone_exit()`). Events: optional
    acting-user `assignment`, the acting-user `status_change` `Ignored ->
    Analysis` (also when the assignee is unchanged), system Product
    events, optional sanitation `assignment`, then, for a final `Analyzed`
    or `Resolved`, one system `status_change` from `Analysis`; all
    comments `NULL` except sanitation, every `detail` `NULL`. Never reads
    audit history, publishes, or commits.

    Q4: returns the locked Ticket with its final status (`Analysis`,
    `Analyzed`, or `Resolved`), flushed.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` for
    a missing or inaccessible Ticket, before any other decision, and
    `InvalidTransitionError` when the locked-current status is not
    `Ignored`. `UserNotFoundError` (an invariant violation for an
    authenticated caller), settings, audit, database, flush, and
    reconciliation exceptions propagate and roll back every effect.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    acting_user = await stabilize_acting_user(db, acting_user_id)
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    return await _reopen_locked_ticket(
        db, ticket=ticket, acting_user=acting_user, evaluation_date=evaluation_date
    )


async def reopen_from_ignored_as_system(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    evaluation_date: date | None = None,
) -> Ticket:
    """Reopen an `Ignored` Ticket as the trusted system (manual-zone exit).

    Category A system composition: the explicit trusted-caller boundary
    of `reopen_from_ignored()` (ticket-service.md, `reopen_from_ignored()`
    step 1 and CVE-ingestion composition). Its only specified caller is
    the `cve_service` CVE-republication composition, which verifies the
    association, the `Ignored` status, and the reason `cve_rejected` under
    its CVE-then-Ticket locks first; this form does not check the reason
    itself. Never expose it to an API, CLI, or task entry point.

    Q1: `ticket_id` is the internal Ticket UUID; `evaluation_date` is the
    caller's UTC date (captured once after the lock when omitted).

    Q2: the caller owns the transaction and may already hold the CVE then
    Ticket locks. Acquires no User lock and applies no consumer
    visibility filtering; selects the Ticket `FOR UPDATE` (a no-op
    same-transaction re-lock when the caller already holds it).

    Q3: identical to the consumer form from the exact `Ignored` check on,
    with no actor: the current assignee is retained (the final
    reconciliation sanitizes an ineligible assignee only for
    `Analysis` or `Analyzed`), no user event is recorded, and only system
    events follow: Product events, optional sanitation, then one
    `status_change` from `Ignored` to the final status. The convergence
    registration is the same.

    Q4: returns the locked Ticket with its final status, flushed.

    Q6: raises `TicketNotFoundError` when no Ticket has `ticket_id` and
    `InvalidTransitionError` when its locked-current status is not
    `Ignored`. Settings, audit, database, flush, and reconciliation
    exceptions propagate and roll back every effect.
    """
    ticket = await _lock_ticket_row(db, ticket_id)
    if ticket is None:
        raise TicketNotFoundError()
    return await _reopen_locked_ticket(
        db, ticket=ticket, acting_user=None, evaluation_date=evaluation_date
    )


async def revert_duplicate(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    acting_user_id: UUID,
    caller: TicketCaller,
    evaluation_date: date | None = None,
) -> Ticket:
    """Revert a `Duplicated` Ticket into the gate zone (manual-zone exit).

    Category A lifecycle composition (ticket-service.md,
    `revert_duplicate()`; tickets.md, Revert-Duplicate Operation, Revert
    Duplicate Status).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `acting_user_id` is the
    authenticated acting user (there is no system caller); `caller` is the
    request-resolved caller information whose `user_id` must identify
    `acting_user_id`. `evaluation_date` is the one UTC date shared by the
    eligibility convergence, reconciliation, and the caller's
    `TicketDetail`; captured once after the locks when omitted.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks, in order and retained until the transaction ends: the acting
    User `FOR SHARE` (`stabilize_acting_user()`), then the Ticket `FOR
    UPDATE`. The duplicate target is neither locked nor modified. Does not
    call `ensure_ticket_operable()` (dedicated exit).

    Q3: (1) revalidates accessibility from locked-current state before
    the exact `Duplicated` check; (2) preserves the source status, reads
    the current target's `SNTL-{n}` (`sequence_id` is immutable), and
    resolves the date; (3) `auto_assign_actor(force=True)`; (4) clears
    `duplicate_of_id` and sets `Analysis` consecutively, before any
    operation that may flush, preserving
    `chk_ticket_duplicate_status_coherence`; (5) one acting-user
    `duplicate_removed` (`old_value` the pre-clear target identifier,
    `new_value NULL`); (6) completes the exit
    (`_complete_manual_zone_exit()`). Events: optional acting-user
    `assignment`, `duplicate_removed`, system Product events, optional
    sanitation `assignment`, then one system `status_change` from
    `Duplicated` to the final status. Other Tickets are never repointed.
    Never reads audit history, publishes, or commits.

    Q4: returns the locked Ticket with its final status (`Analysis`,
    `Analyzed`, or `Resolved`), flushed.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` for
    a missing or inaccessible Ticket, before any other decision, and
    `InvalidTransitionError` when the locked-current status is not
    `Duplicated`. `UserNotFoundError` (an invariant violation for an
    authenticated caller), settings, audit, database, flush, and
    reconciliation exceptions propagate and roll back the link clear and
    every other effect.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    acting_user = await stabilize_acting_user(db, acting_user_id)
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    if ticket.status != TicketStatus.DUPLICATED:
        raise InvalidTransitionError()
    target_sequence_id = (
        await db.execute(
            select(Ticket.sequence_id).where(Ticket.id == ticket.duplicate_of_id)
        )
    ).scalar_one()
    original_target_identifier = format_ticket_id(target_sequence_id)
    if evaluation_date is None:
        evaluation_date = _utc_now().astimezone(UTC).date()

    await auto_assign_actor(ticket, acting_user, db, force=True)
    ticket.duplicate_of_id = None
    ticket.status = TicketStatus.ANALYSIS.value
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.DUPLICATE_REMOVED,
        user_id=acting_user_id,
        old_value=original_target_identifier,
        new_value=None,
    )
    await _complete_manual_zone_exit(
        db,
        ticket=ticket,
        original_status=TicketStatus.DUPLICATED,
        evaluation_date=evaluation_date,
        floor_transition_recorded=False,
    )
    return ticket


# ---------------------------------------------------------------------------
# Explicit Ticket convergence dispatch (ticket-service.md, Ticket Convergence,
# `dispatch_ticket_convergence()`; tickets.md, Rerun Ticket Convergence)
# ---------------------------------------------------------------------------

TICKET_CONVERGENCE_DISPATCH_FAILED_MESSAGE: Final = (
    "Ticket convergence could not be dispatched to the task broker"
)
"""Fixed message of `TicketConvergenceDispatchError` and the 503 detail."""

_CONVERGENCE_DISPATCH_STATUSES: Final = frozenset(
    {TicketStatus.ANALYSIS, TicketStatus.ANALYZED, TicketStatus.RESOLVED}
)


class TicketConvergenceDispatchError(TicketServiceError):
    """The explicit rerun's initial publication raised the broker
    operational error (`acceptance_unconfirmed`). Maps to
    `503 CELERY_UNAVAILABLE`. The message is fixed and never contains the
    broker exception text."""

    def __init__(self) -> None:
        super().__init__(TICKET_CONVERGENCE_DISPATCH_FAILED_MESSAGE)


async def dispatch_ticket_convergence(
    *,
    ticket_id: UUID,
    caller: TicketCaller,
    session_factory: async_sessionmaker[AsyncSession],
) -> str:
    """Publish one complete Ticket convergence workflow on operator request.

    Service-owned orchestration boundary of
    `POST /api/v1/tickets/{ticket_id}/rerun-reactivation`; publication is
    the requested operation, so it does not use the automatic drain.

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first); `caller` is the request-resolved
    caller information for the canonical visibility predicate;
    `session_factory` opens the one short preparation session.

    Q2: the API has authenticated the caller and verified `triage_ticket`
    or `manage_fetchers` before any lookup. The preparation transaction
    locks the Ticket `FOR UPDATE` as its first database operation and
    performs no I/O while holding it. `ensure_ticket_operable()` is not
    called.

    Q3: (1) locks the Ticket, revalidates accessibility from
    locked-current state, then requires status `Analysis`, `Analyzed`, or
    `Resolved`; (2) allocates the transient root task ID; (3) commits and
    closes the session, releasing the lock; (4) performs one initial
    publication attempt with no lock held. Registers no effect or
    post-commit callback and creates no Ticket mutation, audit event,
    durable run, progress resource, or compensation row.

    Q4: on `submitted`, returns the allocated root task ID.

    Q5: not idempotent by design: every accepted call publishes another
    complete workflow; concurrent calls serialize only the locked check.

    Q6: `TicketNotFoundError` (missing or inaccessible) and
    `InvalidTransitionError` (`New`, `Ignored`, `Duplicated`) before any
    publication. A commit exception or ambiguous commit outcome propagates
    with no publication. On `acceptance_unconfirmed`, emits exactly one
    sanitized `ticket_convergence_dispatch_failed` ERROR (`ticket_id`,
    `cause`, and the bound `request_id`) and raises
    `TicketConvergenceDispatchError`. Every non-operational publication
    exception propagates unchanged.
    """
    async with session_factory() as session:
        ticket = await lock_accessible_ticket(session, ticket_id, caller)
        if TicketStatus(ticket.status) not in _CONVERGENCE_DISPATCH_STATUSES:
            raise InvalidTransitionError()
        task_id = allocate_task_id()
        await session.commit()

    try:
        await publish_ticket_convergence(ticket_id=ticket_id, task_id=task_id)
    except OperationalError:
        logger.error(
            "ticket_convergence_dispatch_failed",
            ticket_id=str(ticket_id),
            cause=BROKER_OPERATIONAL_ERROR,
        )
        raise TicketConvergenceDispatchError() from None
    return task_id


# ---------------------------------------------------------------------------
# Ticket Text Operations (ticket-service.md, `update_ticket`)
# ---------------------------------------------------------------------------


async def update_ticket(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    title: str | MISSING | None = MISSING,
    description: str | MISSING | None = MISSING,
    acting_user_id: UUID,
    caller: TicketCaller,
) -> Ticket:
    """Set, change, or clear the Ticket's own title and description.

    Category A supplementary editorial metadata consumer mutation
    (ticket-service.md, `update_ticket`; tickets.md, Title and
    Description, Update Ticket).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `title` and `description` follow
    the Omitted Values convention: `MISSING` keeps the stored value,
    `None` clears it, and a string of 1-256 (title) or 1-4096
    (description) characters that is not whitespace-only sets or replaces
    it, stored as received. `acting_user_id` is the authenticated acting
    user (there is no system caller); `caller` is the request-resolved
    caller information whose `user_id` must identify `acting_user_id`.

    Q2: the caller has verified `triage_ticket` and owns the transaction.
    Locks only the Ticket `FOR UPDATE` (no User lock: the operation never
    assigns). Does not call `ensure_ticket_operable()`: valid in every
    Ticket status, including `Ignored` and `Duplicated`.

    Q3: (2) revalidates accessibility from locked-current state; (3)
    compares each supplied field with its locked-current value by exact
    string equality, and a request whose supplied values all equal the
    stored ones is a no-op with no write (so `updated_at` is unchanged)
    or event; (4) persists only the changed fields and creates, in this
    order, one acting-user `title_changed` when the title changed and one
    `description_changed` when the description changed, with the
    preserved and new texts (`NULL` for an absent side) and `comment` and
    `detail` `NULL`; (5) the event inserts flush the columns and events.
    Never assigns (`auto_assign_actor()`), reconciles, refreshes the
    automatic priority, changes status, exits the manual zone, registers
    a post-commit effect, reads audit history, or commits.

    Q4: returns the locked Ticket in its post-mutation state.

    Q5: re-invocation with the same values is the step-3 no-op.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`, when neither field is supplied,
    or when a supplied string is invalid (the message never contains the
    text). Raises `TicketNotFoundError` for a missing or inaccessible
    Ticket before any other decision. Audit, database, and flush
    exceptions propagate and roll back the values and the events
    together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")
    if title is MISSING and description is MISSING:
        raise ValueError("At least one field must be provided.")
    if title is not MISSING:
        _validate_ticket_text(title, field="title", max_length=TICKET_TITLE_MAX_LENGTH)
    if description is not MISSING:
        _validate_ticket_text(
            description,
            field="description",
            max_length=TICKET_DESCRIPTION_MAX_LENGTH,
        )

    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    old_title, old_description = ticket.title, ticket.description
    # An omitted field keeps its stored value, so it never differs.
    new_title = old_title if title is MISSING else title
    new_description = old_description if description is MISSING else description
    title_changed = new_title != old_title
    description_changed = new_description != old_description
    if not title_changed and not description_changed:
        return ticket

    if title_changed:
        ticket.title = new_title
    if description_changed:
        ticket.description = new_description
    if title_changed:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.TITLE_CHANGED,
            user_id=acting_user_id,
            old_value=old_title,
            new_value=new_title,
        )
    if description_changed:
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.DESCRIPTION_CHANGED,
            user_id=acting_user_id,
            old_value=old_description,
            new_value=new_description,
        )
    return ticket


# ---------------------------------------------------------------------------
# Confidentiality Management (ticket-service.md, `set_confidentiality`,
# `set_coordinated_release_date`)
# ---------------------------------------------------------------------------


def _bool_value(value: bool) -> str:
    """The `confidentiality_changed` value format: `"true"` or `"false"`
    (ticket-audit-log.md, Event Type Contract)."""
    return "true" if value else "false"


async def set_confidentiality(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    is_confidential: bool,
    acting_user_id: UUID,
    caller: TicketCaller,
) -> Ticket:
    """Set the `is_confidential` flag of a Ticket.

    Category A visibility-only consumer mutation (ticket-service.md,
    `set_confidentiality`; tickets.md, Set Confidentiality, Confidential
    Tickets > Audit Trail; rbac.md, Scope and Confidential Ticket
    Visibility, Business Rule 10), which can also clear an assignee that
    the transition makes ineligible.

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `is_confidential` is the requested
    flag. `acting_user_id` is the authenticated acting user (there is no
    system caller); `caller` is the request-resolved caller information
    whose `user_id` must identify `acting_user_id`. No `evaluation_date`:
    nothing here reconciles.

    Q2: the caller has verified `manage_confidentiality` and owns the
    transaction. Locks only the Ticket `FOR UPDATE` (no User lock: the
    operation never makes a User the assignee; an identity change racing
    the step-7 observation is decided by the identity batch under this
    Ticket lock, user-service.md, Assignment concurrent with eligibility
    loss). Does not call `ensure_ticket_operable()`: valid in every
    Ticket status, including `Ignored` and `Duplicated`.

    Q3: (2) revalidates accessibility from locked-current state; (3) a
    request equal to the locked-current flag is a no-op with no write or
    event; (4) preserves the locked flag and sets the requested one; (5)
    for an effective `true` to `false` transition, deletes every
    `TicketAccessGrant` of the Ticket in one statement, creating no
    `access_grant_removed` event (`false` to `true` performs no grant
    query and recreates nothing); (6) creates one acting-user
    `confidentiality_changed` (`"true"`/`"false"`, `comment` and `detail`
    `NULL`); (7) for an effective `false` to `true` transition of a
    `New`, `Analysis`, or `Analyzed` Ticket, clears an assignee that is
    not eligible for the confidential Ticket through the unlocked
    assignee eligibility observation (`clear_ineligible_assignee()`),
    with one system `assignment` event after `confidentiality_changed`
    (reason ordinarily `confidential ticket`) and no status change; a
    `Resolved`, `Ignored`, or `Duplicated` Ticket and a `true` to `false`
    transition keep their assignee; (8) the flag, deletions, clear, and
    events are flushed. Never modifies `coordinated_release_at` or
    `TicketPackageMaintainer` rows, assigns, reconciles, registers a
    post-commit effect, performs external I/O, reads audit history, or
    commits.

    Q4: returns the locked Ticket in its post-mutation state.

    Q5: re-invocation with the same value is the step-3 no-op.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`, and `TicketNotFoundError` for a
    missing or inaccessible Ticket before any other decision. Grant
    deletion, assignment clear, audit, database, and flush exceptions
    propagate and roll back the flag, every deletion, the clear, and the
    events together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    old_value = ticket.is_confidential
    if old_value == is_confidential:
        return ticket

    ticket.is_confidential = is_confidential
    if old_value and not is_confidential:
        await db.execute(
            delete(TicketAccessGrant).where(TicketAccessGrant.ticket_id == ticket.id)
        )
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.CONFIDENTIALITY_CHANGED,
        user_id=acting_user_id,
        old_value=_bool_value(old_value),
        new_value=_bool_value(is_confidential),
    )
    if is_confidential and ticket.status in ACTIVE_TICKET_STATUSES:
        await clear_ineligible_assignee(db, ticket)
    return ticket


async def set_coordinated_release_date(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    coordinated_release_at: datetime | None,
    acting_user_id: UUID,
    caller: TicketCaller,
) -> Ticket:
    """Set the Coordinated Release Date of a confidential Ticket, or change
    or clear the CRD of a Ticket that has one.

    Category A embargo-metadata consumer mutation (ticket-service.md,
    `set_coordinated_release_date`; tickets.md, Coordinated Release Date,
    Set Coordinated Release Date).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `coordinated_release_at` is a
    timezone-aware instant (the API normalizes it to UTC), or `None` to
    clear the CRD; a past instant at or after the Ticket's `created_at`
    is valid. `acting_user_id` is the authenticated acting user (there is
    no system caller); `caller` is the request-resolved caller
    information whose `user_id` must identify `acting_user_id`.

    Q2: the caller has verified `manage_confidentiality` and owns the
    transaction. Locks only the Ticket `FOR UPDATE` (no User lock: the
    operation never assigns). Does not call `ensure_ticket_operable()`:
    valid in every Ticket status, including `Ignored` and `Duplicated`.

    Q3: (2) revalidates accessibility from locked-current state; (3)
    rejects, whatever the requested value, a Ticket that is neither
    confidential nor carrying a stored CRD: a CRD retained after
    declassification can be changed or cleared, but a non-confidential
    Ticket cannot receive one; (4) rejects an instant before the locked
    `created_at`; (5) a request equal to the stored value (both `NULL`,
    or the same instant regardless of UTC offset) is a no-op with no
    write or event; (6) persists the requested value and creates one
    acting-user `coordinated_release_changed` whose old and new values
    are the preserved and requested instants in UTC ISO 8601 (`Z`
    suffix), `NULL` for an absent side, with `comment` and `detail`
    `NULL`; (7) the event insert flushes the column and event. Never
    assigns, reconciles, changes status, registers a post-commit effect,
    reads audit history, or commits. The CRD decides only the read-time
    remediation deadlines (ticket-deadlines.md, Coordinated Release
    Window); it is not an input to gates, eligibility, priority, or
    visibility.

    Q4: returns the locked Ticket in its post-mutation state.

    Q5: re-invocation with the same instant is the step-5 no-op.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id` or `coordinated_release_at` is
    naive. Raises `TicketNotFoundError` for a missing or inaccessible
    Ticket before any other decision, then `TicketNotConfidentialError`,
    then `CoordinatedReleaseBeforeCreationError`. Audit, database, and
    flush exceptions propagate and roll back the value and the event
    together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")
    if coordinated_release_at is not None and coordinated_release_at.tzinfo is None:
        raise ValueError("coordinated_release_at must be timezone-aware.")

    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    old_value = ticket.coordinated_release_at
    if not ticket.is_confidential and old_value is None:
        raise TicketNotConfidentialError()
    requested = coordinated_release_at
    if requested is not None and requested < ticket.created_at:
        raise CoordinatedReleaseBeforeCreationError()
    if old_value == coordinated_release_at:
        return ticket

    ticket.coordinated_release_at = coordinated_release_at
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.COORDINATED_RELEASE_CHANGED,
        user_id=acting_user_id,
        old_value=_format_utc_instant(old_value) if old_value is not None else None,
        new_value=(
            _format_utc_instant(coordinated_release_at)
            if coordinated_release_at is not None
            else None
        ),
    )
    return ticket


# ---------------------------------------------------------------------------
# Explicit access grants (ticket-service.md, `grant_access`,
# `revoke_access`, `list_access_grants`)
# ---------------------------------------------------------------------------

_LISTED_GRANT = aliased(TicketAccessGrant, name="listed_grant")
_GRANT_TARGET = aliased(User, name="grant_target")
_GRANT_GRANTOR = aliased(User, name="grant_grantor")


class AccessGrantAction(StrEnum):
    """The classification of a `grant_access()` call (ticket-service.md,
    `grant_access`). The API maps `created` to 201 and `already_exists` to
    200."""

    CREATED = "created"
    ALREADY_EXISTS = "already_exists"


@dataclass(frozen=True, slots=True)
class AccessGrantProjection:
    """The current projection of one explicit grant (tickets.md,
    TicketAccessGrantResponse): the current target and grantor User
    profiles, never historical snapshots, and the original grant time."""

    user: TicketUserProjection
    granted_at: datetime
    granted_by: TicketUserProjection


@dataclass(frozen=True, slots=True)
class AccessGrantMutationResult:
    """The transaction-local result of `grant_access()`.

    `grant` is the created or winner-current grant row, `action` its
    classification from locked-current state, and `projection` its
    response projection, built in the service so the API performs no
    query or relationship load.
    """

    grant: TicketAccessGrant
    action: AccessGrantAction
    projection: AccessGrantProjection


def _user_projection(user: User) -> TicketUserProjection:
    return TicketUserProjection(
        id=user.id,
        username=user.username,
        full_name=user.full_name,
        active=user.active,
        bot=user.bot,
        avatar_url=user.avatar_url,
    )


async def _load_grant(
    db: AsyncSession, ticket_id: UUID, user_id: UUID
) -> TicketAccessGrant | None:
    """Select one grant with its current target and grantor Users.

    `populate_existing` refreshes an identity-map copy, so a grant flushed
    by this transaction exposes its database-assigned `granted_at`. The
    User rows are an unlocked observation used only for the response
    projection; the target is additionally locked by the caller.
    """
    statement = (
        select(TicketAccessGrant)
        .where(
            TicketAccessGrant.ticket_id == ticket_id,
            TicketAccessGrant.user_id == user_id,
        )
        .options(
            joinedload(TicketAccessGrant.user), joinedload(TicketAccessGrant.granted_by)
        )
        .execution_options(populate_existing=True)
    )
    return (await db.execute(statement)).scalar_one_or_none()


def _grant_result(
    grant: TicketAccessGrant, action: AccessGrantAction
) -> AccessGrantMutationResult:
    return AccessGrantMutationResult(
        grant=grant,
        action=action,
        projection=AccessGrantProjection(
            user=_user_projection(grant.user),
            granted_at=grant.granted_at,
            granted_by=_user_projection(grant.granted_by),
        ),
    )


async def grant_access(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    target_user: str,
    acting_user_id: UUID,
    caller: TicketCaller,
) -> AccessGrantMutationResult:
    """Grant a user explicit access to a confidential Ticket.

    Category A visibility-only consumer mutation (ticket-service.md,
    `grant_access`; tickets.md, Grant Access, Confidential Tickets > Audit
    Trail; rbac.md, Scope and Confidential Ticket Visibility).

    Q1: `ticket_id` is the internal Ticket UUID (the API resolves the
    public `SNTL-{n}` locator first). `target_user` is the raw
    UUID-or-username identifier (api-spec.md, User Identifier
    Resolution). `acting_user_id` is the authenticated acting user (no
    system caller exists); `caller` is the request-resolved caller
    information whose `user_id` must identify `acting_user_id`.

    Q2: the caller has verified `manage_confidentiality`, owns the
    transaction, and holds no Ticket lock in it. Locks, in order: the
    target User `FOR NO KEY UPDATE` (absence preserved), then the Ticket
    `FOR UPDATE`. Does not call `ensure_ticket_operable()`: valid in
    every Ticket status, including `Ignored` and `Duplicated`.

    Q3: (1) resolves and locks the target; (2)-(3) locks the Ticket and
    revalidates accessibility from locked-current state; (4) rejects a
    non-confidential Ticket whether or not the target exists; (5) reports
    target absence; (6) a grant already present under the Ticket lock is
    returned as `already_exists` with its original provenance, without an
    activity check, write, or event; (7) rejects an inactive target; (8)
    inserts the grant (`granted_by_id = acting_user_id`, `granted_at` by
    the database default); (9) creates one acting-user
    `access_grant_added` whose `new_value` is the locked target's
    username; (10) flushes. Never assigns, reconciles, changes status,
    registers a post-commit effect, reads audit history, or commits. The
    unique key is a backstop only: the existing-grant decision is made
    under the locks, and no unique violation is caught.

    Q4: returns the created or winner-current grant with its action and
    response projection.

    Q5: re-invocation returns `already_exists` with no effect.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError` for
    a missing or inaccessible Ticket before any other decision, then
    `TicketNotConfidentialError`, `UserNotFoundError`, and, only for an
    absent grant, `InactiveUserError`. Audit, database, and flush
    exceptions propagate and roll back the grant and the event together.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    target = await _lock_target_user(
        db, target_user, purpose=_TargetLockPurpose.ACCESS_GRANT
    )
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    if not ticket.is_confidential:
        raise TicketNotConfidentialError()
    if target is None:
        raise UserNotFoundError()
    existing = await _load_grant(db, ticket.id, target.id)
    if existing is not None:
        return _grant_result(existing, AccessGrantAction.ALREADY_EXISTS)
    if not target.active:
        raise InactiveUserError()

    db.add(
        TicketAccessGrant(
            ticket_id=ticket.id, user_id=target.id, granted_by_id=acting_user_id
        )
    )
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.ACCESS_GRANT_ADDED,
        user_id=acting_user_id,
        new_value=target.username,
    )
    created = await _load_grant(db, ticket.id, target.id)
    assert created is not None  # flushed above in this transaction
    return _grant_result(created, AccessGrantAction.CREATED)


async def revoke_access(
    db: AsyncSession,
    *,
    ticket_id: UUID,
    target_user: str,
    acting_user_id: UUID,
    caller: TicketCaller,
) -> None:
    """Revoke a user's explicit access to a confidential Ticket.

    Category A visibility-only consumer mutation (ticket-service.md,
    `revoke_access`; tickets.md, Revoke Access, Confidential Tickets >
    Audit Trail).

    Q1: as `grant_access()`: internal Ticket UUID, raw UUID-or-username
    `target_user`, the authenticated `acting_user_id`, and the
    request-resolved `caller` identifying it.

    Q2: as `grant_access()`: `manage_confidentiality` verified, caller-
    owned transaction without a prior Ticket lock, target User `FOR NO KEY
    UPDATE` then Ticket `FOR UPDATE`, no `ensure_ticket_operable()`.

    Q3: (1) resolves and locks the target (its activity is not a guard:
    revoking from an inactive user is valid cleanup); (2)-(3) locks the
    Ticket and revalidates accessibility; (4) rejects a non-confidential
    Ticket whether or not the target exists; (5) reports target absence;
    (6) an absent grant is a no-op with no write or event; (7) deletes the
    grant; (8) creates one acting-user `access_grant_removed` whose
    `old_value` is the locked target's username; (9) flushes. Never
    assigns, reconciles, changes status, registers a post-commit effect,
    reads audit history, or commits.

    Q4: returns `None`.

    Q5: re-invocation is the step-6 no-op.

    Q6: raises `ValueError` before any database operation when `caller`
    does not identify `acting_user_id`. Raises `TicketNotFoundError`
    before any other decision, then `TicketNotConfidentialError`, then
    `UserNotFoundError`. Audit, database, and flush exceptions propagate;
    the caller's rollback restores the grant and removes the event.
    """
    if caller.user_id != acting_user_id:
        raise ValueError("caller must identify the acting user.")

    target = await _lock_target_user(
        db, target_user, purpose=_TargetLockPurpose.ACCESS_GRANT
    )
    ticket = await lock_accessible_ticket(db, ticket_id, caller)
    if not ticket.is_confidential:
        raise TicketNotConfidentialError()
    if target is None:
        raise UserNotFoundError()
    grant_exists = (
        await db.execute(
            select(
                exists().where(
                    TicketAccessGrant.ticket_id == ticket.id,
                    TicketAccessGrant.user_id == target.id,
                )
            )
        )
    ).scalar_one()
    if not grant_exists:
        return

    await db.execute(
        delete(TicketAccessGrant).where(
            TicketAccessGrant.ticket_id == ticket.id,
            TicketAccessGrant.user_id == target.id,
        )
    )
    await TicketAuditLog.log_event(
        db,
        ticket_id=ticket.id,
        event_type=TicketAuditEventType.ACCESS_GRANT_REMOVED,
        user_id=acting_user_id,
        old_value=target.username,
    )


async def list_access_grants(
    db: AsyncSession, *, ticket_id: UUID, caller: TicketCaller
) -> list[AccessGrantProjection]:
    """List the explicit grants of one accessible confidential Ticket.

    Category B read (ticket-service.md, `list_access_grants`, ATR 16;
    tickets.md, List Access Grants, TicketAccessGrantResponse).

    Q1: `ticket_id` is the internal Ticket UUID of the preliminary SNTL
    resolution; `caller` is the request-resolved caller information.

    Q3: one SQL statement, and therefore one PostgreSQL snapshot, selects
    the parent Ticket under the canonical visibility predicate, LEFT
    JOINed to its grants and their current target and grantor Users,
    ordered by `granted_at` then target `user_id` (ascending). The grants
    use an alias, so the predicate's own grant branch stays correlated to
    the Ticket only. Creates no event, acquires no lock, and never commits
    or rolls back.

    Q4: returns the grant projections in that fixed order; an empty list
    only for an accessible confidential Ticket without grants. Inactive
    users are projected with `active = false`.

    Q6: raises `TicketNotFoundError` for a missing or inaccessible Ticket
    (never an empty list), then `TicketNotConfidentialError` for an
    accessible non-confidential Ticket. Database exceptions propagate.
    """
    statement = (
        select(
            Ticket.is_confidential,
            _LISTED_GRANT.granted_at,
            _GRANT_TARGET.id.label("target_id"),
            _GRANT_TARGET.username.label("target_username"),
            _GRANT_TARGET.full_name.label("target_full_name"),
            _GRANT_TARGET.active.label("target_active"),
            _GRANT_TARGET.bot.label("target_bot"),
            _GRANT_TARGET.avatar_url.label("target_avatar_url"),
            _GRANT_GRANTOR.id.label("grantor_id"),
            _GRANT_GRANTOR.username.label("grantor_username"),
            _GRANT_GRANTOR.full_name.label("grantor_full_name"),
            _GRANT_GRANTOR.active.label("grantor_active"),
            _GRANT_GRANTOR.bot.label("grantor_bot"),
            _GRANT_GRANTOR.avatar_url.label("grantor_avatar_url"),
        )
        .select_from(Ticket)
        .outerjoin(_LISTED_GRANT, _LISTED_GRANT.ticket_id == Ticket.id)
        .outerjoin(_GRANT_TARGET, _GRANT_TARGET.id == _LISTED_GRANT.user_id)
        .outerjoin(_GRANT_GRANTOR, _GRANT_GRANTOR.id == _LISTED_GRANT.granted_by_id)
        .where(Ticket.id == ticket_id, ticket_visibility_condition(caller))
        .order_by(_LISTED_GRANT.granted_at, _LISTED_GRANT.user_id)
    )
    rows = (await db.execute(statement)).all()
    if not rows:
        raise TicketNotFoundError()
    if not rows[0].is_confidential:
        raise TicketNotConfidentialError()
    return [
        AccessGrantProjection(
            user=TicketUserProjection(
                id=row.target_id,
                username=row.target_username,
                full_name=row.target_full_name,
                active=row.target_active,
                bot=row.target_bot,
                avatar_url=row.target_avatar_url,
            ),
            granted_at=row.granted_at,
            granted_by=TicketUserProjection(
                id=row.grantor_id,
                username=row.grantor_username,
                full_name=row.grantor_full_name,
                active=row.grantor_active,
                bot=row.grantor_bot,
                avatar_url=row.grantor_avatar_url,
            ),
        )
        for row in rows
        if row.granted_at is not None
    ]
