"""Request and response schemas for Tickets.

See `docs/features/tickets/tickets.md` (Response Schemas > TicketSummary
and TicketDetail, Shared Sub-Schemas > PriorityBasis and
PriorityEvidence, Endpoint -> Schema Mapping, List Tickets, Create Ticket,
Update Ticket, Title and Description, Set Severity Manual, Mark Ticket as
Duplicate, Set Confidentiality, Set Coordinated Release Date, Access Grant
Management and
TicketAccessGrantResponse) for the authoritative contract,
`docs/features/tickets/ticket-priority.md` (API Surface) for the priority
fields, and `docs/features/tickets/ticket-deadlines.md` (Actors and
Phases, Due Dates, Ticket Current Phase, API Surface) for the due-date and
current-phase semantics these OpenAPI descriptions convey to external
consumers.

A Ticket is identified only by its canonical `SNTL-{n}` identity
(`ticket_id`); a duplicate target only by `duplicate_of_ticket_id`. The
internal Ticket UUID is never serialized (`docs/api-spec.md`, Ticket
Identifier Resolution). Every enumerated value is serialized in
lowercase.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Annotated, Any, Final, Literal, Self
from uuid import UUID

from pydantic import MISSING, BaseModel, Field, field_validator, model_validator

from app.core.enums import (
    ExploitationLevel,
    SortOrder,
    TicketIgnoreReason,
    TicketSortField,
)
from app.core.identifiers import (
    CVE_ID_MAX_LENGTH,
    CVE_ID_PATTERN,
    TICKET_ID_MAX_LENGTH,
    TICKET_ID_PATTERN,
    TICKET_SEQUENCE_ID_MAX,
    parse_ticket_id,
)
from app.schemas.common import (
    PaginationMeta,
    SeverityValue,
    TicketStatusValue,
    UserReference,
    reject_whitespace_only,
)
from app.schemas.cve import CVEDetail, CVESummary
from app.schemas.package import CurrentPhaseValue, PackageDetail

type TicketPriorityValue = Literal["p1", "p2", "p3", "p4"]
type CurrentPhaseMilestoneValue = Literal["pending", "overdue"]
type UserTicketIgnoreReasonValue = Literal["not_shipped", "cve_rejected", "other"]
"""The ignore reasons that a user may choose (`USER_IGNORE_REASONS`;
tickets.md, Ignore Reason, Set by): a system-only reason is not a request
value."""

_CVE_ID_SCHEMA: dict[str, Any] = {
    "pattern": CVE_ID_PATTERN.pattern,
    "maxLength": CVE_ID_MAX_LENGTH,
}
"""The CVE-ID grammar of a request-body `cve_id`, published without being
enforced by the schema (`docs/api-spec.md`, Published Input Constraints):
the endpoint enforces it with `422 CVE_INVALID_FORMAT` and its precedence."""

DUPLICATE_OF_TICKET_ID_SCHEMA: dict[str, Any] = {
    "pattern": TICKET_ID_PATTERN.pattern,
    "maxLength": TICKET_ID_MAX_LENGTH,
}
"""The `SNTL-{n}` grammar and length bound of a `duplicate_of_ticket_id`
input, the Mark Ticket as Duplicate body member and the List Tickets filter,
published from the constants `validate_duplicate_of_ticket_id()` enforces
(`docs/api-spec.md`, Published Input Constraints). No keyword expresses the
range of `n`, which each description states."""


def validate_duplicate_of_ticket_id(value: str) -> str:
    """Accept a `duplicate_of_ticket_id` input only in the canonical
    `SNTL-{n}` grammar and range, parsed by the pure Core parser without
    trimming or normalization (`docs/api-spec.md`, Ticket Identifier
    Resolution). Raises `ValueError`, which validation reports as the
    global `422 VALIDATION_ERROR`, for any other value.

    Shared by the request-body member of Mark Ticket as Duplicate and the
    List Tickets filter (tickets.md), so both reject the same values.
    """
    if parse_ticket_id(value) is None:
        raise ValueError(
            "duplicate_of_ticket_id must be a canonical SNTL-{n} identifier."
        )
    return value


# Field descriptions shared by `TicketSummary` and `TicketDetail`, so the
# two representations cannot drift (docs/features/tickets/tickets.md,
# Response Schemas; docs/features/tickets/ticket-deadlines.md, Actors and
# Phases: the phases and actors are defined for external consumers).
_TICKET_ID_DESCRIPTION = "Canonical Ticket identity (`SNTL-{n}`)."
_STATUS_DESCRIPTION = (
    "Ticket status: `new`, `analysis`, `analyzed`, `resolved`, `ignored`, or "
    "`duplicated`."
)
_IGNORE_REASON_DESCRIPTION = (
    "Why the Ticket is ignored: `not_shipped` (SUSE ships none of the affected "
    "software), `cve_rejected` (the associated CVE is rejected), `cna_policy` "
    "(the CNA of the associated CVE is under the auto-ignore policy; set only "
    "by the system), or `other`; `null` unless `status` is `ignored`. Only "
    "`cve_rejected` reopens the Ticket automatically, when the rejection of "
    "its CVE is reverted."
)
_SEVERITY_DESCRIPTION = (
    "Resolved severity (the CVE severity for a Ticket with a CVE, otherwise "
    "the manual severity): `critical`, `high`, `medium`, `low`, or `none` "
    "(CVSS score 0.0, informational), or `null` when unresolved (no CVSS "
    "data and no manual severity set). `none` is distinct from `null`."
)
_PRIORITY_DESCRIPTION = (
    "Effective priority: `priority_override` when set, otherwise "
    "`priority_automatic`. `p1`-`p4`, or `null` when not yet prioritizable."
)
_PRIORITY_AUTOMATIC_DESCRIPTION = (
    "System-derived priority: `p1`-`p4`, or `null` when not yet prioritizable."
)
_PRIORITY_OVERRIDE_DESCRIPTION = (
    "Manual priority override: `p1`-`p4`, or `null` when no override is set."
)
_PRIORITY_OVERRIDE_BY_DESCRIPTION = (
    "Current profile of the user who set the current priority override, "
    "including `active = false` when deactivated; `null` when no override is "
    "set."
)
_PRIORITY_OVERRIDE_AT_DESCRIPTION = (
    "When the current priority override was set (UTC): the time of the change "
    "that set its current value, equal to the `created_at` of that change's "
    "`priority_changed` audit event; `null` when no override is set."
)
_PRIORITY_BASIS_DESCRIPTION = "What `priority_automatic` is based on."
_ASSIGNEE_DESCRIPTION = "Current assignee, or `null` if unassigned."
_TITLE_DESCRIPTION = (
    "The Ticket's own title, or `null` when it has none. When set, it "
    "represents the Ticket instead of `cve.title`; when `null`, `cve.title` "
    "does, if any. Plain text, returned exactly as stored."
)
_DESCRIPTION_DESCRIPTION = (
    "The Ticket's own description, or `null` when it has none. When set, it "
    "represents the Ticket instead of `cve.description`; when `null`, "
    "`cve.description` does, if any. Plain text, returned exactly as stored."
)
_DUPLICATE_OF_DESCRIPTION = (
    "Canonical identity (`SNTL-{n}`) of the Ticket this Ticket duplicates, or "
    "`null`. Only the identifier is exposed: following it applies ordinary "
    "accessibility and may return `404 TICKET_NOT_FOUND`."
)
_IS_CONFIDENTIAL_DESCRIPTION = "Whether the Ticket is confidential."
_COORDINATED_RELEASE_DESCRIPTION = (
    "Coordinated Release Date (embargo publication instant, UTC), or `null` when "
    "none is set. When set and an SLA applies, it is `release_due_at` and the "
    "due dates divide the window from `created_at` to it, also on a "
    "non-confidential Ticket that retains it."
)
_TRIAGE_DUE_DESCRIPTION = (
    "Due date (UTC) of the triage milestone, in which the VA (Vulnerability "
    "Analyst) decides affectedness; `null` when no SLA applies (Ticket "
    "`ignored` or `duplicated`, or severity `none`). The due dates divide the "
    "window from `created_at` to the Coordinated Release Date when one is set "
    "(`coordinated_release_at`), otherwise the SLA window."
)
_SUBMISSION_DUE_DESCRIPTION = (
    "Due date (UTC) of the submission milestone, in which the maintainer "
    "prepares the fix and submits it: a submission request (SR) in IBS, or a "
    "pull request that carries the fix for a Git track."
)
_UM_DUE_DESCRIPTION = (
    "Due date (UTC) of the UM milestone, in which the UM (SUSE maintenance "
    "update team) prepares the maintenance update: a release request (RR) in "
    "IBS, or a pull request to the codestream repository for a Git track."
)
_QA_DUE_DESCRIPTION = (
    "Due date (UTC) of the QA milestone, in which QA (quality assurance) "
    "tests the maintenance update before publication; currently equal to "
    "`release_due_at`."
)
_RELEASE_DUE_DESCRIPTION = (
    "Final deadline (UTC) by which the update must be released; `null` when no "
    "SLA applies, otherwise the Coordinated Release Date when one is set and "
    "the SLA deadline when none is; currently equal to `qa_due_at`."
)
_CURRENT_PHASE_DESCRIPTION = (
    "Earliest open remediation phase of the Ticket among the phases that "
    "Sentinel observes: `triage` (the VA, Vulnerability Analyst, decides "
    "affectedness) while the Ticket is `new` or `analysis`; otherwise "
    "`submission` (the maintainer submits the fix), `um` (the UM, SUSE "
    "maintenance update team, prepares the maintenance update), or `qa` (QA, "
    "quality assurance, tests the update before publication) when the Ticket "
    "is not `resolved` and at least one track has that milestone `pending` "
    "or `overdue`. A phase that a track reports as `null` (not observable) "
    "does not hold it back. `null` when no SLA applies (Ticket `ignored` or "
    "`duplicated`, or severity `none`). Otherwise `done` when the Ticket is "
    "`resolved`, or when no phase is open and no track has a `null` "
    "milestone; `null` when no phase is open, the Ticket is not `resolved`, "
    "and a track has a `null` milestone. Unlike a track's `current_phase`, "
    "it takes `triage` from the Ticket status."
)
_CURRENT_PHASE_MILESTONE_DESCRIPTION = (
    "Milestone status of `current_phase`: `overdue` when the Ticket matches "
    "the `overdue` filter value of its current phase (the phase is not "
    "completed and its due date is past), otherwise `pending`; `null` when "
    "`current_phase` is `done` or `null`. A milestone `pending` is unrelated "
    "to `delivery_status = pending`."
)
_CREATED_AT_DESCRIPTION = "Creation timestamp (UTC)."
_UPDATED_AT_DESCRIPTION = "Last modification timestamp (UTC)."


# Request-member descriptions of the Ticket's own text, shared by Create
# Ticket and Update Ticket (tickets.md, Title and Description). The lengths
# are published as `minLength`/`maxLength`; no `pattern` expresses the
# whitespace rule exactly, so the description states it (`docs/api-spec.md`,
# Published Input Constraints).
_TITLE_REQUEST_DESCRIPTION = (
    "The Ticket's own title: 1-256 characters, not whitespace-only (as Python "
    "`str.strip()`), not trimmed. Stored and returned exactly as sent, as "
    "plain text; when set, it represents the Ticket instead of the title of "
    "its CVE."
)
_DESCRIPTION_REQUEST_DESCRIPTION = (
    "The Ticket's own description: 1-4096 characters, not whitespace-only (as "
    "Python `str.strip()`), not trimmed. Stored and returned exactly as sent, "
    "as plain text; when set, it represents the Ticket instead of the "
    "description of its CVE."
)


_CRD_OUT_OF_RANGE: Final = (
    "coordinated_release_at is out of the representable datetime range."
)
_UNSTORABLE_INSTANT: Final = datetime.max.replace(tzinfo=UTC)
"""The instant that asyncpg stores as `infinity` and reads back naive."""


def parse_coordinated_release_at(value: object) -> datetime | None:
    """Parse a Coordinated Release Date request value (tickets.md, Create
    Ticket, Set Coordinated Release Date).

    Shared by every request field carrying a CRD so that all endpoints
    accept exactly the same inputs. Accepts only an ISO 8601 date-time
    string (or `null`); interprets a naive value as UTC and converts an
    offset to UTC (`docs/conventions.md`, Timestamps & Timezones). A date
    without a time component, a number, and any other non-string input
    are rejected, so no implicit midnight or Unix timestamp
    interpretation applies. The last microsecond of year 9999, which the
    database driver stores as `infinity`, is outside the representable
    range like an instant whose UTC conversion overflows. Errors raise
    `ValueError`, rendered as the global `422 VALIDATION_ERROR`.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("coordinated_release_at must be an ISO 8601 datetime string.")
    try:
        date.fromisoformat(value)
    except ValueError:
        pass
    else:
        raise ValueError("coordinated_release_at must include a time component.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(
            "coordinated_release_at must be a valid ISO 8601 datetime."
        ) from exc
    try:
        instant = (
            parsed.replace(tzinfo=UTC)
            if parsed.tzinfo is None
            else parsed.astimezone(UTC)
        )
    except OverflowError as exc:
        raise ValueError(_CRD_OUT_OF_RANGE) from exc
    if instant == _UNSTORABLE_INSTANT:
        raise ValueError(_CRD_OUT_OF_RANGE)
    return instant


type SSVCExploitationEvidenceValue = Literal["active", "poc"]
"""The SSVC exploitation values that decide a level (ticket-priority.md,
Exploitation Level): the subset of `SSVCExploitation` without `none`."""


class KEVPriorityEvidence(BaseModel):
    """Deciding evidence: the CISA KEV catalog entry of the CVE."""

    kind: Literal["kev"]
    value: date = Field(description="`date_added` of the CVE's CISA KEV catalog entry.")


class SSVCExploitationPriorityEvidence(BaseModel):
    """Deciding evidence: the CISA SSVC exploitation decision point."""

    kind: Literal["ssvc_exploitation"]
    value: SSVCExploitationEvidenceValue = Field(
        description="CISA SSVC exploitation decision point: `active` or `poc`."
    )


class EPSSPercentilePriorityEvidence(BaseModel):
    """Deciding evidence: the FIRST EPSS percentile of the CVE."""

    kind: Literal["epss_percentile"]
    value: float = Field(
        description=(
            "FIRST EPSS percentile rank (0.0-1.0), at or above the threshold "
            "of the `likely` level."
        )
    )


type PriorityEvidence = Annotated[
    KEVPriorityEvidence
    | SSVCExploitationPriorityEvidence
    | EPSSPercentilePriorityEvidence,
    Field(discriminator="kind"),
]
"""One piece of deciding evidence, discriminated by `kind`
(docs/features/tickets/tickets.md, PriorityEvidence)."""


class PriorityBasis(BaseModel):
    """What the automatic priority of a Ticket is based on.

    See `docs/features/tickets/tickets.md` (PriorityBasis) and
    `docs/features/tickets/ticket-priority.md` (Automatic Priority Basis).
    The Decision Table cell of `severity` and `exploitation` is the
    `priority_automatic` of the same response.
    """

    severity: SeverityValue | None = Field(
        description=(
            "Resolved severity that selects the Decision Table column: "
            "`critical`, `high`, `medium`, `low`, or `none`, or `null` when "
            "unresolved. Equal to the Ticket's `severity`."
        )
    )
    exploitation: ExploitationLevel = Field(
        description=(
            "Exploitation level that selects the Decision Table row: `kev` "
            "(listed in CISA KEV), `active` (SSVC exploitation `active`), "
            "`likely` (SSVC exploitation `poc` or a high EPSS percentile), or "
            "`unknown`."
        )
    )
    evidence: list[PriorityEvidence] = Field(
        description=(
            "Persisted evidence that decided `exploitation`, ordered `kev`, "
            "`ssvc_exploitation`, `epss_percentile`; empty when "
            "`exploitation` is `unknown`."
        )
    )


class TicketSummary(BaseModel):
    """Compact Ticket representation returned by the list endpoint.

    Provides enough information for table views without the package
    tree: `package_names` replaces it with the included package names.
    It carries the Ticket's own `title` but neither the Ticket's
    description nor, in `cve`, the CVE's (`docs/features/tickets/tickets.md`,
    Title and Description, No description in a list).
    """

    ticket_id: str = Field(description=_TICKET_ID_DESCRIPTION, examples=["SNTL-42"])
    status: TicketStatusValue = Field(description=_STATUS_DESCRIPTION)
    ignore_reason: TicketIgnoreReason | None = Field(
        description=_IGNORE_REASON_DESCRIPTION
    )
    severity: SeverityValue | None = Field(description=_SEVERITY_DESCRIPTION)
    priority: TicketPriorityValue | None = Field(description=_PRIORITY_DESCRIPTION)
    priority_automatic: TicketPriorityValue | None = Field(
        description=_PRIORITY_AUTOMATIC_DESCRIPTION
    )
    priority_override: TicketPriorityValue | None = Field(
        description=_PRIORITY_OVERRIDE_DESCRIPTION
    )
    priority_override_by: UserReference | None = Field(
        description=_PRIORITY_OVERRIDE_BY_DESCRIPTION
    )
    priority_override_at: datetime | None = Field(
        description=_PRIORITY_OVERRIDE_AT_DESCRIPTION
    )
    priority_automatic_basis: PriorityBasis = Field(
        description=_PRIORITY_BASIS_DESCRIPTION
    )
    assignee: UserReference | None = Field(description=_ASSIGNEE_DESCRIPTION)
    title: str | None = Field(description=_TITLE_DESCRIPTION)
    cve: CVESummary | None = Field(
        description="Summary of the associated CVE, or `null` if no CVE."
    )
    duplicate_of_ticket_id: str | None = Field(
        description=_DUPLICATE_OF_DESCRIPTION, examples=["SNTL-7"]
    )
    is_confidential: bool = Field(description=_IS_CONFIDENTIAL_DESCRIPTION)
    coordinated_release_at: datetime | None = Field(
        description=_COORDINATED_RELEASE_DESCRIPTION
    )
    triage_due_at: datetime | None = Field(description=_TRIAGE_DUE_DESCRIPTION)
    submission_due_at: datetime | None = Field(description=_SUBMISSION_DUE_DESCRIPTION)
    um_due_at: datetime | None = Field(description=_UM_DUE_DESCRIPTION)
    qa_due_at: datetime | None = Field(description=_QA_DUE_DESCRIPTION)
    release_due_at: datetime | None = Field(description=_RELEASE_DUE_DESCRIPTION)
    current_phase: CurrentPhaseValue | None = Field(
        description=_CURRENT_PHASE_DESCRIPTION
    )
    current_phase_milestone: CurrentPhaseMilestoneValue | None = Field(
        description=_CURRENT_PHASE_MILESTONE_DESCRIPTION
    )
    package_names: list[str] = Field(
        description=(
            "Exact-deduplicated names of the directly included packages, "
            "ordered by ascending Unicode code point. Product lifecycle "
            "actionability does not remove an included package name."
        ),
        examples=[["curl", "openssl-3"]],
    )
    created_at: datetime = Field(description=_CREATED_AT_DESCRIPTION)
    updated_at: datetime = Field(description=_UPDATED_AT_DESCRIPTION)


class TicketListResponse(BaseModel):
    """Response body for `GET /api/v1/tickets` (paginated)."""

    data: list[TicketSummary]
    meta: PaginationMeta


class TicketAssigneeListResponse(BaseModel):
    """Response body for `GET /api/v1/tickets/assignees` (paginated;
    tickets.md, List Ticket Assignees): the current User reference of each
    user who is the assignee of a Ticket visible to the caller, ordered by
    `username` in Unicode code-point order."""

    data: list[UserReference]
    meta: PaginationMeta


class TicketListQuery(BaseModel):
    """Query parameters for `GET /api/v1/tickets` (tickets.md, List
    Tickets).

    The repeatable enum filters (`status`, `ignore_reason`, `severity`,
    `priority`, `overdue`, `current_phase`) are intentionally raw
    `list[str]`: an
    invalid value is
    silently dropped rather than rejected (`docs/api-spec.md`, Enum
    Filter Validation), and an empty list means the filter was omitted.
    `sort_by` and `sort_order` are typed, so an invalid value is the
    global `422 VALIDATION_ERROR` (Sort Parameter Validation). String
    parameters share the global 500-character limit;
    `duplicate_of_ticket_id` arrives already validated as a canonical
    `SNTL-{n}` (`validate_duplicate_of_ticket_id()`), and each `cna` value
    as a hyphenated UUID (`validate_cna_org_id_filter()`). The boolean
    embargo filters are `None` when omitted (no filter).
    """

    search: str | None = None
    status: list[str] = Field(default_factory=list)
    ignore_reason: list[str] = Field(default_factory=list)
    cna: list[str] = Field(default_factory=list)
    assignee: str | None = None
    severity: list[str] = Field(default_factory=list)
    priority: list[str] = Field(default_factory=list)
    overdue: list[str] = Field(default_factory=list)
    current_phase: list[str] = Field(default_factory=list)
    maintainer: str | None = None
    product: str | None = None
    track: str | None = None
    duplicate_of_ticket_id: str | None = None
    is_confidential: bool | None = None
    coordinated_release_passed: bool | None = None
    page: int = Field(default=1, ge=1, le=2_147_483_647)
    per_page: int = Field(default=20, ge=1, le=100)
    sort_by: TicketSortField = TicketSortField.CREATED_AT
    sort_order: SortOrder = SortOrder.DESC


class TicketDetail(BaseModel):
    """Full Ticket representation for the detail endpoint and every
    mutation endpoint returning a Ticket.

    Replaces the compact `package_names` of list views with the complete
    package tree and uses expanded CVE data. Each package names its
    maintainers.
    """

    ticket_id: str = Field(description=_TICKET_ID_DESCRIPTION, examples=["SNTL-42"])
    status: TicketStatusValue = Field(description=_STATUS_DESCRIPTION)
    ignore_reason: TicketIgnoreReason | None = Field(
        description=_IGNORE_REASON_DESCRIPTION
    )
    severity: SeverityValue | None = Field(description=_SEVERITY_DESCRIPTION)
    priority: TicketPriorityValue | None = Field(description=_PRIORITY_DESCRIPTION)
    priority_automatic: TicketPriorityValue | None = Field(
        description=_PRIORITY_AUTOMATIC_DESCRIPTION
    )
    priority_override: TicketPriorityValue | None = Field(
        description=_PRIORITY_OVERRIDE_DESCRIPTION
    )
    priority_override_by: UserReference | None = Field(
        description=_PRIORITY_OVERRIDE_BY_DESCRIPTION
    )
    priority_override_at: datetime | None = Field(
        description=_PRIORITY_OVERRIDE_AT_DESCRIPTION
    )
    priority_automatic_basis: PriorityBasis = Field(
        description=_PRIORITY_BASIS_DESCRIPTION
    )
    assignee: UserReference | None = Field(description=_ASSIGNEE_DESCRIPTION)
    title: str | None = Field(description=_TITLE_DESCRIPTION)
    description: str | None = Field(description=_DESCRIPTION_DESCRIPTION)
    cve: CVEDetail | None = Field(
        description="Expanded data of the associated CVE, or `null` if no CVE."
    )
    duplicate_of_ticket_id: str | None = Field(
        description=_DUPLICATE_OF_DESCRIPTION, examples=["SNTL-7"]
    )
    is_confidential: bool = Field(description=_IS_CONFIDENTIAL_DESCRIPTION)
    coordinated_release_at: datetime | None = Field(
        description=_COORDINATED_RELEASE_DESCRIPTION
    )
    triage_due_at: datetime | None = Field(description=_TRIAGE_DUE_DESCRIPTION)
    submission_due_at: datetime | None = Field(description=_SUBMISSION_DUE_DESCRIPTION)
    um_due_at: datetime | None = Field(description=_UM_DUE_DESCRIPTION)
    qa_due_at: datetime | None = Field(description=_QA_DUE_DESCRIPTION)
    release_due_at: datetime | None = Field(description=_RELEASE_DUE_DESCRIPTION)
    current_phase: CurrentPhaseValue | None = Field(
        description=_CURRENT_PHASE_DESCRIPTION
    )
    current_phase_milestone: CurrentPhaseMilestoneValue | None = Field(
        description=_CURRENT_PHASE_MILESTONE_DESCRIPTION
    )
    packages: list[PackageDetail] = Field(
        description=(
            "Complete package/track/Product tree, including excluded and "
            "non-actionable records, ordered by `package_name` (Unicode code "
            "point). Each package lists its maintainers."
        )
    )
    created_at: datetime = Field(description=_CREATED_AT_DESCRIPTION)
    updated_at: datetime = Field(description=_UPDATED_AT_DESCRIPTION)


class TicketDetailResponse(BaseModel):
    """Response body for `GET /api/v1/tickets/{ticket_id}`."""

    data: TicketDetail


class TicketSeverityUpdateRequest(BaseModel):
    """Request body of `PATCH /api/v1/tickets/{ticket_id}/severity`.

    See `docs/features/tickets/tickets.md` (Set Severity Manual). The single
    field is required and nullable (`docs/api-spec.md`, Partial Update
    Semantics: single-field PATCH): a lowercase label sets the manual
    severity, while JSON `null` clears it. An omitted field or any other
    value fails with the global `422 VALIDATION_ERROR`.
    """

    severity: SeverityValue | None = Field(
        description=(
            "Manual severity: `critical`, `high`, `medium`, `low`, or `none` "
            "(CVSS score 0.0, informational) sets the value; JSON `null` clears "
            "it (unresolved). Required."
        ),
        examples=["high", None],
    )


class TicketPriorityUpdateRequest(BaseModel):
    """Request body of `PATCH /api/v1/tickets/{ticket_id}/priority`.

    See `docs/features/tickets/tickets.md` (Set Priority Override). The
    single field is required and nullable (`docs/api-spec.md`, Partial
    Update Semantics: single-field PATCH): a lowercase level sets or
    changes the override, while JSON `null` clears it. An omitted field
    or any other value fails with the global `422 VALIDATION_ERROR`.
    """

    priority: TicketPriorityValue | None = Field(
        description=(
            "Manual priority override: `p1`, `p2`, `p3`, or `p4` sets it; JSON "
            "`null` clears it and returns the Ticket to its automatic priority. "
            "Required."
        ),
        examples=["p2", None],
    )


class TicketAssigneeUpdateRequest(BaseModel):
    """Request body of `PATCH /api/v1/tickets/{ticket_id}/assignee`.

    See `docs/features/tickets/tickets.md` (Assign Ticket). `user_id` is
    required and nullable (`docs/api-spec.md`, Partial Update Semantics:
    single-field PATCH). A UUID-or-username string (User Identifier
    Resolution) assigns or reassigns the Ticket; the service locks the
    target before the Ticket but reports its absence only after
    locked-current Ticket accessibility. JSON `null` clears the caller's
    own assignment (tickets.md, Self-Unassignment). An omitted field or a
    value of another type fails with the global `422 VALIDATION_ERROR`.

    `expected_assignee_id` is optional and nullable, and its omission
    differs from every value, so it defaults to `MISSING`
    (`docs/conventions.md`, Omitted Values) and is published without a
    default. It is a condition of the request, not a field to change
    (`docs/api-spec.md`, Partial Update Semantics): the service compares
    it with the locked-current assignee. It is typed as a UUID and never
    resolved, so a username fails with the global `422 VALIDATION_ERROR`
    (`docs/api-spec.md`, User Identifier Resolution).
    """

    user_id: str | None = Field(
        description=(
            "Target user: UUID or exact username. The user must be eligible to "
            "be the assignee of the Ticket: active, not a bot account, holding "
            "`triage_ticket`, and with scope `all` when the Ticket is "
            "confidential. JSON `null` unassigns the "
            "caller, who must be the current assignee. Required."
        ),
        examples=["jdoe", None],
    )
    expected_assignee_id: UUID | MISSING | None = Field(
        default=MISSING,
        description=(
            "The assignee that the client expects the Ticket to have: the "
            "`id` of the `assignee` that it last read, or JSON `null` for a "
            "Ticket that it read without an assignee. When it differs from the "
            "current assignee, the request fails with `409 "
            "TICKET_ASSIGNEE_CHANGED` and changes nothing, unless the request "
            "is an idempotent success (the target already is the assignee, or "
            "`user_id` is `null` and the Ticket has no assignee). Omitted: no "
            "check. Only a UUID is accepted, compared by value and never looked "
            "up: a username fails validation, and a UUID of no user is a "
            "mismatch."
        ),
        examples=["01994c20-7c00-7000-8000-000000000003", None],
    )


class TicketIgnoreRequest(BaseModel):
    """Request body of `POST /api/v1/tickets/{ticket_id}/ignore`.

    See `docs/features/tickets/tickets.md` (Ignore Ticket, Ignore Reason).
    `reason` is required and typed with the reasons that a user may choose,
    so an omitted member, `null`, or any other value fails with the global
    `422 VALIDATION_ERROR`. Whether `cve_rejected` applies depends on the
    stored CVE state, which the service decides
    (`409 TICKET_CVE_NOT_REJECTED`).
    """

    reason: UserTicketIgnoreReasonValue = Field(
        description=(
            "Why the Ticket is ignored: `not_shipped` (SUSE ships none of the "
            "affected software; software that SUSE ships but the issue does "
            "not affect is recorded with `not_affected` tracks instead), "
            "`cve_rejected` (the associated CVE is rejected; accepted only "
            "while the Ticket has a CVE whose `cve_state` is `rejected`), or "
            "`other`. Required."
        ),
        examples=["not_shipped"],
    )


class TicketDuplicateRequest(BaseModel):
    """Request body of `POST /api/v1/tickets/{ticket_id}/duplicate`.

    See `docs/features/tickets/tickets.md` (Mark Ticket as Duplicate) and
    `docs/api-spec.md` (Ticket Identifier Resolution): a request-body
    Ticket field uses the canonical `SNTL-{n}` grammar with ordinary
    Pydantic semantics, so a missing, `null`, non-string, or malformed
    value (lowercase prefix, whitespace, zero padding, overflow, a
    Ticket UUID, ...) fails with the global `422 VALIDATION_ERROR`. A
    well-formed target that is missing or inaccessible is a
    `404 TICKET_NOT_FOUND` decided by the service, not here. The Core
    parser enforces the grammar, including the range that no pattern
    expresses; the field publishes the pattern and the length bound
    (`docs/api-spec.md`, Published Input Constraints).
    """

    duplicate_of_ticket_id: str = Field(
        description=(
            "Canonical identity (`SNTL-{n}`) of the target Ticket, which must "
            f"not itself be Duplicated; `n` is at most {TICKET_SEQUENCE_ID_MAX}. "
            "Malformed syntax fails validation; a missing or inaccessible "
            "target returns `404 TICKET_NOT_FOUND`. Required."
        ),
        examples=["SNTL-42"],
        json_schema_extra=DUPLICATE_OF_TICKET_ID_SCHEMA,
    )

    @field_validator("duplicate_of_ticket_id")
    @classmethod
    def _canonical_ticket_id(cls, value: str) -> str:
        """Accept only the canonical grammar and range."""
        return validate_duplicate_of_ticket_id(value)


class TicketAssociateCVERequest(BaseModel):
    """Request body of `POST /api/v1/tickets/{ticket_id}/associate-cve`.

    See `docs/features/tickets/tickets.md` (Associate CVE). `cve_id` is
    required and carries no enforced schema constraint, so any string —
    including an empty or over-length one — reaches the endpoint's
    `422 CVE_INVALID_FORMAT` check; the grammar is only published
    (`_CVE_ID_SCHEMA`). A missing, `null`, or non-string value fails with
    the global `422 VALIDATION_ERROR`.
    """

    cve_id: str = Field(
        description=(
            "CVE identifier to associate (e.g. `CVE-2024-1234`), matching "
            f"`{CVE_ID_PATTERN.pattern}` with at most {CVE_ID_MAX_LENGTH} "
            "characters; otherwise `422 CVE_INVALID_FORMAT`. An unknown CVE is "
            "created as a placeholder record. Required."
        ),
        examples=["CVE-2024-1234"],
        json_schema_extra=_CVE_ID_SCHEMA,
    )


class TicketCreateRequest(BaseModel):
    """Request body of `POST /api/v1/tickets`.

    See `docs/features/tickets/tickets.md` (Create Ticket). Every field is
    optional. `cve_id` carries no enforced schema constraint, so any string —
    including an empty or over-length one — reaches the endpoint's
    `422 CVE_INVALID_FORMAT` check after the `manage_confidentiality`
    check; the grammar is only published on its string alternative
    (`_CVE_ID_SCHEMA`). An omitted `is_confidential` stays
    `MISSING` (`docs/conventions.md`, Omitted Values), distinct from an
    explicit `false`, because the field-level `manage_confidentiality`
    check is presence-based; it creates a non-confidential Ticket. The
    field accepts only a JSON boolean (`docs/api-spec.md`, JSON Request
    Body Scalar Types). A non-null `coordinated_release_at` without
    `is_confidential: true` fails with the global `422 VALIDATION_ERROR`.
    `title` and `description` are nullable, and omitting either equals
    sending `null`; an empty, whitespace-only, or over-length string fails
    with the global `422 VALIDATION_ERROR`.
    """

    title: str | None = Field(
        default=None,
        min_length=1,
        max_length=256,
        description=(
            f"{_TITLE_REQUEST_DESCRIPTION} Accepted with and without `cve_id`. "
            "Omitted or `null` creates the Ticket without a title."
        ),
        examples=["Fictional authentication bypass in fictional-openssh"],
    )
    description: str | None = Field(
        default=None,
        min_length=1,
        max_length=4096,
        description=(
            f"{_DESCRIPTION_REQUEST_DESCRIPTION} Omitted or `null` creates the "
            "Ticket without a description."
        ),
        examples=["Reported privately by a fictional researcher."],
    )
    cve_id: Annotated[str, Field(json_schema_extra=_CVE_ID_SCHEMA)] | None = Field(
        default=None,
        description=(
            "CVE identifier to associate (e.g. `CVE-2024-1234`), matching "
            f"`{CVE_ID_PATTERN.pattern}` with at most {CVE_ID_MAX_LENGTH} "
            "characters; otherwise `422 CVE_INVALID_FORMAT`. An empty string is "
            "rejected the same way: omit the field or send `null` for no CVE. An "
            "unknown CVE is created as a placeholder record."
        ),
        examples=["CVE-2024-1234"],
    )
    severity: SeverityValue | None = Field(
        default=None,
        description=(
            "Initial manual severity: `critical`, `high`, `medium`, `low`, or "
            "`none` (CVSS score 0.0, informational). Omitted or `null` leaves "
            "it unresolved. Not allowed together with `cve_id` (`409 "
            "TICKET_SEVERITY_DERIVED`): severity is then derived from CVSS."
        ),
        examples=["high"],
    )
    is_confidential: bool | MISSING = Field(
        default=MISSING,
        strict=True,
        description=(
            "Create the Ticket as confidential. When present (`true` or "
            "`false`), the caller also needs the `manage_confidentiality` "
            "capability; otherwise `403 AUTH_INSUFFICIENT_PERMISSION`. "
            "Omitted: the Ticket is not confidential and the capability is "
            "not checked."
        ),
        examples=[True],
    )
    coordinated_release_at: datetime | None = Field(
        default=None,
        description=(
            "Initial Coordinated Release Date (embargo publication instant), "
            "an ISO 8601 date-time. Accepted only with `is_confidential: "
            "true`. A value without a UTC offset is interpreted as UTC; an "
            "offset is converted to UTC. A value before the creation instant "
            "of the Ticket is rejected with "
            "`422 TICKET_COORDINATED_RELEASE_BEFORE_CREATION`. The latest "
            "accepted instant is `9999-12-31T23:59:59.999998Z`. Omitted or "
            "`null` creates the Ticket without a CRD."
        ),
        examples=["2026-10-06T14:00:00Z"],
    )

    _check_text = field_validator("title", "description")(reject_whitespace_only)

    @field_validator("coordinated_release_at", mode="before")
    @classmethod
    def _parse_coordinated_release_at(cls, value: object) -> datetime | None:
        return parse_coordinated_release_at(value)

    @model_validator(mode="after")
    def _crd_requires_confidential_creation(self) -> Self:
        if self.coordinated_release_at is not None and self.is_confidential is not True:
            raise ValueError(
                "coordinated_release_at requires is_confidential to be true."
            )
        return self


class TicketUpdateRequest(BaseModel):
    """Request body of `PATCH /api/v1/tickets/{ticket_id}`.

    See `docs/features/tickets/tickets.md` (Update Ticket, Title and
    Description). Partial update (`docs/api-spec.md`, Partial Update
    Semantics): an omitted member stays `MISSING` and keeps the stored
    value, JSON `null` clears it, and a string sets or replaces it; both
    members are nullable and published without a default. A body without
    either member, or an empty, whitespace-only, or over-length string,
    fails with the global `422 VALIDATION_ERROR`.
    """

    title: str | MISSING | None = Field(
        default=MISSING,
        min_length=1,
        max_length=256,
        description=(
            f"{_TITLE_REQUEST_DESCRIPTION} Omitted keeps the title; `null` "
            "clears it, so that the title of the CVE, if any, represents the "
            "Ticket."
        ),
        examples=["Fictional heap overflow in fictional-libarchive", None],
    )
    description: str | MISSING | None = Field(
        default=MISSING,
        min_length=1,
        max_length=4096,
        description=(
            f"{_DESCRIPTION_REQUEST_DESCRIPTION} Omitted keeps the description; "
            "`null` clears it."
        ),
        examples=["Reported by a fictional researcher."],
    )

    _check_text = field_validator("title", "description")(reject_whitespace_only)

    @model_validator(mode="after")
    def _require_at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided.")
        return self


class TicketConfidentialityUpdateRequest(BaseModel):
    """Request body of `PATCH /api/v1/tickets/{ticket_id}/confidentiality`.

    See `docs/features/tickets/tickets.md` (Set Confidentiality). The
    single field is required and non-nullable (`docs/api-spec.md`, Partial
    Update Semantics: single-field PATCH; `Ticket.is_confidential` is
    non-nullable). An omitted field, `null`, or any value other than a
    JSON boolean (`docs/api-spec.md`, JSON Request Body Scalar Types)
    fails with the global `422 VALIDATION_ERROR`.
    """

    is_confidential: bool = Field(
        strict=True,
        description=(
            "Requested confidentiality. `false` on a confidential Ticket "
            "declassifies it and deletes every explicit access grant; `true` "
            "never recreates grants. The same value as the current one is a "
            "no-op. Required."
        ),
        examples=[False],
    )


class TicketCoordinatedReleaseDateUpdateRequest(BaseModel):
    """Request body of
    `PATCH /api/v1/tickets/{ticket_id}/coordinated-release-date`.

    See `docs/features/tickets/tickets.md` (Set Coordinated Release Date).
    The single field is required and nullable (`docs/api-spec.md`, Partial
    Update Semantics: single-field PATCH): an ISO 8601 date-time sets or
    replaces the CRD, JSON `null` clears it. The value is parsed by the
    shared `parse_coordinated_release_at()`, so it accepts exactly the
    inputs of `POST /api/v1/tickets`. An omitted field or a non-datetime
    value fails with the global `422 VALIDATION_ERROR`.
    """

    coordinated_release_at: datetime | None = Field(
        description=(
            "Coordinated Release Date (embargo publication instant), an ISO "
            "8601 date-time, or JSON `null` to clear it. A value without a UTC "
            "offset is interpreted as UTC; an offset is converted to UTC. A "
            "past instant is accepted when it is not before the Ticket's "
            "`created_at` (otherwise "
            "`422 TICKET_COORDINATED_RELEASE_BEFORE_CREATION`). The latest "
            "accepted instant is `9999-12-31T23:59:59.999998Z`. Required."
        ),
        examples=["2026-10-06T14:00:00Z", None],
    )

    @field_validator("coordinated_release_at", mode="before")
    @classmethod
    def _parse_coordinated_release_at(cls, value: object) -> datetime | None:
        return parse_coordinated_release_at(value)


class TicketAccessGrantRequest(BaseModel):
    """Request body of `POST /api/v1/tickets/{ticket_id}/access`.

    See `docs/features/tickets/tickets.md` (Grant Access). `user` is a
    required, non-nullable UUID-or-username string (`docs/api-spec.md`,
    User Identifier Resolution), passed unchanged to the service, which
    locks the target before the Ticket but reports its absence only after
    locked-current Ticket accessibility and the confidentiality guard. An
    omitted, `null`, or non-string field fails with the global
    `422 VALIDATION_ERROR`.
    """

    user: str = Field(
        description=(
            "Target user: UUID or exact username. Creating a new grant "
            "requires an active user; an existing grant is returned unchanged "
            "even when its user is inactive. Required."
        ),
        examples=["jdoe"],
    )


class TicketAccessGrantResponse(BaseModel):
    """One explicit access grant (`docs/features/tickets/tickets.md`,
    TicketAccessGrantResponse).

    Both user references are complete current profiles (`docs/api-spec.md`,
    User References in Responses): a deactivated user is projected with
    `active = false`, and neither inactivity nor reactivation rewrites the
    grant's provenance.
    """

    user: UserReference = Field(
        description=(
            "Current profile of the user holding the grant, including "
            "`active = false` when deactivated."
        )
    )
    granted_at: datetime = Field(description="Original grant creation time (UTC).")
    granted_by: UserReference = Field(
        description="Current profile of the user who created the grant."
    )


class TicketAccessGrantDataResponse(BaseModel):
    """Response body of `POST /api/v1/tickets/{ticket_id}/access`."""

    data: TicketAccessGrantResponse


class TicketAccessGrantListResponse(BaseModel):
    """Response body of `GET /api/v1/tickets/{ticket_id}/access`.

    Unpaginated (no `meta`): explicit grants per Ticket are a bounded
    dataset. Items are in the fixed order `granted_at ASC, user.id ASC`,
    which is not client-configurable.
    """

    data: list[TicketAccessGrantResponse]


class TicketConvergenceDispatchResponse(BaseModel):
    """The accepted Ticket convergence rerun
    (`docs/features/tickets/tickets.md`, TicketConvergenceDispatchResponse).

    `task_id` is correlation data only: not a durable run resource, with
    no status or progress endpoint, and not a `FetcherRun` identifier.
    """

    ticket_id: str = Field(
        description="Canonical external identity of the accessible Ticket.",
        examples=["SNTL-42"],
    )
    task_id: str = Field(
        description=(
            "Transient Celery ID of the newly published root convergence task."
        ),
        examples=["01994c20-7c00-7000-8000-000000000002"],
    )


class TicketConvergenceDispatchDataResponse(BaseModel):
    """Response body of `POST /api/v1/tickets/{ticket_id}/rerun-reactivation`."""

    data: TicketConvergenceDispatchResponse
