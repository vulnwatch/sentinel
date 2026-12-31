# Ticket Deadlines

## Purpose

Define the internal **remediation SLA** of a Ticket and the cumulative
**milestones** that divide its deadline window among the actors who produce a
security update. Each actor starts from the previous actor's output, so without
per-actor milestones an early actor could consume the complete window and leave
later actors with little time.

This specification is the authoritative source for the SLA tiers, the phase
shares, the due-date formula, the per-track milestone completion,
applicability, and status rules, the track and Ticket `current_phase`, the
`overdue` and `current_phase` list filters, the due-date sort fields and the
current due date, and the pure functions and read-query ownership that
implement them. The Coordinated Release Date (CRD), owned by
[tickets.md](tickets.md#coordinated-release-date), replaces the SLA deadline
of a Ticket that has a CRD: the phases of that Ticket then divide the window
up to the CRD ([Coordinated Release Window](#coordinated-release-window)).

## Actors and Phases

| Phase | Actor | Work completed in the phase |
|---|---|---|
| `triage` | VA (Vulnerability Analyst) | Decides the affectedness of the track |
| `submission` | Maintainer | Prepares the fix and submits it: a submission request (SR) in IBS, or a pull request that carries the fix for a Git track |
| `um` | UM (the SUSE maintenance update team) | Prepares the maintenance update: a release request (RR) in IBS, or a pull request to the codestream repository for a Git track |
| `qa` | QA (quality assurance) | Tests the maintenance update; the update is then published to the Products |

The phase identifiers are exactly `triage`, `submission`, `um`, and `qa`, in
this order. The Pydantic response schemas MUST describe the phases and define
VA, maintainer, UM, and QA in `Field(description=...)`, because external API
consumers discover these values through the generated OpenAPI documentation.
Actors do not need to know the SLA itself: each consumes only the due date of
its own phase.

## Informational Only

Deadlines, milestones, and the current phase of tracks and Tickets are
**informational only**. They are never an input to a Ticket status gate,
`reconcile_ticket_status()`, Product eligibility, package affectedness or
delivery, assignment, auto-assignment eligibility, Ticket accessibility,
priority, or any fetcher scope. They are computed at read time,
are never persisted, create no audit event, and have no refresh point. No
existing behavior changes because a deadline passes.

## SLA Tier

The SLA tier is selected from the Ticket's resolved severity (the canonical
cascade in [tickets.md](tickets.md#resolution-rules): `CVE.severity` for a
Ticket with a CVE, otherwise `Ticket.severity_manual`):

| Resolved severity | SLA tier (days) |
|---|---|
| `Critical`, `High` | 30 |
| `Medium` | 90 |
| `Low` | 180 |
| `None` (resolved score exactly 0.0) | No SLA: every due date, milestone status, and `current_phase` is `null` |
| SQL `NULL` (unresolved) | 30 (worst case) |

A severity change moves every due date of the SLA window at the next read; the
start never moves. On a Ticket with a Coordinated Release Date the tier does
not move any due date: only the `None` label, which removes every due date,
still depends on severity ([Null Due Dates](#null-due-dates)). The tiers are
specification constants, not settings: changing them requires a new
deployment. Apart from the Coordinated Release Date, which is agreed with
external parties, recorded by an authorized user, and audited at every
change, there is no manual deadline override.

Sentinel applies one SLA to every Product. The track and Ticket dates below are
defined through "the SLA applicable to the track" so that a stricter SLA for a
subset of Products could later be expressed without changing the API schema:
each track would use the strictest SLA among its actionable eligible Products,
and the Ticket would expose the earliest date among its tracks. No column,
table, or logic exists for that today. A Coordinated Release Date is a
property of the Ticket and applies to every track of it.

## Phase Shares

Each phase receives a fixed integer percentage of the
[deadline window](#deadline-window). The shares are specification constants
and apply to every tier and to the coordinated release window:

| Phase | Share (%) | Cumulative milestone (%) |
|---|---|---|
| `triage` | 10 | 10 |
| `submission` | 50 | 60 |
| `um` | 10 | 70 |
| `qa` | 30 | 100 |

Invariants, asserted by a test: every share is an integer greater than or equal
to 1, and the shares sum to exactly 100. Tuning moves percentage points between
shares while preserving both invariants.

## Due Dates

### Deadline Window

Every due date starts from `Ticket.created_at`, which is immutable. The start
does not change on reopen, manual-zone exit, CVE association, severity change,
confidentiality change, or a change of the Coordinated Release Date, which is
never a start. The only write of `created_at` after creation is the aging of a
few Tickets by the example dataset loader, while it loads a newly created
database (`docs/features/platform/example-dataset.md`, Aged Tickets).

The due dates divide one **deadline window**, which starts at `created_at` and
ends at the final release deadline:

| Ticket | Window | Final release deadline |
|---|---|---|
| Without a Coordinated Release Date | SLA window ([Formula](#formula)) | `created_at` plus the SLA tier |
| With a Coordinated Release Date (`coordinated_release_at` set) | Coordinated release window ([Coordinated Release Window](#coordinated-release-window)) | The Coordinated Release Date |

Each phase is due when its cumulative milestone of the window has elapsed.
[Null Due Dates](#null-due-dates) applies to both windows.

`release_due_at` is the end of the window: the final deadline by which the
update must be released. Because the shares sum to 100, `qa_due_at` always
equals `release_due_at`; a test asserts this. `release_due_at` is exposed
separately so consumers do not need to know that the QA milestone is the final
deadline. Its OpenAPI description states that it is the final release
deadline, that it is the Coordinated Release Date when one is set, and that it
currently equals `qa_due_at`. A client tells the two windows apart by the
Ticket's `coordinated_release_at` (`TicketSummary`, `TicketDetail`), which is
set exactly when the due dates of a Ticket with an SLA derive from it; the
track due dates and the maintainer workbench rows do not carry it.

In both windows the due dates are non-decreasing in phase order: no phase is
due before an earlier phase. A short coordinated release window can give
consecutive phases the same due date.

### Formula

For a Ticket without a Coordinated Release Date, for a phase with cumulative
milestone `c` (percent) and SLA tier `d` (days):

```text
due_at = created_at + d × 864 × c seconds
```

The product is always an exact integer number of seconds (`d` days × 86 400
seconds × `c` / 100), so no rounding occurs. Due dates are `datetime` values in
UTC that carry the time of day of `created_at`.

| Field | Cumulative milestone | 30-day tier | 90-day tier | 180-day tier |
|---|---|---|---|---|
| `triage_due_at` | 10 % | +3 days | +9 days | +18 days |
| `submission_due_at` | 60 % | +18 days | +54 days | +108 days |
| `um_due_at` | 70 % | +21 days | +63 days | +126 days |
| `qa_due_at` | 100 % | +30 days | +90 days | +180 days |
| `release_due_at` | Final SLA deadline | +30 days | +90 days | +180 days |

### Coordinated Release Window

For a Ticket whose `coordinated_release_at` is set, let `w` be the length of
the window, `coordinated_release_at − created_at`, in whole microseconds. For a
phase with cumulative milestone `c` (percent):

```text
due_at = created_at + ⌊w × c / 100⌋ microseconds
```

`w` is never negative: a Coordinated Release Date is never before the Ticket's
`created_at` ([tickets.md](tickets.md#coordinated-release-date)). The quotient
is rounded down to a whole microsecond, the resolution of a timestamp, so a due
date is less than one microsecond before the exact proportion of the window,
and the `qa` milestone (`c` = 100) is the Coordinated Release Date exactly. Due
dates are `datetime` values in UTC; unlike those of the SLA window, they need
not keep the time of day of `created_at`. The arithmetic is exact, and cannot
overflow, for every instant that the API accepts as a Coordinated Release
Date, up to the latest, `9999-12-31T23:59:59.999998Z`
([tickets.md](tickets.md#set-coordinated-release-date)).

| Field | Cumulative milestone | CRD 7 days after `created_at` | CRD 120 days after `created_at` |
|---|---|---|---|
| `triage_due_at` | 10 % | +16 h 48 min | +12 days |
| `submission_due_at` | 60 % | +4 days 4 h 48 min | +72 days |
| `um_due_at` | 70 % | +4 days 21 h 36 min | +84 days |
| `qa_due_at` | 100 % | +7 days | +120 days |
| `release_due_at` | Coordinated Release Date | +7 days | +120 days |

The coordinated release window:

- replaces the SLA window whether the CRD is before or after the SLA deadline
  `created_at + d` days. Upstream and the other vendors publish at the CRD, so
  SUSE must release by then; a later CRD gives every actor proportionally more
  time. The SLA tier then decides no due date, and an unresolved (SQL `NULL`)
  severity uses the CRD like every tier;
- applies whether or not the Ticket is confidential: a CRD that
  declassification retains keeps deciding the due dates, so an update still
  unreleased after the CRD stays overdue once the issue is public;
- moves every due date at the next read when the CRD is moved, and gives way
  to the SLA window at the next read when the CRD is cleared; and
- makes every due date equal to `created_at` when the CRD equals `created_at`,
  so every phase not completed is past due once the evaluation instant passes
  it.

### Null Due Dates

All five due dates are `null`, with or without a Coordinated Release Date,
when either:

- the Ticket status is `Ignored` or `Duplicated` (manual zone); or
- the resolved severity is the `None` label (SQL `NULL` uses the 30-day tier,
  or the Coordinated Release Date when one is set).

After a manual-zone exit the dates reappear at the next read from the unchanged
`created_at` and the current Coordinated Release Date.

### Ticket and Track Dates

`TicketSummary`, `TicketDetail`, and `TrackDetail` expose the same five fields.
With one SLA for every Product and one Coordinated Release Date per Ticket, the
dates of every track equal the dates of its Ticket, including for
non-actionable tracks.

## Evaluation Instant

A milestone status compares a due date with one UTC **evaluation instant**. Each
response that projects milestone statuses (including a Ticket's
`current_phase_milestone`) or applies the `overdue` filter captures exactly one
instant when its read or final projection begins (in `list_tickets()` or
`get_ticket_detail()`, or in the endpoint that supplies it to
`get_ticket_packages()` or a maintainer workbench query), and uses it for
every comparison in that response. A composed projection receives the instant from its caller and does
not capture another; serializers never recapture it.

A read-only request (one that does not receive an `evaluation_date` from a
mutation workflow) uses the UTC date of its instant as the response's
`evaluation_date` (see
[package-model.md](../packages/package-model.md#derived-actionability)). A
mutation that returns `TicketDetail` keeps its existing workflow
`evaluation_date` for actionability and reconciliation; its final projection
captures the instant at projection entry. Mutation workflows therefore carry no
additional time parameter. If such a projection crosses UTC midnight after the
workflow date was captured, actionability still uses the workflow date while
milestone comparisons use the later instant; both remain internally consistent
within their own contract.

A due date is **past** when `due_at < evaluation_instant`.

## Track Milestones

Every `TrackDetail` exposes `milestones`, an object with the members `triage`,
`submission`, `um`, and `qa`, and `current_phase`. Each member has one of these
values:

| Value | Meaning |
|---|---|
| `done` | The phase is completed |
| `pending` | The phase is not completed and its due date is not past |
| `overdue` | The phase is not completed and its due date is past |
| `not_applicable` | The phase does not apply to the track |
| `null` | No SLA applies, or Sentinel cannot observe the phase for this track |

`pending` here is a milestone status. It is unrelated to
`delivery_status = pending`; the OpenAPI descriptions MUST state the
distinction.

The statuses are produced by the first matching rule:

1. **No SLA**: if the Ticket is `Ignored` or `Duplicated`, or its resolved
   severity is the `None` label (not SQL `NULL`), every member is `null`.
2. **Non-actionable track**: if the track is not actionable under the canonical
   predicate in
   [package-model.md](../packages/package-model.md#derived-actionability), every
   member is `not_applicable`. This matches the gates, which ignore
   non-actionable tracks.
3. **Otherwise** each member is evaluated as follows.

### Triage

`triage` has completion evidence when the track status is not `ANALYSIS`.

### Observability of Later Phases

`submission`, `um`, and `qa` are `null` when the Ticket has no CVE, because
delivery and release evidence is established only for a CVE. A `null` status
therefore never reports as overdue a phase that Sentinel cannot observe. Every
later phase is observable for both workflows: the `qa` phase of a Git track is
observed through the release evidence of
`docs/features/packages/git-product-release-detection.md`.

One exception is accepted. When every source of a Git track is unobservable
(`docs/features/packages/git-track-release-detection.md`, Source Results), or
while `detect_git_track_releases` is disabled or fails, no persisted value shows
that Sentinel does not observe the track. Its `submission` and `um` phases are
then reported like those of a track without a submission. Likewise, while
`detect_git_product_releases` is disabled or fails, or for a Product whose fix
no evidence of that specification can show (Accepted Limitations there), the
`qa` phase is reported like that of a track whose Products are not released.

### Applicability of Later Phases

Those of the phases `submission`, `um`, and `qa` that are observable for a track
are applicable when both:

- the track status is `ANALYSIS`, `AFFECTED`, or `FIXED`; and
- at least one actionable Product under the track has persisted
  `eligible = true` (an actionable eligible Product).

Otherwise they are `not_applicable`. A track in `ANALYSIS` is treated as
applicable because the pending VA decision may still require a fix: a late
triage therefore also makes later milestones overdue when their dates pass. When
the VA decides `NOT_AFFECTED` or `WONT_FIX`, the later phases become
`not_applicable`.

### Completion Evidence

| Phase | Completion evidence |
|---|---|
| `triage` | Track status is not `ANALYSIS` |
| `submission` | Track `delivery_status` is `IN_PROGRESS` or `RELEASED` |
| `um` | An `IBSRequestActionTrack` correlates the track to a `maintenance_release` action whose `IBSRequest.state` is `new`, `review`, or `accepted`; or the track has a `GitTrackPullRequest` of type `codestream` whose state is `open` or `merged`; or the track `delivery_status` is `RELEASED` |
| `qa` | Every actionable eligible Product under the track has `release_evidence IS NOT NULL` |

Request states and correlation are owned by
[ibs-submission-tracking.md](../packages/ibs-submission-tracking.md), and pull
requests by
[git-track-release-detection.md](../packages/git-track-release-detection.md).
The milestone observes the persisted evidence; it never writes or reconciles it.

### Monotonicity

A phase is completed when it has its own completion evidence or when any later
phase whose status is not `null` or `not_applicable` has completion evidence.
For example, when every actionable eligible Product is released, `submission`
and `um` are completed even without SR or RR evidence, and `triage` is
completed even if the track is still in `ANALYSIS`.

### Status

For each member not already fixed by the rules above: `done` when completed;
otherwise `overdue` when its due date is past; otherwise `pending`.

### Current Phase

`current_phase` is `null` when rule 1 applies. Otherwise, examine the phases in
order `triage`, `submission`, `um`, `qa`:

- skip a phase whose status is `done` or `not_applicable`;
- the first phase whose status is `pending` or `overdue` is the current phase;
- if a `null` status is reached first, `current_phase` is `null`;
- if every phase is skipped, `current_phase` is `done`.

The values are therefore `triage`, `submission`, `um`, `qa`, `done`, or `null`.
`overdue` and `pending` are never phases.

### Accepted Limitation

Because nothing is persisted, Sentinel reports only "completed now" or "not
completed and past due". It does not report a phase completed late, and it
provides no SLA compliance report or metric.

## Ticket-Level Overdue Filter

`GET /api/v1/tickets` accepts the repeatable `overdue` filter with the values
`triage`, `submission`, `um`, and `qa` (OR semantics; invalid values follow
Enum Filter Validation in `docs/api-spec.md`). There is no `release` value: it
would equal `qa`. A Ticket matches a value when:

| Value | Match |
|---|---|
| `triage` | Ticket status is `New` or `Analysis`, and `triage_due_at` is past |
| `submission`, `um`, `qa` | Ticket status is not `Resolved`, and at least one track of the Ticket has that `milestones` member equal to `overdue` |

The `triage` value is Ticket-level so that a Ticket without packages is
covered: statuses `Analyzed` and `Resolved` count as triage completed. The
meaning is always "past due and not completed", never "completed late". For
example, `overdue=qa` returns Tickets past their final deadline that still have
an applicable CVE-associated track with an actionable eligible Product
lacking release evidence.

`Ignored` and `Duplicated` Tickets never match because their dates and
statuses are `null`. `Resolved` Tickets never match. Once the Ticket status is
reconciled, their tracks agree: every actionable track is
resolution-complete, so each applicable `FIXED` track has every actionable
eligible Product released, the other observable tracks (`AFFECTED` or `FIXED`
without an actionable eligible Product, `NOT_AFFECTED`, and `WONT_FIX`) have
their later phases `not_applicable`, and the later phases that Sentinel cannot
observe are `null`. A change that invalidates
resolution without a gate-relevant mutation, such as a corrected AIMAAS date
that makes an EOL Product actionable again, reopens a track milestone before
the Ticket leaves `Resolved` at its next reconciliation
([product-lifecycle-transitions.md](../packages/product-lifecycle-transitions.md#fetcher-evaluate_lifecycle_transitions)).
Until then the track reports that milestone, while the Ticket matches no
`overdue` value and its [current phase](#ticket-current-phase) stays `done`.

Tickets whose severity is still unresolved are ordered for triage by the
informational priority (`sort_by=priority` of `GET /api/v1/tickets`; see
[ticket-priority.md](ticket-priority.md)); no further triage mechanism exists.

## Ticket Current Phase

`TicketSummary` and `TicketDetail` expose `current_phase` and
`current_phase_milestone`: the earliest open phase of the Ticket among the
phases that Sentinel observes, and whether it is past due. They let a reader
see where each Ticket stands without reading its package tree. The Ticket
`current_phase` is distinct from the track `current_phase` in
[Current Phase](#current-phase): it uses the Ticket-level `triage` rule,
unobservable phases do not hold it back, and its `null` has different causes.

### Open Phases

For a Ticket with an SLA, a phase is **open** when:

| Phase | Open when |
|---|---|
| `triage` | The Ticket status is `New` or `Analysis` |
| `submission`, `um`, `qa` | The Ticket status is not `Resolved`, and at least one track of the Ticket has that `milestones` member equal to `pending` or `overdue` |

These are the conditions of the
[Ticket-Level Overdue Filter](#ticket-level-overdue-filter) without its
past-due condition: a Ticket without packages has `triage` open while it is
`New` or `Analysis`, and `Analyzed` and `Resolved` count as triage completed.
Every track of the Ticket counts; a non-actionable track has every member
`not_applicable` and therefore opens no phase.

### Rules

`current_phase` is produced by the first matching rule:

1. **No SLA**: `null` when the Ticket is `Ignored` or `Duplicated`, or its
   resolved severity is the `None` label (as rule 1 of
   [Track Milestones](#track-milestones)).
2. **Open phase**: the first open phase in the order `triage`, `submission`,
   `um`, `qa`.
3. **Completed**: `done` when the Ticket status is `Resolved`, or when no track
   of the Ticket has a `null` milestone member.
4. **Unobservable**: otherwise `null`.

The values are therefore `triage`, `submission`, `um`, `qa`, `done`, or `null`.
Rules 3 and 4 apply only to `Analyzed` and `Resolved` Tickets, because `New` and
`Analysis` Tickets have `triage` open.

On a Ticket with an SLA, a `null` milestone member is a later phase that
Sentinel cannot observe
([Observability of Later Phases](#observability-of-later-phases)). It never
holds back the Ticket's current phase, which is the earliest open phase among
the phases that Sentinel observes. A `Resolved` Ticket has no open phase and
is `done`, even with unobservable tracks, because the Resolved gate
establishes that every actionable track is resolution-complete
([tickets.md](tickets.md#gate-analyzed--resolved)); a track milestone reopened
before the next reconciliation does not change it
([Ticket-Level Overdue Filter](#ticket-level-overdue-filter)). An `Analyzed`
Ticket without an open phase is `done` when no track has a `null` member, for
example while an `AFFECTED` track whose actionable eligible Products are all
released waits to become `FIXED`. It is `null` when a track has a `null`
member, because the milestones do not show whether that track still has work
in a later phase. In particular, an `Analyzed` Ticket without a CVE has a
`null` current phase while it has an actionable track.

`current_phase_milestone` is the status of the current phase at the Ticket
level: `overdue` when the Ticket matches the `overdue` filter value of its
current phase, otherwise `pending`. It is `null` when `current_phase` is `done`
or `null`, so its response enum is exactly `pending` and `overdue`. For
`triage` it is therefore `overdue` exactly when `triage_due_at` is past, and
for a later phase exactly when at least one track has that member `overdue`.
Like every milestone status, it uses the response's single
[Evaluation Instant](#evaluation-instant).

The OpenAPI description of `current_phase` MUST state that the value is the
earliest open phase among the phases that Sentinel observes, that a phase a
track reports as `null` (not observable) does not hold it back, the causes of
`null`, and that it differs from the track `current_phase`. The description
of `current_phase_milestone` MUST state when it is `null` and that its
`pending` is unrelated to `delivery_status = pending`.

### Relation to the Overdue Filter

Because `current_phase_milestone` is `overdue` exactly when the Ticket matches
the `overdue` value of its current phase, `current_phase=X&overdue=X` lists the
Tickets whose current phase is `X` and past due. With one deadline window for
every track of a Ticket, no phase is due before an earlier phase
([Deadline Window](#deadline-window)), so a Ticket that matches any `overdue`
value has its current phase overdue. The four lists
`current_phase=X&overdue=X` therefore partition the Tickets that match at least
one `overdue` value.

### Current Phase Filter

`GET /api/v1/tickets` accepts the repeatable `current_phase` filter with the
values `triage`, `submission`, `um`, `qa`, and `done` (OR semantics; invalid
values follow Enum Filter Validation in `docs/api-spec.md`). A Ticket matches a
value when its `current_phase` equals that value; a Ticket whose
`current_phase` is `null` matches no value. The filter combines with `overdue`
and every other filter by AND semantics. The list offers no sort by current
phase itself; `sort_by=current_due_at` orders Tickets by the due date of their
current phase ([Current Due Date](#current-due-date)).

### Observable Bottleneck Only

The Ticket current phase reports the bottleneck among the observable phases
only, an accepted limitation: a track whose later phases Sentinel cannot
observe may still wait in a phase earlier than the Ticket's current phase. The
package tree shows the phase of each track. Like the track milestones, the
Ticket current phase never reports a phase completed late.

## Sorting

`GET /api/v1/tickets` accepts `sort_by` values `triage_due_at`,
`submission_due_at`, `um_due_at`, `qa_due_at`, and `release_due_at`, ordering by
the Ticket-level date. `null` dates sort last in both directions under Nullable
Sort Field Ordering in `docs/api-spec.md`. The maintainer workbench lists accept
`sort_by=submission_due_at` with the same rule (see
[maintainer.md](../packages/maintainer.md#shared-global-list-query-contract)).

### Current Due Date

The **current due date** of a Ticket is the due date of its
[current phase](#ticket-current-phase):

| Ticket `current_phase` | Current due date |
|---|---|
| `triage`, `submission`, `um`, `qa` | The due date of that phase: `triage_due_at`, `submission_due_at`, `um_due_at`, or `qa_due_at` |
| `null`, with due dates | `release_due_at` |
| `done`; `null` without due dates | `null` |

A `null` current phase with due dates belongs to an `Analyzed` Ticket without
an open phase that Sentinel observes and with a track whose later phases it
cannot observe (rule 4 of [Rules](#rules)). Its milestones do not show whether
that track still has work, and the final deadline still applies, so the
current due date is `release_due_at`. A `done` Ticket has no remaining phase,
and a Ticket without an SLA has no due dates.

The current due date is not a response field; each row carries the
`current_phase` and the due dates that determine it. `GET /api/v1/tickets`
accepts two `sort_by` values that order by it:

- `current_due_at` orders by the current due date, `null` last in both
  directions under Nullable Sort Field Ordering in `docs/api-spec.md`.
- `priority_then_current_due` orders by the effective priority
  ([ticket-priority.md](ticket-priority.md#persistence-and-effective-priority))
  and then, among Tickets of equal priority, `null` included, by the current
  due date. With the default `sort_order=desc` it lists the most urgent
  Tickets first: priority descending, `P1` first (Semantic Sort Fields in
  `docs/api-spec.md`), then the current due date ascending, so that a past
  date comes before a date still ahead. `sort_order=asc` reverses both keys:
  priority ascending, then the current due date descending. In both
  directions a `null` priority sorts after every priority and, within one
  priority or among the Tickets without one, a `null` current due date after
  every date.

Both values then apply the internal tie-breaker of Deterministic Pagination
Ordering in `docs/api-spec.md`, in the direction of `sort_order`. The order
uses the due dates and the Ticket `current_phase` that the rows project, at
the response's one [evaluation instant](#evaluation-instant), so it agrees with
every returned row. The OpenAPI description of `sort_by` MUST state the
current due date of a `null` current phase with due dates, the direction of
each key of `priority_then_current_due` under each `sort_order`, and that
`null` sorts last for each key.

## Dimension Governance

A milestone status combines affectedness, delivery (track `delivery_status`,
correlated RR or codestream pull request state, and Product
`release_evidence`), persisted Product eligibility, and actionability. It is
the read-only SLA milestone projection listed among the permitted observation
boundaries in
[package-model.md](../packages/package-model.md#design-rationale). The Ticket
current phase, the `current_phase` filter, and the [current due
date](#current-due-date) observe these statuses together with the Ticket status
and belong to the same projection. The projection never writes, derives, or
suppresses any dimension.

## Pure Resolution Functions

Module: `backend/app/services/ticket_deadlines.py`. It defines the tier and
share constants and the functions below. It imports no other service module,
so both `ticket_service` and `package_service` may use it without creating a
dependency cycle. All functions are Category B: they perform no database
access, write, audit, lock, or external call.

### `resolve_sla_days()`

```python
def resolve_sla_days(severity: Severity | None) -> int | None:
```

`severity` is the resolved severity label; `None` means SQL `NULL`, distinct
from the `None` severity label. Returns the [SLA Tier](#sla-tier) in days, or
`None` for the `None` label. Infallible.

### `compute_due_dates()`

```python
def compute_due_dates(
    *,
    created_at: datetime,
    severity: Severity | None,
    ticket_status: TicketStatus,
    coordinated_release_at: datetime | None,
) -> DueDates | None:
```

Returns `None` under [Null Due Dates](#null-due-dates); otherwise a value with
`triage`, `submission`, `um`, `qa`, and `release` instants computed over the
[Deadline Window](#deadline-window): the
[Coordinated Release Window](#coordinated-release-window) when
`coordinated_release_at` is not `None`, otherwise the [Formula](#formula).
`created_at` is the persisted `Ticket.created_at` and `coordinated_release_at`
the persisted `Ticket.coordinated_release_at`, both timezone-aware UTC under
`docs/conventions.md` (Timestamps & Timezones). For every input, including one
that returns `None`, a naive `created_at` or `coordinated_release_at`, or a
`coordinated_release_at` before `created_at`, raises `ValueError`; the Ticket
CHECK excludes the last case from persisted rows. `DueDates` is a
service-internal typed value, not a Pydantic schema.

### `resolve_track_milestones()`

```python
def resolve_track_milestones(
    *,
    due_dates: DueDates | None,
    ticket_has_cve: bool,
    track_status: PackageStatus,
    track_actionable: bool,
    has_actionable_eligible_product: bool,
    all_actionable_eligible_released: bool,
    delivery_status: DeliveryStatus,
    has_um_evidence: bool,
    evaluation_instant: datetime,
) -> TrackMilestones:
```

`due_dates` is the result of `compute_due_dates()` (`None` selects rule 1).
`all_actionable_eligible_released` is meaningful only when
`has_actionable_eligible_product` is true. `has_um_evidence` states whether the
RR or codestream pull request evidence of `um` in [Completion
Evidence](#completion-evidence) exists. Returns the four member statuses and
`current_phase` under [Track Milestones](#track-milestones). The rules are the
same for both workflows, so the function takes no workflow type.
`evaluation_instant` must be timezone-aware; a naive value raises `ValueError`.
`TrackMilestones` is a service-internal typed value.

### `resolve_ticket_current_phase()`

```python
def resolve_ticket_current_phase(
    *,
    due_dates: DueDates | None,
    ticket_status: TicketStatus,
    track_milestones: Collection[TrackMilestones],
    evaluation_instant: datetime,
) -> TicketCurrentPhase:
```

`due_dates` is the result of `compute_due_dates()` for the Ticket (`None`
selects rule 1). `track_milestones` holds the result of
`resolve_track_milestones()` for every track of the Ticket, computed with the
same `due_dates` and `evaluation_instant`; it is empty for a Ticket without
tracks. Returns the Ticket `current_phase` and `current_phase_milestone` under
[Ticket Current Phase](#ticket-current-phase); `evaluation_instant` decides
whether an open `triage` is past due. Rule 1 is selected by
`due_dates is None` alone: the caller supplies consistent inputs, and the
function does not cross-check them against `ticket_status`.
`evaluation_instant` must be timezone-aware; a naive value raises
`ValueError`. `TicketCurrentPhase` is a service-internal typed value.

## Read Ownership and Query Integration

| Surface | Owner |
|---|---|
| Ticket-level due dates, `current_phase`, and `current_phase_milestone` in `TicketSummary` and `TicketDetail`, the `overdue` and `current_phase` filters, and due-date sorting | `ticket_service.list_tickets()` and `get_ticket_detail()` ([ticket-service.md](ticket-service.md#ticket-query-operations)) |
| `TrackDetail` due dates, `milestones`, and `current_phase` | The package-owned tree projection `package_service.get_ticket_packages()` ([package-service.md](../packages/package-service.md#get_ticket_packages)) |
| Workbench `submission_due_at`, `submission_milestone`, and sorting | `package_service` maintainer workbench queries ([package-service.md](../packages/package-service.md#maintainer-workbench-queries)) |

The service layer MUST expose reusable SQL/SQLAlchemy expressions for the
Ticket-level due dates, the per-track milestone statuses, and the Ticket
`current_phase` and `current_phase_milestone` used by filtering, sorting,
counting, and the list projection. For the same inputs and evaluation instant,
the SQL expressions and the pure functions MUST produce identical results; a
test asserts this. In both windows the SQL due dates use the exact integer
arithmetic of the pure functions, whole seconds for the SLA window and whole
microseconds rounded down for the coordinated release window, as elapsed
durations independent of the session `TimeZone` and without overflow for every
accepted Coordinated Release Date. The [current due date](#current-due-date)
has an SQL
expression and no pure function, because no response projects it: it selects
among the SQL due dates by the SQL Ticket `current_phase`, and a test asserts
over the shared multi-track input matrix that it equals the date that the rule
selects from the results of `compute_due_dates()` and
`resolve_ticket_current_phase()`. The list projects the Ticket current phase
through the SQL expressions; the detail derives it with
`resolve_ticket_current_phase()` from the milestones of its composed package
tree. Filtering, sorting, and totals are evaluated in PostgreSQL before
pagination; no Python post-filter may remove rows from a page. Track and
Product existence checks use existence semantics, so they cannot duplicate a
Ticket or inflate `total`.

The Ticket status and SLA alone decide the current phase of every Ticket that
is not `Analyzed`: `null` without an SLA, otherwise `triage` for `New` and
`Analysis`, and `done` for `Resolved`. The SQL expressions therefore read the
tracks only of an `Analyzed` Ticket for the current phase and the current due
date, and only of an active Ticket for a later-phase `overdue` value, so that
filtering, sorting, and counting grow with the active Tickets rather than with
every Ticket in the database.

The overdue comparison depends on the current instant and therefore cannot be
served by an index even if due dates were persisted. Persisting due dates would
be a transparent optimization that does not change this API contract.

## API Surface

| Surface | Contract | Owner |
|---|---|---|
| `TicketSummary`, `TicketDetail`: `triage_due_at`, `submission_due_at`, `um_due_at`, `qa_due_at`, `release_due_at` | Ticket-level due dates | [tickets.md](tickets.md#response-schemas) |
| `TicketSummary`, `TicketDetail`: `current_phase`, `current_phase_milestone` | Ticket current phase | [tickets.md](tickets.md#response-schemas) |
| `TrackDetail`: the five due dates, `milestones`, `current_phase` | Per-track milestones | [tickets.md](tickets.md#shared-sub-schemas) |
| `GET /api/v1/tickets` `overdue` and `current_phase` filters, five due-date `sort_by` values, and `sort_by` values `current_due_at` and `priority_then_current_due` | Ticket-level overdue work, current phase, and deadline ordering | [tickets.md](tickets.md#list-tickets) |
| Maintainer workbench `submission_due_at`, `submission_milestone`, `sort_by=submission_due_at` | Submission deadline of the maintainer's tracks | [maintainer.md](../packages/maintainer.md#workbench-row-and-privacy-contract) |

No endpoint sets a deadline. Set Coordinated Release Date
([tickets.md](tickets.md#set-coordinated-release-date)) moves the deadlines of
a Ticket only by changing the window that they divide.

## Testing Requirements

Tests MUST cover:

1. The phase-share invariants (integers ≥ 1, sum exactly 100) and
   `qa_due_at == release_due_at` for every tier and for the coordinated
   release window.
2. Every tier row, including `Critical` and `High` at 30 days, the `None`
   label producing all-`null` values, and SQL `NULL` severity using the 30-day
   tier for all phases; CVE-less Tickets using `severity_manual`.
3. The exact formula offsets for every tier, preservation of the `created_at`
   time of day, and immutability of the start across severity change, reopen,
   revert, CVE association, confidentiality change, and a set, moved, or
   cleared Coordinated Release Date.
4. `null` dates, milestones, and track and Ticket `current_phase` for
   `Ignored` and `Duplicated`, and their reappearance after manual-zone exit.
5. Every milestone rule: non-actionable tracks (excluded and all-EOL) with
   every member `not_applicable`; `null` later phases for CVE-less Tickets, and
   an observable `qa` for Git tracks, done with the release evidence of every
   actionable eligible Product and completing `submission` and `um` through
   monotonicity;
   applicability for `ANALYSIS`, `AFFECTED`, and `FIXED` with and without an
   actionable eligible Product; `not_applicable` for `NOT_AFFECTED` and
   `WONT_FIX`; each completion evidence, including every RR state (`new`,
   `review`, `accepted` versus `declined`, `revoked`, `superseded`, `deleted`),
   an uncorrelated RR, SR-only evidence, a Git track with a codestream pull
   request in every state and with only a package pull request, and `qa`
   completion for each `release_evidence` value, including `product_ga`,
   `codestream_ga`, `shipped_build`, and `shipped_changelog` with
   `released_at = NULL`, in both the
   SQL and pure paths;
   monotonic completion including `triage` on an `ANALYSIS` track; the `due_at
   < evaluation_instant` boundary (equal instant is `pending`).
6. Every `current_phase` outcome, including `null` reached before a pending
   phase and `done` for an all-`not_applicable` track.
7. One evaluation instant per response: a response spanning the boundary uses
   one consistent result, and the read `evaluation_date` is the instant's UTC
   date.
8. The `overdue` filter for each value, OR combinations, AND composition with
   other filters, invalid values ignored, Ticket-level `triage` semantics for
   Tickets without packages and for `Analyzed`/`Resolved`, `overdue=qa`
   returning a Ticket with an unreleased actionable eligible Product, exclusion
   of `Ignored`, `Duplicated`, and `Resolved` Tickets (including a `Resolved`
   Ticket with a track milestone `overdue`), no row duplication, and correct
   `total`.
9. The five `sort_by` values with `null` last in both directions and
   deterministic tie-breaking.
10. SQL/pure-function equivalence for due dates and milestone statuses over a
    parametrized matrix of the inputs above. Both implementations are driven
    from one shared input matrix so that a new evidence case exercises both.
11. Proof that deadlines, milestones, and the track and Ticket current phase
    never alter status, `reconcile_ticket_status()`, gates, eligibility,
    affectedness, delivery, assignment, auto-assignment eligibility, priority,
    accessibility, or any fetcher scope, and that no deadline or phase
    computation writes a row or creates an audit event.
12. `TrackDetail` fields in `TicketDetail` and
    `GET /api/v1/tickets/{ticket_id}/packages`, and the workbench fields and
    sort in `docs/features/packages/maintainer.md`.
13. Every Ticket `current_phase` rule over Tickets with several tracks: `null`
    without an SLA (manual zone and the `None` severity label) versus `triage`
    for SQL `NULL` severity on the 30-day tier; `triage` for `New` and
    `Analysis` with and without packages, including while a track has a later
    phase open; each later phase as the earliest open phase across tracks; a
    track with `null` members not holding back an open phase of another track;
    `done` for `Resolved`, including with tracks that have `null` members and
    with a track that has a later phase `pending` or `overdue`;
    `done` for an `Analyzed` Ticket without an open phase and without a `null`
    track member; `null` for an `Analyzed` Ticket without an open phase and
    with a `null` track member, including an `Analyzed` CVE-less Ticket; and
    non-actionable tracks, including excluded tracks, opening no phase and
    having no `null` member.
14. `current_phase_milestone`: `pending` and `overdue` for every phase across the
    `due_at < evaluation_instant` boundary, `null` for `done` and `null`
    phases, equality with matching `overdue=<current_phase>` for every outcome,
    and, in both windows, the partition of the Tickets that match `overdue` by
    `current_phase=X&overdue=X`, including a coordinated release window that
    gives consecutive phases the same due date.
15. The `current_phase` filter for each value, OR combinations, AND composition
    with `overdue` and other filters, invalid values ignored, a supplied filter
    whose values are all invalid (including the literal `null`) returning an
    empty page, a `null` current phase matching no value, no row duplication,
    and correct `total`; the same `current_phase` and
    `current_phase_milestone` in the list and the detail of one Ticket at one
    evaluation instant; the post-mutation value in a `TicketDetail` returned by
    a mutation (for example `null` after Ignore, and `triage` after a Reopen
    that returns the Ticket to `Analysis`); and SQL/pure-function equivalence
    for the Ticket current phase over a shared multi-track input matrix and,
    for a Ticket with one track, over every evidence case of the input matrix
    of Requirement 10.
16. The current due date: over the shared multi-track input matrix, equality
    with the date that [Current Due Date](#current-due-date) selects from the
    pure functions, including `release_due_at` for a `null` current phase with
    due dates and `null` for `done` and without an SLA; `current_due_at` in
    both directions with `null` last; `priority_then_current_due` in both
    directions over every priority and `null`, with a past current due date
    before a future one within one priority, including among the Tickets
    without a priority, and `null` last at both levels;
    deterministic tie-breaking across pages for both values; and agreement of
    both orders with the `current_phase` and due dates of the returned rows.
17. The coordinated release window: exact offsets with a CRD before, equal
    to, and after each SLA milestone of every tier, including SQL `NULL`
    severity, with a CRD equal to `created_at`, and with the latest accepted
    CRD, `9999-12-31T23:59:59.999998Z`; the rounding down to a whole
    microsecond for a window that the shares do not divide, with
    `qa_due_at` and `release_due_at` equal to the CRD; no due-date change on a
    severity change between tiers; `null` values with a CRD for the `None`
    label and the manual zone; the window applying to a confidential Ticket
    and to a declassified Ticket that retains its CRD; the SLA window after the
    CRD is cleared; `ValueError` for a naive `coordinated_release_at` and for
    one before `created_at`; the resulting milestone statuses, Ticket
    `current_phase_milestone`, `overdue` values (`triage` included), current
    due date, due-date sorts, and workbench `submission_due_at` and
    `submission_milestone`; and SQL/pure-function equivalence for these cases
    through the shared input matrices of Requirements 10 and 15.

## Cross-references

- `docs/features/tickets/tickets.md` — severity resolution, Ticket schemas,
  list filters, and the Coordinated Release Date
- `docs/features/tickets/ticket-service.md` — Ticket list and detail assembly
- `docs/features/packages/package-model.md` — actionability, delivery, and the
  permitted observation boundaries
- `docs/features/packages/package-service.md` — package tree projection and
  maintainer workbench queries
- `docs/features/packages/ibs-submission-tracking.md` — SR/RR evidence and
  request states
- `docs/features/packages/git-track-release-detection.md` — pull requests of
  Git tracks and their states
- `docs/features/packages/git-product-release-detection.md` — release
  evidence of the Products of Git tracks
- `docs/features/packages/maintainer.md` — maintainer workbench fields and
  sorting
- `docs/features/tickets/ticket-priority.md` — informational priority and its
  `priority` sort, used for triage
- `docs/api-spec.md` — filtering, sorting, and nullable ordering
