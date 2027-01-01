# Tickets

## Purpose

Define the Ticket entity — the primary workflow unit of Sentinel. A ticket
tracks the triage, analysis, and resolution of a security issue across
maintained products. Tickets may or may not be associated with a CVE.

This specification is the authoritative source for ticket identification,
creation pathways, lifecycle, severity resolution, and status transition
rules. Other feature specifications reference this document for
ticket-related behavior. Ticket priority is owned by
[ticket-priority.md](ticket-priority.md); remediation deadlines and milestones
are owned by [ticket-deadlines.md](ticket-deadlines.md).

## Ticket Identification

Every Ticket has one public identifier and one internal database identifier:

| Identifier | Format | Purpose |
|------------|--------|---------|
| `id` | UUIDv7 | Internal primary key used by foreign keys, services, tasks, locks, and internal ordering; never accepted or returned as Ticket identity by the API |
| `sequence_id` | Auto-increment integer, exposed as `SNTL-{n}` | Unique immutable consumer-facing Ticket identity for paths, responses, display, search, and communication |

### SNTL-{n} Format

- The `sequence_id` is an auto-increment integer assigned at ticket
  creation. It is unique and immutable.
- The human-readable form is `SNTL-{sequence_id}` (e.g., `SNTL-1`,
  `SNTL-42`, `SNTL-1337`). No zero-padding.
- The canonical grammar is `^SNTL-[1-9][0-9]*$`, with the numeric value within
  the positive PostgreSQL `INTEGER` range. It is uppercase and is not trimmed,
  case-normalized, sign-normalized, or padding-normalized.
- `SNTL-{n}` is the sole Ticket identity in the consumer-facing API. Internal
  service/task payloads and structured operational logs retain their owning
  UUID contracts.

### API Lookup

All `{ticket_id}` API path parameters accept only canonical `SNTL-{n}` values
and resolve them through `sequence_id`. Malformed values, Ticket UUIDs, missing
Tickets, and inaccessible Tickets all return `404 TICKET_NOT_FOUND` as defined
by `docs/api-spec.md` (Ticket Identifier Resolution). The API does not perform
format detection or provide a UUID compatibility alias.

### Search

The `search` query parameter on `GET /api/v1/tickets` searches across
the following fields. A ticket matches if any field matches.

- **SNTL-{n} identifier**: prefix-match on the numeric part of the
  sequence number. The `SNTL-` prefix is optional in the query and is
  recognized case-insensitively — a purely numeric term is treated as a
  sequence number search (e.g., `42` and `sntl-42` match SNTL-42 and
  SNTL-420 but not SNTL-1042). This field applies only when the term,
  after removing an optional `SNTL-` prefix, consists of one or more ASCII
  digits; a query of just `SNTL-` with no digits, or with any other
  remainder, is ignored for this field.
- **CVE ID** (if the ticket has an associated CVE): case-insensitive
  prefix-match on the full CVE-ID string (e.g., `CVE-2024-12` and
  `cve-2024-12` match `CVE-2024-1234` and `CVE-2024-1200`). The `CVE-`
  prefix is optional if the term is recognizable as year-number: four
  ASCII digits, a hyphen, and one or more ASCII digits (e.g., `2024-1234`
  or `2024-12`), which is matched as if prefixed by `CVE-`.
- **Package names**: case-insensitive substring match (ILIKE). Matches
  any directly included package (`TicketPackage.deleted_at IS NULL`) whose
  name contains the search term.
- **External identifiers** (if the ticket has an associated CVE with
  external identifiers): prefix-match on the identifier string (e.g.,
  `GHSA-xxxx` matches `GHSA-xxxx-yyyy-zzzz`). Case-insensitive.
- **Title** (if the ticket has a title of its own): case-insensitive
  substring match on the Ticket's `title`
  ([Title and Description](#title-and-description)).
- **CVE title** (if the ticket has an associated CVE with a title):
  case-insensitive substring match on the CVE's `title`.

Both titles are searched, whichever of them represents the Ticket, so that a
Ticket is found by the title that a client shows for it. Neither the
Ticket's description nor the CVE's is searched: a description often names
other products and packages, which would make a search for a package name
less precise.

The service trims leading and trailing whitespace from `search` once. If the
result is empty, no text search is applied. Percent, underscore, and backslash
are literal input characters rather than SQL wildcard or escape syntax. These
normalization rules do not change the field-specific case and prefix semantics
above.

## CVE Association

A ticket may optionally be associated with a CVE.

- `Ticket.cve_id`: UUID, FK to `cve.id`, **UNIQUE**, **NULLABLE**
- The UNIQUE constraint ensures that a CVE can be associated with at most
  one ticket (1:0..1 relationship)
- Tickets created from CVE ingestion have `cve_id` set at creation time
- Tickets created manually start without a CVE unless the creating user
  supplies one

### CVE Resolution Behavior

Whenever a CVE-ID is provided for association with a ticket (whether at
ticket creation or via explicit association), the following rules apply:

- **Conflict**: if the CVE exists in the database and is already
  associated with another ticket, the operation fails with 409 Conflict.
  The response body includes `existing_ticket_id` (`SNTL-{n}`) to identify
  the conflicting Ticket
- **On-demand freshness fetch**: if the CVE does not exist, create a minimal
  record through `ensure_cve_exists()`; otherwise use the existing locked row.
  In both cases, the owning Ticket service prepares and registers a broadcast
  freshness refresh inside the same transaction after association, CVSS
  handover, Product eligibility, reconciliation, audit, and dispatch validation
  succeed. The shared transaction dependency commits and releases locks before
  publication. Redis deduplication prevents redundant queued work. Publication
  failure preserves the ordinary committed Ticket response. Periodic sync or
  manual refetch recovers the accepted commit-to-publication crash gap; no
  durable job state is added.
- **Normal**: if the CVE exists and is not associated with any ticket,
  the association proceeds directly
- **Already rejected, manual operation**: when an authorized user deliberately
  creates a Ticket with, or associates an existing Ticket to, a CVE whose
  locked-current `cve_state` is already `REJECTED`, the manual operation retains
  its ordinary initial/current Ticket status and audit sequence. It does not
  invoke `ignore_new_for_rejected_cve()` or create the automatic `CVE rejected`
  status event. The user may move the Ticket to `Ignored` through the ordinary
  manual operation when appropriate, for example with the reason
  `cve_rejected` ([Ignore Reason](#ignore-reason)). Automatic `New -> Ignored`
  remains limited to the source-neutral ingestion cases in the status matrix
  below
- **CNA under the auto-ignore policy, manual operation**: a manual creation or
  association never applies the CNA auto-ignore policy itself, whatever the CNA
  of the CVE. A later ingestion that records or changes the CNA of the CVE
  applies it if the Ticket is then `New` (`docs/features/tickets/cna.md`, When
  the Policy Applies)

### Associating a CVE Later

An authorized acting user can associate a CVE with a ticket that does not yet
have one, via
`POST /api/v1/tickets/{ticket_id}/associate-cve`.

**Rules**:

- The ticket must not already have a CVE associated (`cve_id IS NULL`)
- The CVE-ID string must be provided (e.g., `CVE-2024-1234`)
- [CVE Resolution Behavior](#cve-resolution-behavior) applies
- When a CVE is associated:
  - `Ticket.cve_id` is set
  - The automatic severity from CVSS takes over (see
    [Severity Resolution](#severity-resolution)) — initially `null`
    (unresolved) if the CVE data has not been fetched yet; updated
    automatically once CVSS data arrives from the on-demand fetch
  - CVSS sync and release tracking begin applying to the ticket
  - Existing system-managed Product eligibility is recalculated immediately
    from current assessments, default version, Product thresholds, and
    lifecycle dates; manual overrides are preserved
  - The ticket may regress from Analyzed to Analysis if CVSS data has
    not arrived yet (gate #3 and #4 may fail)

See [ticket-service.md](ticket-service.md#associate_cve) for the full
service-layer contract (locking, audit events, status evaluation).

## Ticket Creation

### Automatic: CVE Ingestion

When `cve_service.upsert_cve()` ingests data for a CVE that has no Ticket,
it creates the Ticket automatically, whichever CVE source supplied the data
(see `cve-service.md`, Ticket Creation Decision). New CVE-IDs arrive from
the sources that ingest every changed record (NVD, MITRE, the Linux Kernel
CNA, and GHSA); the other sources process only CVEs already in Sentinel.
See `docs/features/tickets/cve-tracking.md` for the full ingestion flow.

- `cve_id`: set to the ingested CVE
- `status`: `New`
- `assignee_id`: `NULL`
- `TicketAuditEvent`: `event_type = ticket_created`, `user_id = NULL`,
  `comment = "CVE ingested from {source}"`, where `{source}` is the canonical
  human-readable `CVESourceType` label in `cve-service.md`

The same ingestion transaction moves the new Ticket to `Ignored` when its CVE
is already `REJECTED` (reason `cve_rejected`), or when its CVE is published and
its CNA is under the auto-ignore policy (reason `cna_policy`, see
`docs/features/tickets/cna.md`); see [Status Transitions](#status-transitions).

### Manual Creation

A user with the `create_ticket` capability can create a ticket manually
via `POST /api/v1/tickets`.

- `cve_id`: optionally, the user may specify a CVE-ID string (e.g.,
  `"CVE-2024-1234"`) at creation time. If omitted, the ticket is
  created without a CVE (can be associated later)
- When a CVE-ID is provided:
  - [CVE Resolution Behavior](#cve-resolution-behavior) applies
- `title` and `description`: optionally, the Ticket's own text, with or
  without a CVE (see [Title and Description](#title-and-description))
- If the locked-current creating user is eligible to be the assignee of the
  new Ticket (`docs/features/identity/rbac.md`, Business Rule 10, evaluated
  with the requested confidentiality), for example a vulnerability analyst,
  or a non-bot restricted analyst creating a non-confidential Ticket:
  - `status`: `Analysis` (direct, bypasses `New` — the creating user is
    automatically assigned)
  - `assignee_id`: set to the creating user
- If the locked-current creating user is not eligible (e.g., a bot account):
  - `status`: `New` (auto-assignment is skipped — see
    [Auto-Assignment on Unassigned Tickets](#auto-assignment-on-unassigned-tickets))
  - `assignee_id`: `NULL`

See [ticket-service.md](ticket-service.md#create_ticket) for the full
service-layer contract (audit events, CVE uniqueness handling).

**`Capability: create_ticket`**

### Automatic Creation Scope

CVE ingestion is the only automatic creation source; a Ticket without a CVE
is created only manually. A further automatic source requires its own
feature specification and `TicketCreationSource` value (see
[ticket-service.md](ticket-service.md#create_ticket)).

## Title and Description

A Ticket may carry a title and a description of its own, written by users, so
that every user recognizes it and knows what it is about. The CVE stores only
external data ([cve-tracking.md](cve-tracking.md#business-rules), Business
Rule 5), so a Ticket without a CVE has no other text, and neither has a Ticket
whose CVE is a placeholder, such as a reserved CVE under embargo, until its CNA
publishes it ([cve-service.md](cve-service.md#placeholder-records)). These
are typically the Tickets that users create manually.

- `Ticket.title`: `VARCHAR(256)`, nullable. A short name of the Ticket.
- `Ticket.description`: `VARCHAR(4096)`, nullable. What the issue is, who
  reported it, where it is discussed, or other context.

**Values**: a non-null title is a string of 1 through 256 characters, and a
non-null description one of 1 through 4096 characters, the limits of the CVE
JSON 5 `title` and `descriptions[].value`. Neither may be whitespace-only:
every character a Unicode whitespace character, as Python's `str.strip()`
removes them. The OpenAPI document publishes the lengths as `minLength` and
`maxLength` and states the whitespace rule in the description of the member,
since no `pattern` expresses that set exactly (`docs/api-spec.md`, Published
Input Constraints). The text is stored and returned exactly as received,
without trimming, normalization, or interpretation of markup; a client
presents it as plain text. `NULL` means that the Ticket has no text of its own
for that field.

**Every Ticket, beside the CVE's text**: the fields exist for every Ticket,
with or without a CVE and whatever the state of its CVE. They stand beside
`CVE.title` and `CVE.description`; they are Ticket data, never CVE data.

**Precedence**: when a Ticket has its own title, that title represents the
Ticket instead of the title of its CVE; when the Ticket's `title` is `NULL`,
the CVE's title, if any, represents it. The same holds for the description.
Ticket responses return the Ticket's text and the CVE's text in separate
fields, without a field that combines them, so that a client applies the
precedence and can still show the CVE's text: [TicketDetail](#ticketdetail)
returns `title` and `description` beside `title` and `description` of its
`cve`, and [TicketSummary](#ticketsummary), the row of a list, returns only
`title` beside `cve.title`.

**No description in a list**: neither the Ticket's description nor the CVE's
is part of a [TicketSummary](#ticketsummary). A list row names the Ticket by
its title, and either description can be long (up to 4096 characters for the
Ticket's; a CVE description written by a source is longer), so that every
list page would carry and read text that a list does not show. A client reads
the descriptions of one Ticket from [Get Ticket](#get-ticket); the CVE's is
also returned by List CVEs ([cve-tracking.md](cve-tracking.md#list-cves)).

**No automatic change**: Sentinel never copies, clears, or overwrites either
text by itself. CVE association, CVE ingestion, the population of a
placeholder CVE, status transitions, duplicate marking, confidentiality
changes, and every other workflow leave the Ticket's text unchanged, and the
Ticket's text is never written to the CVE. A user returns a Ticket to the
CVE's text by clearing its own field with [Update Ticket](#update-ticket).

**Writers**: a user writes the text at creation through
[Create Ticket](#create-ticket) (`create_ticket` capability), and sets,
changes, or clears it afterwards through [Update Ticket](#update-ticket)
(`triage_ticket` capability). CVE ingestion never writes it: an automatically
created Ticket starts without text of its own.

**Editorial metadata**: the title and the description are supplementary
editorial metadata, like manual references. They are not a gate input and
have no effect on status, Product eligibility, assignment, priority,
deadlines, or visibility. Writing them is valid in every Ticket status,
`Ignored` and `Duplicated` included, and never assigns a user, reconciles
gates, changes status, refreshes the automatic priority, or exits the manual
zone (see [Mutability Guard](#mutability-guard) and
[Auto-Assignment on Unassigned Tickets](#auto-assignment-on-unassigned-tickets)).

**Search**: the `search` of [List Tickets](#list-tickets) matches the title,
not the description (see [Search](#search)).

**Confidentiality**: the title and the description of a confidential Ticket
are protected Ticket-derived content: they can name an embargoed issue and its
reporter. Like every other content of the Ticket, they reach only callers who
can see it, through Ticket reads and the Ticket audit log, and the `search`
matches them only within the visible candidate set
([Confidentiality Filtering](#confidentiality-filtering), Read Atomicity).

**Audit**: every effective change of either field, at creation included,
creates one `title_changed` or `description_changed` event (see
[ticket-audit-log.md](ticket-audit-log.md#event-type-contract)).

> **Design note — beside the CVE, not instead of it**: the Ticket's text never
> replaces the CVE's in the data. A provisional title written under embargo
> stays when the CNA later publishes the official one, and the Ticket does not
> change its name under its users; the CVE's title stays readable in its own
> field, so the difference remains visible, and clearing the Ticket's title
> returns to it. A rule that allowed the text only while the CVE has none
> would depend on the state of the CVE, which changes when a placeholder is
> published. A title is not required for a Ticket without a CVE: the
> requirement would not cover a placeholder CVE, which also has no title,
> and would reject manual creations that are valid without one.

## Severity Resolution

Ticket severity is resolved transparently — the API exposes a single
`severity` field. The resolution logic is internal to the service
layer.

### Resolution Rules

1. If the ticket has a CVE (`cve_id IS NOT NULL`): severity =
   `cve.severity` (derived from CVSS assessments via the resolution
   cascade — see `docs/features/tickets/cvss-scoring.md`). Note:
   `cve.severity` can be `null` if no CVSS data is available yet. It is
   CVE-owned state and remains current when the CVE is ticketless or associated
   with an inactive Ticket; Product eligibility propagation is separate
2. If the ticket does not have a CVE (`cve_id IS NULL`): severity =
   `ticket.severity_manual`
3. If neither is available: severity = `null` (unresolved)

### severity_manual Field

- `Ticket.severity_manual`: VARCHAR(20) (Critical, High, Medium, Low, None),
  nullable
- Set manually by an authorized acting user via the API
- Only used when `cve_id IS NULL`
- Mutually exclusive with `cve_id` at the database level
  (`chk_ticket_severity_manual_cve_exclusive`): at most one can be
  non-NULL at any given time
- When a CVE is associated later (`associate_cve`), `severity_manual` is
  cleared to `NULL` in the same transaction. The automatic severity from
  CVSS takes over. The acting user's previous manual assessment is preserved in
  the audit trail (`severity_changed` events)

## Priority

Every Ticket exposes an effective `priority` (`P1`–`P4`, or `null` when not yet
prioritizable). It is derived automatically from the resolved severity above
and the exploitation evidence of the associated CVE, and an authorized acting
user may override it. Every Ticket also exposes its automatic priority, its
override with who set it and when, and the basis of its automatic priority.
Priority is informational only: it is not a gate input and never affects
status, Product eligibility, or assignment. The complete contract is in
[ticket-priority.md](ticket-priority.md).

## Remediation Deadlines

Every Ticket exposes read-time due dates derived from its resolved severity and
immutable `created_at` or, when it has a
[Coordinated Release Date](#coordinated-release-date), from `created_at` and
that date: one per actor phase (`triage_due_at`, `submission_due_at`,
`um_due_at`, `qa_due_at`) and the final `release_due_at`.
Each track additionally exposes per-phase milestone statuses and its
`current_phase`. Each Ticket exposes its own `current_phase`, the earliest open
phase of its remediation among the phases that Sentinel observes, and
`current_phase_milestone`, which states whether that phase is past due.
Deadlines and phases are informational only: they are not gate inputs, are
never persisted, and never affect status, Product eligibility, or assignment.
The complete contract is in [ticket-deadlines.md](ticket-deadlines.md).

## Ticket Lifecycle

### Statuses

| Status     | Description |
|------------|-------------|
| New        | Initial pre-gate state. The Ticket has not yet been admitted to automatic gate evaluation. Assignment presence does not define the status. |
| Analysis   | Gate-zone floor. At least one Analyzed-gate condition is currently false, or the Ticket has just left `New` or the manual zone and has not qualified for a higher gate result. Assignment is irrelevant. |
| Analyzed   | Every Analyzed-gate condition is true and at least one actionable track is not resolution-complete. Assignment is irrelevant. |
| Resolved   | Every Analyzed-gate condition is true and every actionable track is resolution-complete under the CVE-aware formula below. Assignment is irrelevant; track `delivery_status` is not a gate input. |
| Ignored    | Manual-zone isolation for an issue that is not currently being worked. It can be entered manually only from `New` or `Analysis`, or automatically from `New` after CVE rejection or under the auto-ignore policy of the CVE's CNA, and it always carries the [reason](#ignore-reason) why the Ticket is ignored. Gates and ordinary mutations do not operate in this status. |
| Duplicated | Manual-zone isolation for a Ticket represented by another non-Duplicated Ticket. The duplicate link is required and the status is reversible through its dedicated exit workflow. |

**Design note — why Analyzed → Ignored is intentionally excluded**: A ticket
in Analyzed status has had all its packages and tracks fully evaluated. If a VA
later determines the CVE does not require action, the natural workflow is to
exclude the remaining packages. Each exclusion calls
`reconcile_ticket_status()`; once no track remains manually included, the
"at least one package" gate condition fails and the Ticket automatically
regresses to Analysis. At that point the VA can use the existing Analysis →
Ignored transition. Adding a direct Analyzed → Ignored transition would bypass
the package exclusion step, leaving included affectedness data attached to an
Ignored Ticket. The regression path ensures a clean state.

### Status Transition Diagram

```
                         highest-valid gate result
New ──assignment──→ Analysis ⇄ Analyzed ⇄ Resolved
 │                     ╲_________________╱
 ├──manual/automatic──→ Ignored ──dedicated exit──→ evaluated gate status
 └──manual────────────→ Duplicated ─dedicated exit→ evaluated gate status

Analysis ──manual──→ Ignored
Analysis / Analyzed / Resolved ──manual──→ Duplicated
```

### Status Transitions

The following matrix is exhaustive. A transition not represented by one of its
rows is illegal. "Evaluated" means the owner prepares the `Analysis` floor and
then records one semantic transition from the preserved source status to the
highest valid gate-zone status (`Analysis`, `Analyzed`, or `Resolved`). A
user's Reopen instead records the user's transition from `Ignored` to the
`Analysis` floor and then, for a higher result, a system transition from
`Analysis` to it.

| From | To | Trigger | Mode and actor | Owning service/function |
|---|---|---|---|---|
| `New` | `Analysis` | First explicit assignment, or implicit assignment by a qualifying modifying operation | Explicit or implicit user action; status event is system-attributed | `ticket_service.assign_ticket()` or `ticket_mutations.auto_assign_actor()` |
| `New` | `Ignored` | User invokes Ignore with a reason | Manual; acting user | `ticket_service.ignore_ticket()` |
| `New` | `Ignored` | Associated CVE changes to `REJECTED`, or ingestion creates the Ticket for an already-`REJECTED` orphan CVE; the reason is `cve_rejected` | Automatic; system | `cve_service.upsert_cve()` orchestrates `ticket_service.ignore_new_for_rejected_cve()` |
| `New` | `Ignored` | Ingestion creates the non-confidential Ticket of a published CVE whose CNA is under the auto-ignore policy, or records or changes the CNA of its CVE to such a CNA; the reason is `cna_policy` (`docs/features/tickets/cna.md`, When the Policy Applies) | Automatic; system | `cve_service.upsert_cve()` orchestrates `ticket_service.ignore_new_for_cna_policy()` |
| `Analysis` | `Ignored` | User invokes Ignore with a reason | Manual; acting user | `ticket_service.ignore_ticket()` |
| `New`, `Analysis`, `Analyzed`, `Resolved` | `Duplicated` | User marks the Ticket as duplicate | Manual; acting user | `ticket_service.mark_as_duplicate()` |
| `Ignored` | evaluated `Analysis`, `Analyzed`, or `Resolved` | User invokes Reopen, or associated CVE changes from `REJECTED` to `PUBLISHED` while the reason is `cve_rejected` | Manual: the `Ignored → Analysis` event is attributed to the acting user and a higher gate result to the system; automatic: one system-attributed status event | `ticket_service.reopen_from_ignored()` and `_complete_manual_zone_exit()` |
| `Duplicated` | evaluated `Analysis`, `Analyzed`, or `Resolved` | User invokes Revert Duplicate | Manual; final status event is system-attributed | `ticket_service.revert_duplicate()` and `_complete_manual_zone_exit()` |
| `Analysis` | `Analyzed` or `Resolved` | A gate-relevant mutation makes the corresponding status the highest valid result | Automatic; system | `ticket_mutations.reconcile_ticket_status()` |
| `Analyzed` | `Analysis` or `Resolved` | A gate-relevant mutation changes the highest valid result | Automatic; system | `ticket_mutations.reconcile_ticket_status()` |
| `Resolved` | `Analysis` or `Analyzed` | A gate-relevant mutation invalidates resolution | Automatic; system | `ticket_mutations.reconcile_ticket_status()` |

For a user action on a `New` Ticket, the existing auto-assignment rule still
applies. An actor eligible to be the assignee records `New -> Analysis` before
the requested Ignore or Duplicate transition; an ineligible actor cannot be
assigned and may record the direct `New -> Ignored` or `New -> Duplicated`
transition. These are the same matrix paths, not additional legal targets.

**Note on CVE Rejections**: When a CVE's `cve_state` changes to `REJECTED`
(detectable from any discovery fetcher — NVD, MITRE, or kernel), only its unique
associated Ticket in `New` is automatically transitioned to `Ignored`, with the
reason `cve_rejected`. The same consequence applies after ingestion creates a
Ticket for an already-`REJECTED` orphan CVE. Tickets in `Analysis` or later
statuses are not automatically transitioned — the VA must review the rejection
manually and may ignore a `New` or `Analysis` Ticket with the reason
`cve_rejected`. When the rejection is reverted, a Ticket ignored with that
reason reopens automatically, whoever ignored it. For the complete flow, see
`docs/features/tickets/cve-tracking.md` (Rejection handling and Rejection
revert handling).

**Note on the CNA auto-ignore policy**: when ingestion creates the Ticket of a
published CVE whose CNA is under the policy, or records or changes the CNA of
the CVE of a `New` Ticket to such a CNA, the Ticket is transitioned to
`Ignored` with the reason `cna_policy`, unless it is confidential. The
rejection takes precedence, the policy never ignores a Ticket in another
status, and no event reopens a Ticket that it ignored. For the complete rules
and the order of arrival of the CVE sources, see
`docs/features/tickets/cna.md` (Auto-Ignore Policy).

### Gate: Analysis → Analyzed

For one shared UTC `evaluation_date`, define:

- `M` as every persisted track whose package and track `deleted_at` are both
  `NULL` (the manually included tracks). Product markers and lifecycle do not
  affect membership in `M`.
- `A` as every actionable track under the canonical package-model predicate.
  Therefore `A` is a subset of `M` and a track belongs to `A` only when it has
  at least one actionable Product.

The Analyzed predicate is exactly:

```text
|M| >= 1
AND every track in A has status != ANALYSIS
AND resolved Ticket severity IS NOT NULL
AND (
    Ticket.cve_id IS NULL
    OR at least one canonical SUSE assessment exists in an accepted version
)
```

In prose, all of the following conditions must be met:

1. **At least one manually included track**: at least one
   `TicketPackageTrack` must not be effectively manually excluded through its own or
   its package's `deleted_at`. Product lifecycle does not affect this
   structural completeness check.
2. **All actionable track affectedness decided**: no actionable
   `TicketPackageTrack` is in `ANALYSIS`. A manually included track whose
   Products are all EOL or otherwise non-actionable does not block analysis.
3. **Severity set**: the ticket must have a determined severity (not
   `NULL`). Severity `None` (CVSS score 0.0) IS a valid determined
   severity and satisfies this gate. For tickets with CVE, this is
   derived from CVSS. For tickets without CVE, `severity_manual`
   must be set by an authorized acting user
4. **SUSE CVSS provided** (only for tickets with CVE): at least one canonical
   `SUSE` assessment must exist in any CVSS version currently accepted by
   Sentinel. The current accepted set is v2.0, v3.0, v3.1, and v4.0; any one
   of them satisfies this gate. Assessments from other providers do not. A
   canonical SUSE assessment at the configured `default_cvss_version` does
   not need to be present: the setting controls severity preference and
   eligibility score selection, not this SUSE data-presence gate.

This evaluation is performed automatically by the centralized status
evaluation function (see "Centralized Status Evaluation" below) after
every operation that modifies gate-relevant data. There is no manual
"Mark as Analyzed" action — the transition happens as soon as all
conditions are satisfied.

Conversely, when an owning mutation workflow invokes centralized status
evaluation after any condition ceases to be met (for example, a package is
added with tracks in ANALYSIS, a committed SUSE CVSS deletion is consumed by
its Ticket-scoped propagation workflow, or severity becomes undetermined), the
ticket transitions back from Analyzed to Analysis.

### Gate: Analyzed → Resolved

The Resolved predicate is the Analyzed predicate above AND universal
resolution completeness over `A`. For each actionable track `t`, let `AP(t)`
be its actionable Products and `AEP(t)` the members of `AP(t)` whose persisted
`eligible` value is true. Track `t` is resolution-complete exactly when:

```text
t.status IN {NOT_AFFECTED, WONT_FIX}
OR (
    t.status = FIXED
    AND (
        Ticket.cve_id IS NULL
        OR every Product in AEP(t) has release_evidence IS NOT NULL
    )
)
OR (t.status = AFFECTED AND AEP(t) is empty)
```

Manual exclusion and lifecycle-derived participation are combined only by the
canonical predicates in `docs/features/packages/package-model.md` (Exclusion
and Actionability). The gate observes the resulting sets; it does not make
affectedness, eligibility, delivery, or actionability computations depend on
one another.

A track is **resolution-complete** when any of:

- **(a)** `status` is `NOT_AFFECTED` or `WONT_FIX`, OR
- **(b)** `status = FIXED` AND either the Ticket has no CVE, or every
  actionable eligible Product (`eligible = true`) under it has
  `release_evidence IS NOT NULL`, OR
- **(c)** `status = AFFECTED` AND it has no actionable eligible Products (all
  actionable Products have `eligible = false`, or no actionable Product
  exists).

A track in `ANALYSIS` is never resolution-complete.

The gate observes affectedness, derived actionability, Product eligibility, and
Product `release_evidence` exactly as listed above. A Product whose release
evidence is its own pool, the codestream GA project, a build that its
repositories ship, or the changelogs of those builds (`product_ga`,
`codestream_ga`, `shipped_build`, or `shipped_changelog`) has no
`released_at`; the gate never tests `released_at`.
Track `delivery_status` is not an input to this gate or to the Analyzed gate.
It records independent maintenance pipeline evidence and may be projected
alongside gate-relevant fields without constraining them.

For a Ticket with a CVE, clause (b) uses universal quantification over
actionable eligible Products. If a `FIXED` track has no actionable eligible
Products, the publication condition is vacuously true. For a Ticket without a
CVE, `FIXED` itself is the available source-fix confirmation and the track is
resolution-complete regardless of Product release evidence. This exception
never writes or fabricates publication evidence: every `release_evidence`
remains `NULL` until its owning detector establishes real evidence
(`docs/features/packages/ibs-product-release-detection.md` and
`docs/features/packages/git-product-release-detection.md`, Release
Evidence).
Associating a CVE later
immediately restores the ordinary publication condition and may regress the
Ticket until every then-actionable eligible Product is confirmed released.

Clause (c) enables auto-resolution for the legitimate scenario where a
track is genuinely affected (code vulnerable) but all products under it
are ineligible — there is nothing to wait for, and the "affected, no
fix" fact is preserved (the track stays `AFFECTED`). If a product later
becomes eligible and actionable through its owning mutation workflow (for
example, atomic CVSS propagation, an AIMAAS threshold
update, Product restore, or correction of an EOL lifecycle date), clause (c)
ceases to hold and centralized reconciliation reverts the Ticket to Analyzed.

This evaluation is performed by the centralized status evaluation
function after every operation that modifies track statuses, product
eligibility, or product release confirmation. The Resolved gate is only
reachable when the Analyzed gate is also met (which requires at least one
manually included track). The actionable-track set may be empty, in which case
the Resolved predicate is intentionally true because lifecycle leaves no
current work.
There is no manual "Mark as Resolved" action and no generic force-Resolved
operation. When policy-driven eligibility makes a previously resolved Ticket
actionable again, an authorized acting user records the actual domain decision
through existing
mutations: `WONT_FIX` when no fix will be produced for the complete track, a
Product-specific manual `eligible = false` override when that Product will not
receive a fix despite automatic policy, or exclusion only when the package,
track, or Product is outside Ticket scope. These mutations retain their
ordinary audit and reconciliation behavior.

Conversely, if any track ceases to be resolution-complete (for example,
atomic CVSS propagation changes Product eligibility, an authorized acting user
resets a track status from a final state to `AFFECTED`, or a Product is restored
under an `AFFECTED` track), the owning mutation workflow invokes centralized
reconciliation and the Ticket transitions back from Resolved to Analyzed (or to
Analysis, if the "Analyzed" gates are also no longer met).

#### Deterministic Gate Edge Cases

- No manually included track makes the Analyzed predicate false, even when the
  actionable-track set is empty.
- At least one manually included track with no actionable tracks (including an
  all-EOL tree) satisfies the structural condition. If severity and the
  CVE-specific SUSE condition are also satisfied, both gates are true and the
  Ticket is `Resolved` by empty-set universal quantification.
- A manually included track with no Product is non-actionable. It contributes
  to `M`, does not block on `ANALYSIS`, and does not participate in the Resolved
  quantification.
- Package or track exclusion removes a track from both `M` and `A`. Product
  exclusion or EOL removes only that Product from Product-level participation;
  the track remains actionable if another actionable Product exists.
- Missing lifecycle data means no lifecycle override and therefore does not
  make a Product non-actionable. Missing Products do not create implicit
  lifecycle or release facts.
- Eligibility overrides participate through the persisted effective
  `eligible` value. `eligible = false` removes an actionable Product from
  `AEP(t)`; clearing the override restores the automatic formula and may
  regress or advance the Ticket.
- An actionable `ANALYSIS` track always prevents Analyzed. A non-actionable
  `ANALYSIS` track does not.
- Later exclusion, restoration, lifecycle, affectedness, eligibility,
  severity, SUSE-assessment, Product-creation, release, or CVE-association
  changes are evaluated from current state and may move the Ticket in either
  direction. No prior gate result is sticky.

### Read-Only Gate Projection

The default-CVSS impact preview in
`docs/features/platform/default-cvss-version-operations.md` evaluates the
Analyzed and Resolved predicates above read-only for a hypothetical proposed
default version. It reuses the exact same predicates, sets, and clause
semantics without writing any input. When the projection evaluates these
predicates, which projected inputs it substitutes, and which Tickets
contribute a regression count are defined in
[default-cvss-version-operations.md](../platform/default-cvss-version-operations.md#projected-impact).

- The projection invokes no mutation function. It does not call
  `reconcile_ticket_status()`, acquire the Ticket lock, change a status,
  create a `status_change` event, or register a transaction-local Ticket
  convergence effect.
- `Ignored` and `Duplicated` Tickets remain outside gate projection, exactly
  as they remain outside `reconcile_ticket_status()` and ordinary gate
  evaluation.

### Automatic Status Evaluation

Forward and reverse transitions between Analysis, Analyzed, and
Resolved are governed by a single mechanism: the centralized status
evaluation function (`reconcile_ticket_status`) in the
`ticket_mutations` module. This function re-evaluates gate conditions
after every relevant data change and sets the ticket to the highest
valid status. It is the sole authority for gate-zone status.

- If all "Resolved" AND "Analyzed" gates are met → Resolved
- If all "Analyzed" gates are met → Analyzed
- Otherwise → Analysis (unconditional floor)

`New` is a pre-state outside the gate zone. `reconcile_ticket_status`
skips tickets in `New` status entirely (guard clause). The floor of
the gate zone is `Analysis` — this function never produces `New`.

The `New → Analysis` transition is not a gate evaluation. It is an
explicit one-way event triggered only by the first assignment action:
`auto_assign_actor()` (implicit assignment via any modifying operation
by an eligible user on an unassigned ticket) or `assign_ticket()` (explicit
assignment via the PATCH assignee endpoint). Once a ticket leaves
`New`, it never returns there under normal operation.

Reverse transitions between `Analysis`, `Analyzed`, and `Resolved`
are not special cases — they emerge naturally when gate conditions are
no longer met.

#### Gate Input and Reconciliation Ownership

Every change capable of changing a gate has exactly one mutation owner and one
final reconciliation boundary:

| Gate input or derived set | Change source | Reconciliation owner |
|---|---|---|
| Manual severity | `ticket_mutations.set_severity_manual()` | The same function after the effective mutation |
| CVE association and severity-source handover | `ticket_service.associate_cve()` | The composed association workflow after CVSS and Product propagation |
| CVE severity, canonical-SUSE presence, and CVSS-originated automatic eligibility | CVSS mutation/default-version chains in `ticket_mutations` | The owning chain, at most once after all effective Product changes |
| Track affectedness | `package_service.set_track_status()` | The same function after an effective change |
| Product eligibility override or automatic Product-originated recalculation | `package_service` | The owning package mutation after all Product changes |
| Product `release_evidence` | `package_service.record_product_release()` | The same function after the first effective release observation |
| Package, track, or Product direct exclusion/restoration | `package_service` | The same direct-marker mutation using its one evaluation date |
| Package-tree creation | `package_service.add_package_records()` | The same function when at least one package-tree record is created |
| Lifecycle-derived actionability or passage of the UTC date | `package_service.reconcile_lifecycle_actionability_for_ticket()` | One reconciliation for the selected gate-zone Ticket |
| Manual-zone exit | `ticket_service._complete_manual_zone_exit()` | Exactly one reconciliation after synchronous automatic-eligibility convergence |

Ticket priority is not a gate input and follows
[ticket-priority.md](ticket-priority.md). Its automatic refresh never makes an
otherwise unchanged workflow reconcile. An effective manual override reconciles
once only because it is a modifying operation subject to the
[auto-assignment rule](ticket-mutations.md#auto-assignment-rule).

No gate derives its own affectedness, eligibility, delivery, release, exclusion,
or lifecycle value. A true no-op does not reconcile unless an owning
date-driven lifecycle workflow explicitly evaluates derived actionability.
The read-only impact preview is not a reconciliation owner: it consumes the
same predicates without calling `reconcile_ticket_status()` and without
acquiring the Ticket lock.

An owning composed workflow establishes all of its current gate inputs before
the one final call to `reconcile_ticket_status()`. In particular, immediate
CVSS propagation, including propagation on `Resolved`, applies every applicable
automatic Product update from one UTC `evaluation_date`. An explicit
`Ignored` or `Duplicated` exit first performs its separate synchronous
eligibility convergence. The status evaluator never launches a second
eligibility chain.

All automatic transitions (status promotion and demotion within the
gate zone, the `New → Analysis` promotion) create a `TicketAuditEvent`
with `user_id = NULL` (system action), even when the underlying data
change was initiated by an authorized acting user.

See [ticket-mutations.md](ticket-mutations.md) for the full function
contract, assignment-eligibility sanitation, concurrency control rules,
actionability-aware gate evaluation, and architectural test requirements.

#### Architectural Invariant

> **Ticket status reflects work state, not staffing state.** The status
> of a ticket represents the progress of the analysis work, never the
> assignment state. Assignment is an orthogonal staffing concern.
> Consequently:
>
> - A ticket in `Analysis`, `Analyzed`, or `Resolved` status may have
>   `assignee_id = NULL` (an unassigned ticket awaiting an assignee).
>   This is a valid and expected state, visible in the unassigned queue
>   (`?assignee=none`).
> - `New` is the initial pre-gate state: the Ticket has not yet been admitted
>   to automatic gate evaluation. Once a ticket transitions from `New` to
>   `Analysis`, it never returns to `New` under normal operation.
> - `reconcile_ticket_status` never pushes a ticket below `Analysis`.
>   The floor of the gate zone is `Analysis`, not `New`.
> - Whenever a mutation clears a non-NULL `assignee_id`, the Ticket audit trail
>   contains the corresponding `assignment` event. A Ticket that has never been
>   assigned may validly remain unassigned in the gate zone without an
>   unassignment event.
> - A `New` Ticket on which only users who are not eligible to be its
>   assignee work — bot accounts, or users with effective scope
>   `non_confidential` on a confidential Ticket — stays `New`, unassigned,
>   and outside gate evaluation, with its triage phase open
>   ([ticket-deadlines.md](ticket-deadlines.md#ticket-current-phase)), until
>   an eligible user is assigned explicitly or auto-assigned. This is
>   intended: their operations do not take the Ticket from the unassigned
>   queue.
>
> Tickets created directly by a user eligible to be their assignee
> (`create_ticket()` with a locked-current eligible actor)
> start at `Analysis` and bypass `New` entirely — no `New → Analysis`
> transition occurs and no corresponding `status_change` audit event is
> expected on these tickets.

#### Concurrency Control

Every operation that modifies the `Ticket` row MUST acquire
`FOR UPDATE` on the Ticket row before any modification. See
[ticket-mutations.md](ticket-mutations.md#concurrency-control) for
the full locking rules and
[ticket-service.md](ticket-service.md#concurrency-control) for the
per-operation locking matrix.

### Reassignment

A ticket can be reassigned to another eligible user at any time, as long as
the ticket is in a mutable status (not Ignored or Duplicated). For Ignored
tickets, the dedicated reopen flow (`POST .../reopen`) handles
assignment; for Duplicated tickets, the revert-duplicate flow
(`POST .../revert-duplicate`) handles it. Reassignment does not change
the ticket status. All reassignments are logged in the ticket event
history.

**Target constraint**: the assignment target MUST be eligible to be the
assignee of the Ticket (`docs/features/identity/rbac.md`, Business Rule 10):
an active user who is not a bot account, whose roles grant `triage_ticket`,
and whose effective scope is `all` when the Ticket is confidential. With the
predefined roles, vulnerability analysts can be assigned every Ticket and
restricted analysts every non-confidential Ticket. Attempting to assign to an
inactive user fails with 409 Conflict (`TICKET_ASSIGNEE_INACTIVE`); attempting
to assign to any other ineligible user fails with 400 Bad Request
(`TICKET_ASSIGNEE_NOT_ELIGIBLE`). This applies to the explicit assignment
endpoint (`PATCH .../assignee`).
Every assignment-capable path stabilizes the prospective assignee with a User
`FOR SHARE` lock before any CVE or Ticket lock, evaluates the user's
conditions from that locked state, and evaluates the confidentiality
condition from the locked-current Ticket. Auto-assignment and embedded
assignment are skipped if the acting user is ineligible; explicit assignment
retains the errors above.

**Expected assignee**: a client shows a Ticket as it last read it, and the
assignee it shows can be stale when it requests an assignment. An explicit
assignment can therefore state the assignee that the client expects to
replace, as `expected_assignee_id` of [Assign Ticket](#assign-ticket): the
UUID of that user, or `null` for a Ticket that the client read as unassigned.
A request whose expectation differs from the locked-current assignee fails
with 409 Conflict (`TICKET_ASSIGNEE_CHANGED`), with no write and no audit
event: of two analysts who take the same unassigned Ticket, the second learns
of the first instead of replacing them. A request whose target already is the
assignee remains the idempotent success whatever its expectation, and a
request without an expectation replaces whichever assignee the Ticket has.
Reopen Ticket and Revert Duplicate Status accept no expectation: apart from
leaving that status, no operation changes the assignee of an `Ignored` or
`Duplicated` Ticket, so a client that shows that status also shows the
assignee that the exit replaces. An assignee that the client did not show is
replaced only when the Ticket left that status and returned to it in between
and its assignee changed meanwhile; the audit trail records every replacement,
and this residual is accepted.

**System-initiated unassignment**: tickets are automatically unassigned
in these scenarios:

1. **User deactivation**: bulk unassignment via `deactivate_user` when a
   user is deactivated (see
   [user-service.md](../identity/user-service.md#deactivate_user))
2. **Bot marking**: bulk unassignment via `update_user` when a user becomes a
   bot account (see
   [user-service.md](../identity/user-service.md#update_user))
3. **Role-origin removal**: unassignment via `_unassign_ineligible_tickets`
   from every Ticket for which the user's remaining roles of every origin no
   longer make them eligible — every Ticket when no remaining role grants
   `triage_ticket`, the confidential ones when no remaining role has scope
   `all` (see
   [user-service.md](../identity/user-service.md#private-helpers))
4. **Confidentiality**: making a Ticket confidential clears an assignee who
   is not eligible for the confidential Ticket (see
   [Set Confidentiality](#set-confidentiality))
5. **Assignment-eligibility sanitation**: individual cleanup by
   `reconcile_ticket_status` when it encounters an ineligible assignee
   on a Ticket whose final result is `Analysis` or `Analyzed` (see
   [Assignment Eligibility Sanitization](ticket-mutations.md#assignment-eligibility-sanitization))

Scenarios 1–4 clear only `New`, `Analysis`, and `Analyzed` assignments.
Scenarios 1, 2, and active manual-role uses of scenario 3 are proactive and
serialize with every assignment path on the User lock; scenario 4 serializes
with them on the Ticket lock. Scenario 5 is defensive current-state
sanitation during gate evaluation, including when a preserved `Resolved`,
`Ignored`, or `Duplicated` Ticket returns to `Analysis` or `Analyzed`; it is
not the primary repair for an assignment race. Deferred external-origin
behavior is owned by `identity-provisioning.md`.

### Self-Unassignment

The current assignee can unassign themselves through the explicit assignment
endpoint with `user_id: null` ([Assign Ticket](#assign-ticket)), for example to
return a Ticket that they no longer work on, or that auto-assignment gave them,
to the unassigned queue (`?assignee=none`). Only the current assignee can clear
their own assignment. No user operation unassigns another user: apart from
system-initiated unassignment (above), a Ticket assigned to someone else can
only be reassigned, and handing a Ticket to a named colleague remains an
explicit reassignment.

- Self-unassignment applies in the same statuses as reassignment: every status
  except `Ignored` and `Duplicated`.
- It clears `assignee_id` and creates one `assignment` audit event attributed to
  the caller. It does not change the Ticket status, reconcile gates, or
  auto-assign: the Ticket keeps its status and awaits a new assignee (see
  [Architectural Invariant](#architectural-invariant)).
- On a Ticket without an assignee it is an idempotent success with no effect.
  When another user is the assignee it is rejected with 409
  `TICKET_ASSIGNEE_NOT_CALLER`.
- It can state the expected assignee as an assignment can (see
  [Reassignment](#reassignment), Expected assignee). An effective
  self-unassignment clears the caller, so an expectation other than the caller
  is rejected with 409 `TICKET_ASSIGNEE_CHANGED`, with no effect. The
  idempotent success and `TICKET_ASSIGNEE_NOT_CALLER` take precedence over it.

Auto-assignment is unchanged: a later effective modifying operation by the same
user, while eligible, assigns the Ticket to them again (see
[Auto-Assignment on Unassigned Tickets](#auto-assignment-on-unassigned-tickets)).
See [ticket-service.md](ticket-service.md#unassign_ticket) for the
service-layer contract.

### Auto-Assignment on Unassigned Tickets

When a user who is eligible to be the assignee of a ticket
(`docs/features/identity/rbac.md`, Business Rule 10) performs any
modifying operation on it while `assignee_id = NULL`, the ticket is
automatically assigned to the acting user. The User is locked and checked
before the Ticket lock; the Ticket's confidentiality is checked under the
Ticket lock. A `TicketAuditEvent` with
`event_type = assignment` is created atomically in the same transaction
as the modifying operation. If the acting user is not eligible — for example
a bot account, or a restricted analyst working on a confidential Ticket
through an access grant or package maintainership — auto-assignment is
skipped and the ticket remains unassigned for an eligible user to claim.

If the ticket is in `New` status, `auto_assign_actor()` immediately
promotes it to `Analysis` as an explicit side effect of the assignment,
creating a `status_change` audit event (`New → Analysis`,
`user_id = NULL`). The caller then calls `reconcile_ticket_status`, which
evaluates from `Analysis` upward and may promote further if gate
conditions are already satisfied.

For operations that call `auto_assign_actor` and then immediately set an
explicit status (e.g., `ignore_ticket` → `Ignored`, `mark_as_duplicate`
→ `Duplicated`): `auto_assign_actor` sets `Analysis`, the caller then
sets the explicit status. The audit trail records two `status_change`
events — `New → Analysis` and `Analysis → Ignored` (or `Duplicated`).
This is correct and intentional: the acting user claimed the ticket before
choosing to act on it explicitly.

This rule does not apply to system operations (background tasks,
automated ingestion) or to users who are not eligible to be the assignee of
the ticket.

Manual reference create, update, and delete, and the update of the Ticket's
[title and description](#title-and-description), are also excluded. They
modify only supplementary editorial metadata and never call
`auto_assign_actor()`, reconcile gates, change Ticket status, or exit the
manual zone.

A package-resolution invocation whose only mutation is creation of
system-derived `TicketPackageMaintainer` associations is also excluded. It does
not represent the acting user's package-tree decision and does not invoke
`auto_assign_actor`; if that invocation creates package, track, or Product
state as well, normal auto-assignment applies.

This rule is enforced via the shared helper
`ticket_mutations.auto_assign_actor()`, which is called by all
modules that modify tickets under a `FOR UPDATE` lock
(`ticket_mutations`, `package_service`, `ticket_service`). See
[ticket-mutations.md](ticket-mutations.md#auto_assign_actor) for
the helper's signature and behavior.

### Duplicate Handling

#### Terminology

- **Target**: the non-Duplicated ticket referenced by
  `duplicate_of_id`. The system guarantees this ticket is never in
  Duplicated status (see Invariant below).
- **Original ticket**: the user-facing synonym for "target."

#### Mark-as-Duplicate Operation

A ticket can be marked as duplicate from any **operable** status (New,
Analysis, Analyzed, Resolved). Tickets in the manual zone (Ignored or
Duplicated) are blocked by `ensure_ticket_operable` at the service layer
(409 `TICKET_NOT_MUTABLE`) — an Ignored ticket must be reopened first,
and a Duplicated ticket must be reverted first.

Steps:

1. Lock source and target in the deterministic order defined by
   `ticket_service.mark_as_duplicate()` and require both locked-current Tickets
   to satisfy the canonical visibility predicate. A missing or inaccessible
   root returns 404 `TICKET_NOT_FOUND`.
2. Verify the source ticket is operable (`ensure_ticket_operable` in the
   service layer — rejects Ignored and Duplicated).
3. Verify the target ticket is not in Duplicated status (else 409
   `TICKET_DUPLICATE_TARGET_DUPLICATED`).
4. Verify the target is not the source ticket (else 400
   `TICKET_SELF_DUPLICATE`).
5. Set `duplicate_of_id = target_id` and `status = Duplicated`.
6. Atomically repoint all tickets whose `duplicate_of_id` points to
   the source ticket to point to the target instead. One
   `duplicate_target_changed` audit event is created per repointed
   ticket.
7. If a dependent ticket is locked by a concurrent operation, the
   entire transaction rolls back (409
   `TICKET_DUPLICATE_CONCURRENT_MODIFICATION`). The client should
   re-read source and target state before retrying.

See [ticket-service.md](ticket-service.md#mark_as_duplicate) for the
full service-layer contract (two-phase locking, auto-assignment, audit
events, atomicity guarantee).

#### Revert-Duplicate Operation

When reverting a ticket from Duplicated status
(`ticket_service.revert_duplicate()`):

- `duplicate_of_id` is cleared (set to NULL)
- If the locked-current acting user is eligible to be the assignee of the
  Ticket, the ticket is reassigned to them. If the acting user is not eligible
  (e.g., a bot account), the reassignment step is skipped — the
  ticket retains its current assignee (or remains unassigned)
- The ticket re-enters the gate zone; `reconcile_ticket_status`
  determines the correct status based on current gate conditions only after
  existing automatic Product eligibility synchronously converges from current
  PostgreSQL inputs
- Creates `duplicate_removed`, plus any optional assignment and synchronous
  Product eligibility events, followed by one final system `status_change`

See [ticket-service.md](ticket-service.md#revert_duplicate) for the
full function contract.

The revert is non-retroactive: if other tickets were repointed away
from this ticket during a prior `mark_as_duplicate` operation, they are
not affected by this revert — they remain pointing to their current
target.

#### API Response Behavior

`duplicate_of_id` always points to a non-Duplicated Ticket. The API field
`duplicate_of_ticket_id` contains that target's `SNTL-{n}` identity. Projection
selects the referenced Ticket's `sequence_id` directly without following a
duplicate chain or applying a second protected-content lookup. The raw
`duplicate_of_id` UUID is not exposed in the API.

The link is also readable from the original: the `duplicate_of_ticket_id`
filter of [List Tickets](#list-tickets) lists the visible duplicates of a
Ticket.

#### Invariant

`duplicate_of_id` always points to a non-Duplicated ticket. This is
enforced by `mark_as_duplicate`, which locks the target and verifies
its status before writing. The CHECK constraint
`chk_ticket_duplicate_status_coherence` enforces the bidirectional
implication between status and FK at the database level. Multiple
tickets may reference the same target.

### Status Categories

- **Active tickets**: status `New`, `Analysis`, or `Analyzed`. Actively
  monitored by ticket-scoped external background tasks.
- **Inactive tickets**: status `Resolved`, `Ignored`, or `Duplicated`.
  Excluded from ticket-scoped external monitoring. `Resolved` remains
  operable and may receive local derived reconciliation that causes a
  gate-driven return to an active status; `Ignored` and `Duplicated` remain in
  the manual zone.

## Inactive Statuses and Mutability

### Ignored

Ignored is a **manual-zone status** — `reconcile_ticket_status` never
operates on Ignored tickets. Two exit transitions are allowed:

1. **A user reopens (manual):** a user eligible to be the assignee of the
   Ticket becomes the assignee; an ineligible user's reopen retains the
   current assignee.
2. **System reopens (automatic):** the current assignee is retained, including
   an ineligible assignee when the final gate result is `Resolved`.
   Final reconciliation clears an ineligible assignee only for `Analysis` or
   `Analyzed`. Its only trigger is the revert of a CVE rejection for a Ticket
   whose [ignore reason](#ignore-reason) is `cve_rejected` (see
   `docs/features/tickets/cve-tracking.md`, "Rejection revert handling").

Both transitions go through `ticket_service.reopen_from_ignored()`:
1. For a manual caller, acquires `FOR SHARE` on the acting User; a system caller
   has no User root
2. Acquires `FOR UPDATE` on the Ticket
3. Verifies current status is Ignored
4. Sets assignee when the locked-current actor is eligible
5. Re-enters the gate zone at `Analysis` (the unconditional floor) and clears
   the ignore reason, synchronously converges existing automatic Product
   eligibility from current PostgreSQL inputs, then calls
   `reconcile_ticket_status` once; it may promote to `Analyzed` or `Resolved`
   if gate conditions are already satisfied

A user's reopen records the user's own `status_change` from `Ignored` to
`Analysis` whether or not the assignee changes; the automatic reopen records
only system events
([ticket-service.md](ticket-service.md#reopen_from_ignored), Audit events).

Every successful manual-zone exit registers one transaction-local Ticket
convergence effect, including an exit whose immediate gate result is `Resolved`.
If the final result is `Analysis` or `Analyzed`, reconciliation clears an
ineligible assignee; if it is `Resolved`, the existing assignee is
retained even when that user is ineligible. A broker operational error while
publishing this automatically registered effect is best-effort: it is logged
after commit with exactly one sanitized event and does not change the successful
manual-zone-exit response. Other publication exceptions follow the automatic
owner's failure boundary. An operator can recover an unconfirmed publication
through the complete rerun action below.

See [ticket-service.md](ticket-service.md#reopen_from_ignored) for
the full function contract.

Other consumer modifications on Ignored tickets are blocked — mutation
endpoints return 409 `TICKET_NOT_MUTABLE` (same guard as Duplicated) unless
their owning contract declares an explicit opt-out. The visibility-only
operations `set_confidentiality()`, `grant_access()`, and `revoke_access()`,
the embargo-metadata operation `set_coordinated_release_date()`, and
the supplementary editorial metadata operations `create_reference()`,
`update_reference()`, `delete_reference()`, and `update_ticket()` are explicit
exceptions alongside the dedicated manual-zone exit operations. They may run
while the Ticket remains Ignored or Duplicated, but never assign, reconcile
gates, change status, or exit the manual zone. Blocking gate-relevant data
prevents unexpected status jumps on reopen without preventing an authorized
user from correcting access to embargoed content, maintaining its embargo
date, curating reference links, or correcting the Ticket's title and
description.
Trusted external CVSS ingestion remains the narrow source-owned exception
defined under Modifications in Inactive Statuses; it does not apply Ticket-
  scoped propagation before Ticket convergence.
See [Mutability Guard](#mutability-guard) for enforcement details.

#### Ignore Reason

An `Ignored` Ticket records why it is ignored in `Ticket.ignore_reason`, so that
a client can show the reason, a user can review the Tickets ignored for one
reason, and the automatic reopen applies only to a Ticket whose cause it
removes. The reason exists exactly while the Ticket is `Ignored`: the transition
into `Ignored` writes it, the exit from `Ignored` clears it, and a Ticket in any
other status has none (`chk_ticket_ignore_reason_status_coherence`,
`docs/data-model.md`).

| Value | Meaning | Set by |
|---|---|---|
| `not_shipped` | SUSE ships none of the affected software | A user, through [Ignore Ticket](#ignore-ticket) |
| `cve_rejected` | The associated CVE is rejected | The system, through the automatic `New -> Ignored` of a rejected CVE (`docs/features/tickets/cve-tracking.md`, Rejection handling); or a user, through Ignore Ticket, while the associated CVE is `REJECTED` |
| `cna_policy` | The CNA of the associated CVE is under the auto-ignore policy | Only the system, through the automatic `New -> Ignored` of the policy (`docs/features/tickets/cna.md`, Auto-Ignore Policy) |
| `other` | The Ticket is not worked for another reason | A user, through Ignore Ticket |

- `cve_rejected` names the cause of the ignore, not who decided it: it means
  the same whether the system or a user set it. The `status_change` event of
  the transition into `Ignored` records the reason together with its actor
  (`docs/features/tickets/ticket-audit-log.md`).
- `not_shipped` applies only when SUSE ships none of the affected software.
  When SUSE ships the software and the issue does not affect it, its tracks
  record `NOT_AFFECTED` (`docs/features/packages/package-model.md`, Axis 1:
  Affectedness) and the Ticket resolves through its gates instead.
- A user can choose `cve_rejected` only while the Ticket has a CVE whose
  `cve_state` is `REJECTED`; otherwise Ignore Ticket fails with
  `409 TICKET_CVE_NOT_REJECTED`.
- No user can choose `cna_policy`: it records a system decision, so that the
  Tickets that the policy ignored can be reviewed as such. Ignore Ticket
  rejects it like any other value outside the user reasons.
- The reason does not change while the Ticket stays `Ignored`: no operation
  writes it, and a later rejection of the associated CVE leaves an `Ignored`
  Ticket and its reason unchanged. A user who wants to record another reason
  reopens the Ticket and ignores it again, which requires the reopened Ticket
  to be in `Analysis`: a reopen whose gates give `Analyzed` or `Resolved`
  follows the path of the design note on Analyzed → Ignored above.
- Only `cve_rejected` lets an `Ignored` Ticket leave the manual zone without a
  user: the revert of the rejection reopens it
  (`docs/features/tickets/cve-tracking.md`, Rejection revert handling). A
  Ticket with another reason, `cna_policy` included, stays `Ignored` until a
  user reopens it (`docs/features/tickets/cna.md`, No Automatic Reopen). The
  reason has no other effect on status, gates, assignment, visibility,
  priority, or deadlines.
- The reason is current Ticket state and is never derived from audit history
  (`docs/features/platform/audit-trail-infrastructure.md`, Operational State
  Authority).
- `TicketSummary` and `TicketDetail` expose it as `ignore_reason`, `null`
  unless the Ticket is `Ignored`, and [List Tickets](#list-tickets) filters by
  it.

The migration that adds the column gives every Ticket that is already
`Ignored` the reason `cve_rejected` when its associated CVE is `REJECTED`,
which keeps the reopen of a reverted rejection for it, and `other` otherwise;
it never infers `not_shipped`. The migration creates no audit event and leaves
earlier events unchanged, so a `status_change` into `Ignored` recorded before
it keeps `detail = NULL`.

### Modifications in Inactive Statuses

Tickets in inactive statuses (`Resolved`, `Ignored`, `Duplicated`) are not
included in ticket-scoped external monitoring. Global source synchronization
and local derived reconciliation may still update source-owned or derived data;
they do not poll an inactive Ticket's external package scope.

- **Resolved**: an authorized consumer mutation may apply its documented
  Ticket-scoped consequences immediately and trigger centralized status
  evaluation. Effective manual SUSE mutation, source-owned external CVSS
  ingestion, and default-version recalculation all maintain automatic Product
  eligibility immediately and run at most one final gate reconciliation. A
  resulting `Resolved → Analyzed` or `Resolved → Analysis` transition is an
  ordinary gate-zone regression. `Resolved` remains outside ticket-scoped
  external monitoring until such a regression places it in the active scope
- **Ignored and Duplicated** (manual zone): gate-relevant and ordinary Ticket
  mutation endpoints return 409 `TICKET_NOT_MUTABLE` via
  `ensure_ticket_operable()` in the service layer. The dedicated exit endpoints
  (`POST .../reopen` for Ignored, `POST .../revert-duplicate` for Duplicated)
  the visibility-only confidentiality/grant mutations, and the Coordinated
  Release Date mutation bypass this guard for their separately documented
  purposes. Manual reference create, update, and
  delete, and the update of the Ticket's title and description, likewise
  bypass it because they change only supplementary editorial metadata. These
  editorial operations do not assign, reconcile, change status, or exit the
  manual zone. Trusted source ingestion is not a consumer mutation
  endpoint: it may
  persist non-SUSE external CVSS assessments and exploitation evidence and
  refresh `CVE.severity` and the Ticket's automatic priority, while
  Product eligibility, assignment, gates, and status propagation remain
  deferred until Ticket convergence after manual-zone exit. See
  [Mutability Guard](#mutability-guard) for the consumer enforcement mechanism.

### Mutability Guard

Enforcement of the manual-zone mutability guard is
centralized in the service-layer function `ensure_ticket_operable()`
(defined in `ticket_mutations`). Mutation functions in `ticket_mutations`,
`ticket_service`, and `package_service` call it after acquiring `FOR UPDATE` on
the Ticket row unless their owning contract declares an explicit opt-out.

```python
def ensure_ticket_operable(ticket: Ticket) -> None:
    if ticket.status in (TicketStatus.Ignored, TicketStatus.Duplicated):
        raise TicketNotMutableError()
```

**Scope**:
- Applied to: service-layer mutations unless their owning contract declares an
  explicit opt-out
- NOT applied to: read operations; manual-zone exit functions
  (`reopen_from_ignored`, `revert_duplicate`); visibility-only
  `set_confidentiality`, `grant_access`, and `revoke_access`; embargo-metadata
  `set_coordinated_release_date`; supplementary
  editorial metadata functions `create_reference`, `update_reference`,
  `delete_reference`, and `update_ticket`; asynchronous convergence dispatch;
  CVE on-demand refetch
  preparation; trusted source ingestion that modifies only source-owned
  external CVSS assessment and exploitation evidence, CVE-derived severity, and
  the derived automatic priority; or any other system refresh of the automatic
  priority defined in [ticket-priority.md](ticket-priority.md)

This source-ingestion boundary does not weaken manual-zone immutability:
authenticated consumer APIs may mutate only the internal SUSE assessment and
remain subject to `TICKET_NOT_MUTABLE`; they cannot use the trusted external
caller category. Package eligibility behavior follows the CVSS mutation's
`immediate`, `deferred_until_reactivation`, `not_applicable`, or `none`
disposition and the narrow atomic boundary in `ticket-mutations.md`.

**Relationship with Ticket accessibility**: `docs/features/identity/rbac.md`
owns the canonical visibility predicate and `docs/api-spec.md` owns the request
flows. For a consumer mutation, the mutation service evaluates accessibility
from locked-current Ticket state before this operability guard. The checks are
independent: visibility determines whether the caller may observe the Ticket;
operability determines whether the already-accessible Ticket can accept the
mutation. A thin API dependency may perform a delegated preliminary check where
the request flow requires one, but that check never replaces locked-current
mutation accessibility.

## Tickets Without CVE: Behavioral Differences

When a ticket has no associated CVE (`cve_id IS NULL`), the following
features behave differently:

| Feature | Behavior |
|---------|----------|
| Title and description | Only the Ticket's own `title` and `description`: there is no CVE text to fall back to (see [Title and Description](#title-and-description)) |
| CVSS scoring | Not applicable — no CVE means no CVSS assessments |
| Product eligibility | Automatic calculation still applies using the conservative 10.0 eligibility fallback; this does not make CVSS itself applicable |
| CVSS sync (NVD, Red Hat) | Not applicable — ticket is skipped |
| Severity | Manual via `severity_manual` (editable by an authorized acting user) |
| Priority | Automatic value uses `severity_manual` with no exploitation evidence (`NULL` while `severity_manual` is unset); the manual override applies normally |
| Remediation deadlines | Due dates use `severity_manual` (the 30-day tier while it is unset); track `triage` milestones apply, while later milestones are `null` because delivery and release evidence is not observable (see [ticket-deadlines.md](ticket-deadlines.md#observability-of-later-phases)); the Ticket `current_phase` is therefore `null` while the Ticket is `Analyzed` with an actionable track (see [ticket-deadlines.md](ticket-deadlines.md#ticket-current-phase)) |
| Release tracking (track) | Not applicable — track-level detection relies on CVE-ID in IBS diffs |
| Release tracking (product) | Not applicable — product-level detection relies on the CVE-ID in `updateinfo.xml` advisories and in IBS source diffs |
| CVE rejection handling | Not applicable — no CVE means no `cve_state` changes |
| CVE rejection revert handling | Not applicable |
| Ignore reason `cve_rejected` | Not applicable — Ignore Ticket rejects it with `409 TICKET_CVE_NOT_REJECTED` |
| CNA auto-ignore policy | Not applicable — no CVE means no CNA |
| Gate: SUSE CVSS required | Not applicable — severity is set via `severity_manual` instead |

Packages, tracks, and products can still be added and managed
normally. An authorized acting user can set affectedness statuses and the ticket can
progress through the full lifecycle. A caller with `manage_packages` may set a
track to `FIXED` from any affectedness state while the locked-current Ticket is
CVE-less; `admin_ticket_ops` may do so for any Ticket. On a CVE-less Ticket,
an actionable `FIXED` track is resolution-complete without release evidence.
Sentinel does not invent release evidence. Associating a CVE later restores the
ordinary CVE-backed publication gate and may regress the Ticket.

## Confidential Tickets

Sentinel supports "Confidential Tickets" to securely handle embargoed
vulnerabilities. Confidential tickets restrict read and write access to a
specific subset of authorized users, preventing data leaks prior to public
disclosure.

- **Confidentiality Flag**: A boolean state (`is_confidential`) on the
  Ticket entity that determines if the ticket is under embargo.
- **Visibility predicate**: `docs/features/identity/rbac.md` (Scope and
  Confidential Ticket Visibility) is the single normative definition. This
  specification applies it but does not restate or implement a second variant.
- **Confidentiality Filtering**: Confidential tickets are excluded at
  the database query level for unauthorized users.
  They do not appear in list results, are not returned by detail
  endpoints, and produce no placeholder or redacted resource representation.
  The identifier-only exceptions under Identifier Disclosure Boundary do not
  expose protected content. Authorized users see confidential tickets normally
  alongside non-confidential ones.
- **Assignment**: only a user whose effective scope is `all` can be the
  assignee of a confidential Ticket (`docs/features/identity/rbac.md`,
  Business Rule 10). An explicit `TicketAccessGrant` or package
  maintainership gives visibility, not assignment eligibility. Making a
  Ticket confidential clears an ineligible assignee in `New`, `Analysis`, or
  `Analyzed` (see [Set Confidentiality](#set-confidentiality)).

Ticket response objects (both list and detail) MUST include the
`is_confidential: boolean` field. This field is always present — there
is no information leakage concern because a user only receives tickets
they are authorized to see (see [Confidentiality Filtering](#confidentiality-filtering)).

The same field is part of every Ticket reference in a row outside the Ticket's
own resources that a list or read returns only when the caller can see the
referenced Ticket, so that a client can mark a confidential Ticket without
reading it:

- `CVEAssociatedTicket` of `CVEListItem` and `CVEResourceDetail`
  ([cve-tracking.md](cve-tracking.md#list-cves));
- `TicketPackageRef` of `PackageListItem`
  (`docs/features/packages/package-model.md`, Search Packages Across
  Tickets);
- the maintainer workbench item (`docs/features/packages/maintainer.md`,
  Workbench Row and Privacy Contract); and
- the item of List My Ticket Events
  ([ticket-audit-log.md](ticket-audit-log.md#list-my-ticket-events)).

An identifier-only reference that does not apply the visibility of its Ticket,
such as `duplicate_of_ticket_id` or `existing_ticket_id`
([Identifier Disclosure Boundary](#identifier-disclosure-boundary)), never
carries it: it would reveal that a Ticket the caller cannot see is
confidential.

See `docs/data-model.md` for the `TicketAccessGrant` entity definition
and the `is_confidential` column on the Ticket table.

### Authorization Rules

Every consumer-facing Ticket-derived operation requires authentication and
applies the canonical predicate from `rbac.md`. The predicate's branches are
additive, and visibility never grants capability. Package exclusion disables
only the maintainership branch through that package and restore reactivates
it. Track/Product exclusion, lifecycle or EOL, affectedness, eligibility,
delivery, and Ticket status have no visibility effect.

Internal system workflows outside a consumer caller context, including Celery
fetchers and event consumers, do not use HTTP scope. Their selection and status
rules are defined by their owning background-workflow specifications.

### Confidentiality Filtering

Confidentiality is enforced by model-aware service queries, not by endpoint-
built SQL or a Core model utility. The API resolves authentication and
resource-independent capabilities, delegates caller information to services,
and maps inaccessible outcomes. Services own the database predicate and the
Ticket-, CVE-, package-, reference-, audit-, submission-, and maintainer-query
shapes that consume it.

#### Read Atomicity

A protected read MUST constrain the same database result it returns by the
canonical Ticket visibility predicate. A preliminary existence or visibility
lookup followed by an unconstrained resource query is insufficient.

- Single-resource and nested-resource reads select the Ticket and requested
  Ticket-derived data within one visibility-constrained service operation. A
  missing Ticket, an inaccessible Ticket, or a nested resource that cannot be
  returned under that Ticket's visibility contract produces the resource-
  appropriate not-found response.
- List, search, and count operations establish the visible candidate set before
  client filters, sorting, total calculation, and page slicing. `meta.total`,
  rows, and aggregates therefore describe only visible candidates.
- An assembled Ticket-derived response uses one coherent observation point for
  the Ticket and its components. No component may be selected from a later
  unconstrained Ticket state after an earlier visibility decision. The
  implementation may use one SQL statement, a database snapshot, or another
  mechanism that provides this guarantee; this specification does not prescribe
  the SQL or transaction shape.
- If a grant, maintainership path, or confidentiality state is revoked after a
  completed response's observation point, that response remains valid. A later
  request observes the later committed state and is denied when no visibility
  branch remains.

**Ticket List (`GET /api/v1/tickets`)**:
The list query includes only non-confidential tickets plus confidential
tickets satisfying the canonical predicate. Every filter, search term, sort,
pagination operation, and total applies to that visible candidate set.

**Ticket Assignees (`GET /api/v1/tickets/assignees`)**:
The service selects the users who are the current assignee of at least one
Ticket that satisfies the canonical predicate, and applies the search, the
order, the total, and the page slicing to that candidate set. A user who is
the assignee only of Tickets that the caller cannot see is neither listed nor
counted. See [List Ticket Assignees](#list-ticket-assignees).

**Package Search (`GET /api/v1/packages`)**:
The cross-ticket package search endpoint applies the same
confidentiality filtering as the ticket list. Packages belonging to
confidential tickets are excluded for unauthorized callers. See
`docs/features/packages/package-model.md` (Search Packages Across
Tickets).

**Maintainer Workbench (`GET /api/v1/my/packages/*`,
`GET /api/v1/users/{user}/packages/*`)**:
The maintainer workbench service applies the caller's canonical Ticket
visibility to the same query results used for rows and totals, whoever the
workbench owner is (`docs/features/packages/maintainer.md`, User
Identification and Ownership). Ticket status determines workbench
participation only through the classification contract in
`docs/features/packages/maintainer.md`; this specification does not define a
second workbench predicate. For
`GET /api/v1/my/packages/tickets/{ticket_id}`, malformed, UUID-shaped, missing,
and inaccessible Tickets return `404 TICKET_NOT_FOUND` before Ticket status,
maintainer ownership, or package data is projected. An accessible Ticket with
no qualifying caller work returns the normal three empty collections.

**My Ticket Events (`GET /api/v1/users/me/tickets/audit-log`)**:
The Ticket audit service selects the caller's own events only from Tickets
that satisfy the canonical predicate, and derives the rows, their Ticket
fields, and `meta.total` from that one candidate set. The path identifies no
Ticket, so an event of an invisible Ticket is omitted rather than answered with
`404 TICKET_NOT_FOUND`. See
[ticket-audit-log.md](ticket-audit-log.md#list-my-ticket-events).

**CVE Detail (`GET /api/v1/cves/{cve_id}/...`)**:
`GET /api/v1/cves/{cve_id}` and all endpoints under `/api/v1/cves/{cve_id}/`
use the service-delegated CVE accessibility role in `docs/api-spec.md`.
Ticketless CVEs are accessible to every caller. An associated CVE is selected
only when its Ticket satisfies the canonical predicate. Missing and
inaccessible outcomes both return `404 CVE_NOT_FOUND`, never a Ticket code.

**CVE List (`GET /api/v1/cves`)**:
The service-owned list query includes Ticketless CVEs and CVEs whose associated
Ticket satisfies the canonical predicate. Filtering, sorting, totals, and page
slicing apply to that set.

**CVE Source Listing (`GET /api/v1/cve-sources`)**:
The service-owned listing includes only the source records of that same
accessible CVE set. Filtering, sorting, totals, and page slicing apply to those
records. See `docs/features/tickets/cve-service.md` (Global CVE Source
Listing).

#### Mutation Atomicity

Consumer mutations authorize against the locked-current pre-mutation Ticket.
After authentication and any resource-independent capability check, the
mutation service acquires the applicable roots in its owning lock order,
including each protected Ticket, and applies the canonical predicate to each
protected Ticket before operability,
nested-resource ownership, state or transition guards, no-op classification,
writes, auto-assignment, audit, reconciliation, or post-commit-effect
registration. Multi-root operations retain the deterministic lock order in
their owning mutation contract.

If the Ticket is missing or inaccessible at that point, the operation returns
`TICKET_NOT_FOUND` and performs zero writes, assignment, audit events,
reconciliation, or post-commit effects. Caller identity, roles, and effective
scope resolved at request start are not reconstructed mid-request; Ticket-side
confidentiality, grants, and included-package maintainership are read from the
locked-current database state.

A permitted workflow that requires external I/O before locking follows the
fourth flow in `docs/api-spec.md`: preliminary service-owned accessibility,
external I/O without a lock, then authoritative locked-current accessibility.
An external failure before the lock retains its documented precedence even if
visibility was concurrently removed; no extra lookup replaces it with 404.

If a mutation was accessible in its locked pre-state and that mutation itself
removes the actor's final visibility path, the mutation and its ordinary success
response complete. For example, a restricted analyst who sees a confidential
Ticket only by maintaining its last included package may exclude that package.
The exclusion, audit, reconciliation, and response succeed normally; later
requests evaluate the committed post-state and return `TICKET_NOT_FOUND` unless
another visibility branch applies.

#### Identifier Disclosure Boundary

`SNTL-{n}` identifiers are not confidential Ticket content. Confidentiality
still hides protected Ticket-derived content and direct reads, but it does not
add identifier redaction, alternate states, or lookup machinery. Ticket UUIDs
are internal and are not an API representation.

The CVE ID of a confidential Ticket is protected Ticket-derived content: it can
identify a RESERVED, unpublished CVE under embargo. It reaches only callers who
can see the Ticket: Ticket reads apply Ticket visibility, and every CVE read,
lists included, selects only accessible CVEs (Confidentiality Filtering;
`docs/api-spec.md`, Anti-Enumeration Boundary).

**Accepted risk — `duplicate_of_ticket_id` and confidential targets**: A
Duplicated ticket that is non-confidential may have a
`duplicate_of_id` pointing to a confidential ticket. The target
identifier (`SNTL-{n}`) appears in the responses of the read API. This
reveals the *existence* of the confidential target ticket but not
its content (the detail endpoint returns 404 for unauthorized
callers, indistinguishable from a non-existent ticket). This is an
accepted risk because: (a) only the identifier is exposed — no
title, CVE, severity, or package data leaks; (b) creating the
duplicate link requires `triage_ticket` capability — users with
this capability via the `vulnerability_analyst` role already have
scope `all`; `restricted_analyst` users have `non_confidential`
scope but initial duplicate targeting requires target accessibility; (c) the
principal exception is a target that becomes inaccessible after the link is
created; and (d) the leak is limited to an identifier. Following that identifier
may return `404 TICKET_NOT_FOUND`.

The existing `409 TICKET_CVE_CONFLICT` response likewise retains
`existing_ticket_id` even when that Ticket is not otherwise visible. It answers
a create or associate request that names the CVE, so it discloses no CVE ID
that the caller did not supply, but it confirms that another Ticket, possibly
an inaccessible one, tracks the supplied CVE. This is an accepted residual: the
request requires `create_ticket` or `triage_ticket`, and a probe for a CVE that
no Ticket tracks does not fail but completes the audited create or associate
mutation.

These are bounded identifier-only exceptions that disclose only `SNTL-{n}`
identifiers; they do not permit protected Ticket content or direct
inaccessible-resource reads.

### Coordinated Release Date

A confidential Ticket may carry a **Coordinated Release Date (CRD)**: the
embargo publication instant agreed with external parties (for example the
upstream project, the reporter, or other vendors). Before the CRD the issue must
remain undisclosed; from the CRD onward SUSE may publish its update and an
authorized user may make the Ticket non-confidential.

- `Ticket.coordinated_release_at` is a nullable `TIMESTAMPTZ` (date and time,
  UTC). It is optional even on a confidential Ticket; `NULL` means no CRD is
  known.
- While a CRD is set, it is the final release deadline of the Ticket:
  upstream and the other vendors publish at the CRD, so an update that SUSE
  has not released by then leaves only SUSE customers exposed. When an SLA
  applies, the remediation deadlines then divide the window from `created_at`
  to the CRD instead of the SLA window
  ([ticket-deadlines.md](ticket-deadlines.md#coordinated-release-window)).
  Like those deadlines, the CRD is informational: it is never an input to a
  status gate, `reconcile_ticket_status()`, Product eligibility, affectedness,
  delivery, assignment, auto-assignment, Ticket accessibility, priority, or any
  fetcher scope. Sentinel never declassifies a Ticket or changes any state
  when the CRD passes. [List Tickets](#list-tickets) instead lists the
  confidential Tickets whose CRD has passed, and orders Tickets by their CRD
  (Embargo filters there).
- It is set at creation (`POST /api/v1/tickets` with `is_confidential: true`)
  or through
  [Set Coordinated Release Date](#set-coordinated-release-date) while the Ticket
  is confidential. A set value may then be moved earlier or later, or cleared,
  at any time, including after declassification and in every Ticket status.
- A CRD is never before the Ticket's `created_at`: an earlier instant is
  rejected with `422 TICKET_COORDINATED_RELEASE_BEFORE_CREATION`, and a
  database CHECK enforces the invariant. An instant at or after `created_at`
  is accepted even when it has already passed.
- An effective `true` to `false` confidentiality transition leaves the CRD in
  place. The retained CRD keeps deciding the remediation deadlines, so an
  update still unreleased after the CRD stays overdue once the issue is
  public, and it stays editable: an authorized user may move or clear it, for
  example when the embargo breaks before the CRD. A non-confidential Ticket
  without a CRD cannot receive one. A retained CRD no longer marks an embargo:
  the Embargo filters of [List Tickets](#list-tickets) match confidential
  Tickets only.
- Every effective change creates one `coordinated_release_changed` event (see
  [Audit Trail](#audit-trail)).

### Audit Trail

Five `TicketAuditEventType` values record confidentiality, embargo metadata, or
explicit and automatic access provenance:

| `event_type` | Trigger | `user_id` | `old_value` | `new_value` | `comment` | `detail` |
|---|---|---|---|---|---|---|
| `confidentiality_changed` | `is_confidential` toggled | Acting user | `"true"` or `"false"` | `"true"` or `"false"` | `NULL` | `NULL` |
| `coordinated_release_changed` | Coordinated Release Date set, changed, or cleared, including at creation | Acting user | Previous CRD in UTC ISO 8601 format, or `NULL` | New CRD in UTC ISO 8601 format, or `NULL` | `NULL` | `NULL` |
| `access_grant_added` | User manually added to access grants | Acting user | `NULL` | Target username | `NULL` | `NULL` |
| `access_grant_removed` | User manually removed from access grants | Acting user | Target username | `NULL` | `NULL` | `NULL` |
| `package_maintainer_added` | Package resolution associated an existing active User with a package occurrence | `NULL` | `NULL` | Target username | `NULL` | `{"package": "fictional-package"}` |

`package_maintainer_added` records acquisition even when the Ticket is not
currently confidential because the retained association can govern a later
confidentiality state. Package exclusion/restoration events record the dynamic
loss/return of effective access; no maintainer-removal event exists.

An effective `false` to `true` confidentiality transition that clears an
ineligible assignee also creates one system `assignment` event after
`confidentiality_changed` (see [Set Confidentiality](#set-confidentiality)).

An effective `true` to `false` confidentiality transition deletes every manual
grant atomically but creates only the one `confidentiality_changed` event. The
automatic deletions are consequences of declassification, not manual revokes,
and therefore create no `access_grant_removed` events. The transition does not
modify the Coordinated Release Date and creates no
`coordinated_release_changed` event. User deactivation and reactivation do not
mutate grants and likewise create no grant event.

See `docs/features/tickets/ticket-audit-log.md` for the audit event
contract and detail JSONB schema.

## API Endpoints

For the service-layer contract (function signatures, locking, audit
event creation) of these operations, see
[ticket-service.md](ticket-service.md).

### Response Schemas

This section defines the response schemas for ticket endpoints. All
endpoints that return a ticket use one of two representations depending
on the context: a compact summary for list views, or a full detail
object for single-ticket views and mutation responses.

**Enum serialization**: all enum values (`status`, `ignore_reason`, `severity`,
`priority`, `workflow_type`, `delivery_status`, `PackageStatus`, and
`cve_state`) are serialized as **lowercase** strings in API responses (e.g.,
`"new"`, `"critical"`, `"affected"`). Request bodies and query parameters also
use lowercase.
The PascalCase forms used elsewhere in this spec (e.g., `New`,
`Analysis`, `Critical`) refer to the logical values; the wire format is
always lowercase.

**Nullable enum fields**: nullable enum fields (e.g., `severity`,
`priority`, `ignore_reason`) serialize as JSON `null` when unset. The enum
value `"none"` is a distinct valid value (CVSS score 0.0), not equivalent to
JSON `null`.

**Exclusion and actionability visibility**: package, track, and Product
entities include a `deleted_at` field (`datetime | null`) that indicates only
direct manual exclusion at that level. They also include derived `actionable` and
`non_actionable_reason` fields. In single-ticket views (`TicketDetail`, `GET
/api/v1/tickets/{ticket_id}/packages`), all records are returned
including non-actionable ones. In cross-ticket search (`GET /api/v1/packages`),
non-actionable packages are excluded. See `docs/features/packages/package-model.md`
for the canonical predicates and reason precedence.

Ticket detail, package detail, and every mutation endpoint that returns
package-tree data or `TicketDetail` follow the canonical evaluation-date
capture and reuse contract in `docs/features/packages/package-model.md`
(Derived Actionability). Responses that project milestone statuses (including
`current_phase_milestone`) or apply the `overdue` filter also capture one
evaluation instant under
[ticket-deadlines.md](ticket-deadlines.md#evaluation-instant).

#### Shared Sub-Schemas

**UserSummary** — inline representation of a user reference. Fields:
`id` (UUID), `username` (string), `full_name` (string | null), `active`
(boolean), `bot` (boolean), `avatar_url` (string | null). See
`docs/api-spec.md`, "User References in Responses" for the canonical
definition.

**TicketAccessGrantResponse** — current projection of one explicit manual
grant:

| Field | Type | Description |
|---|---|---|
| `user` | UserSummary | Current target-user profile, including `active = false` when deactivated |
| `granted_at` | datetime | Original grant creation time in UTC |
| `granted_by` | UserSummary | Current profile of the user who created the grant |

Both user references are complete because users are never physically deleted.
Deactivation changes only the current `active` and `avatar_url` projections;
it does not rewrite or remove grant provenance.

**PriorityBasis** — what the automatic priority of a Ticket is based on (see
[ticket-priority.md](ticket-priority.md#automatic-priority-basis)):

| Field | Type | Description |
|-------|------|-------------|
| `severity` | string \| null | Resolved severity that selects the Decision Table column: `critical`, `high`, `medium`, `low`, `none`, or `null` when unresolved. Equal to the Ticket's `severity` |
| `exploitation` | string | Exploitation level that selects the Decision Table row: `kev`, `active`, `likely`, or `unknown` |
| `evidence` | PriorityEvidence[] | Persisted evidence that decided `exploitation`, ordered `kev`, `ssvc_exploitation`, `epss_percentile`; empty when `exploitation` is `unknown` |

The Decision Table cell of `severity` and `exploitation` is the
`priority_automatic` of the same response, also when a priority override is
set. A client presents the basis from these fields alone: it needs neither the
Decision Table nor the EPSS threshold.

**PriorityEvidence** — one piece of deciding evidence, a union discriminated by
`kind`:

| `kind` | `value` type | `value` |
|---|---|---|
| `kev` | date | `date_added` of the CVE's CISA KEV catalog entry |
| `ssvc_exploitation` | string | CISA SSVC exploitation decision point: `active` or `poc` |
| `epss_percentile` | number | FIRST EPSS percentile rank (0.0–1.0), at or above the threshold of the `likely` level |

`exploitation`, `kind`, and the `value` of a `ssvc_exploitation` element are
response enums (`docs/api-spec.md`, Response Enums).

**CVESummary** — compact CVE representation for list views, without the
description (see [Title and Description](#title-and-description), No
description in a list):

| Field | Type | Description |
|-------|------|-------------|
| `cve_id` | string | CVE identifier (e.g., `CVE-2024-1234`) |
| `title` | string \| null | Brief summary (max 256 chars): the CNA title or the GitHub advisory summary, whichever source wrote last. Null if no source provides one |
| `cna` | CNASummary \| null | CNA that owns the CVE Record, with its display name ([cna.md](cna.md#response-schemas)); `null` when no CNA is recorded |

**CVEDetail** — expanded CVE representation for detail views:

| Field | Type | Description |
|-------|------|-------------|
| `cve_id` | string | CVE identifier (e.g., `CVE-2024-1234`) |
| `title` | string \| null | Brief summary (max 256 chars): the CNA title or the GitHub advisory summary, whichever source wrote last. Null if no source provides one |
| `description` | string \| null | Vulnerability description |
| `published_date` | datetime \| null | Date published (UTC) |
| `modified_date` | datetime \| null | Date last modified (UTC) |
| `cve_state` | string | CVE record state (`"published"` or `"rejected"`). A CVE for which none of the sources that report CVE state (the MITRE, NVD, and kernel CVE sources, see [cve-tracking.md](cve-tracking.md#cve-rejection-handling)) has reported a state yet, such as a placeholder created for a Ticket or a CVE known only from GitHub advisories, reports `"published"`, which then means that its state is unknown (see [cve-service.md](cve-service.md#placeholder-records)) |
| `date_rejected` | datetime \| null | When the CVE was rejected (UTC). `null` if `cve_state` is `"published"` |
| `severity` | string \| null | Unified CVE severity (`CVE.severity`): `critical`, `high`, `medium`, `low`, `none`, or `null` when unresolved |
| `cna` | CNASummary \| null | CNA that owns the CVE Record, as in `CVESummary` |
| `external_identifiers` | CVEExternalIdentifierResponse[] | External identifiers from other naming authorities |
| `kev` | CVEKEVResponse \| null | CISA KEV catalog entry, or `null` when the CVE has no `CVEKEVEntry` |
| `epss` | CVEEPSSResponse \| null | Latest persisted FIRST EPSS snapshot, or `null` when none exists |
| `ssvc` | CVESSVCResponse \| null | Persisted CISA SSVC decision points, or `null` when none exist |
| `cwes` | CVEWeaknessResponse[] | CWE classifications grouped by CWE identifier; empty when none exist |

`CVEDetail` exposes persisted evidence only. It never contains a CVE priority;
Ticket priority and the exploitation classification that consumes this evidence
are defined in [ticket-priority.md](ticket-priority.md).

Source status is available via `GET /api/v1/cves/{cve_id}/sources` — see
`docs/features/tickets/cve-service.md`. Affected product and version entries
are available via `GET /api/v1/cves/{cve_id}/affected-versions` — see
[cve-tracking.md](cve-tracking.md#get-cve-affected-versions).

**CVEKEVResponse**:

| Field | Type | Description |
|-------|------|-------------|
| `date_added` | date | Date the CVE was added to the KEV catalog |
| `reference_url` | string \| null | KEV catalog entry URL, an upstream string that is not validated: it is not guaranteed to be an `http` or `https` URL |

**CVEEPSSResponse**:

| Field | Type | Description |
|-------|------|-------------|
| `score` | number | EPSS probability (0.0–1.0) |
| `percentile` | number | EPSS percentile rank (0.0–1.0) |
| `assessed_at` | date | EPSS assessment date of the retained score. The periodic refresh covers only CVEs with an active Ticket, so the score of any other CVE can be older than the latest EPSS publication (see [cve-sync-epss.md](cve-sync-epss.md)) |

**CVESSVCResponse**:

| Field | Type | Description |
|-------|------|-------------|
| `exploitation` | string | `none`, `poc`, or `active` |
| `automatable` | string | `no` or `yes` |
| `technical_impact` | string | `partial` or `total` |
| `version` | string | SSVC version (e.g., `2.0.3`) |
| `assessed_at` | datetime \| null | When the assessment was performed (UTC) |

**CVEWeaknessResponse** — one element per distinct `CVECWE.cwe_id`, ordered by
ascending Unicode code point of `cwe_id`:

| Field | Type | Description |
|-------|------|-------------|
| `cwe_id` | string | CWE identifier (e.g., `CWE-79`) |
| `sources` | string[] | Every persisted provider that assigned this CWE, exact-deduplicated and ordered by ascending Unicode code point |

**CVEExternalIdentifierResponse** — external vulnerability identifier:

| Field | Type | Description |
|-------|------|-------------|
| `source` | string | Naming authority: `"ghsa"`, `"pysec"`, or `"rustsec"`, the lowercase values of `CVEExternalIdentifierSource` (`docs/data-model.md`) |
| `identifier` | string | External ID (e.g., `"GHSA-xxxx-xxxx-xxxx"`) |
| `url` | string \| null | Direct link to the advisory page, an upstream string that is not validated: it is not guaranteed to be an `http` or `https` URL |

**ProductDetail** — product within a track:

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | TicketPackageProduct primary key |
| `product_cpe` | string | Canonical public identity of the related catalog Product |
| `product_name` | string | Product display name (from `Product.display_name`) |
| `eligible` | boolean | Whether this product receives the fix |
| `is_eligible_override` | boolean | `true` if an authorized acting user manually set eligibility |
| `eligibility_override_by` | UserSummary \| null | Current profile of the user who set the current eligibility override, including `active = false` when deactivated; `null` when `is_eligible_override` is `false`. See `docs/features/packages/package-model.md` (Override Model) |
| `eligibility_override_at` | datetime \| null | When the current eligibility override was set (UTC): the time of the change that set its current value, equal to the `created_at` of that change's `product_eligibility_changed` event; `null` when `is_eligible_override` is `false` |
| `release_evidence` | string \| null | Evidence that established that the fix reached the Product: `advisory` (a validated stable security advisory in the Product's repositories names the CVE), `track_release` (a release of the track that carries the fix reached the Product's repositories), `product_ga` (the Product's own GA, its pool repository, ships a build of the track that carries the fix), `codestream_ga` (the track's GA project already contains the fix), `shipped_build` (for a Git track: the Product's repositories ship a build of the package or of one of its flavors that an advisory of the Products of the track, or of a track that covers it, published no earlier than the first advisory of the fix), or `shipped_changelog` (for a Git track: the changelog of every build of the package, or, when the repository ships none, of its flavors, that the first `SUSE:Products:` repository of the Product to ship any of them ships names the CVE); `null` while no evidence is established, which does not prove that the Product lacks the fix. See `docs/features/packages/ibs-product-release-detection.md` and `docs/features/packages/git-product-release-detection.md` (Release Evidence) |
| `released_at` | datetime \| null | UTC time of the release evidence: the advisory issued time for `advisory`, the acceptance time of the delivering release request for `track_release`; `null` for `product_ga`, `codestream_ga`, `shipped_build`, and `shipped_changelog`, which have no time, and while `release_evidence` is `null`. The issued time of an advisory of a Git track is the time of its build, which precedes its publication. Test `release_evidence`, not this field, to tell whether the Product is released |
| `lifecycle_phase` | string \| null | Current Product lifecycle phase for the response's UTC evaluation date |
| `deleted_at` | datetime \| null | Direct manual-exclusion timestamp |
| `actionable` | boolean | Whether the Product currently participates in operational decisions |
| `non_actionable_reason` | string \| null | `package_excluded`, `track_excluded`, `product_excluded`, or `eol` according to canonical precedence; `null` when actionable |

**TrackDetail** — track (codestream) within a package:

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | TicketPackageTrack primary key |
| `workflow_type` | string | `"ibs"` or `"git"` |
| `reference` | string | Codestream name, for example `SUSE:SLE-15-SP6:Update` (`ibs`) or `SUSE:SLFO:1.2` (`git`) |
| `status` | string | PackageStatus enum: `analysis`, `affected`, `not_affected`, `fixed`, `wont_fix` |
| `delivery_status` | string | DeliveryStatus enum: `pending`, `in_progress`, `released` |
| `delivery_relevant` | boolean | Computed field (see `docs/features/packages/package-model.md`) |
| `products` | ProductDetail[] | Products under this track |
| `deleted_at` | datetime \| null | Direct manual-exclusion timestamp |
| `actionable` | boolean | Whether the track has at least one actionable Product and is not manually excluded |
| `non_actionable_reason` | string \| null | `package_excluded`, `track_excluded`, or `no_actionable_products`; `null` when actionable |
| `triage_due_at` | datetime \| null | Due date of the VA triage milestone for this track; `null` when no SLA applies. The track due dates equal those of the Ticket, from the Coordinated Release Date when one is set. See [ticket-deadlines.md](ticket-deadlines.md#due-dates) |
| `submission_due_at` | datetime \| null | Due date of the maintainer submission milestone |
| `um_due_at` | datetime \| null | Due date of the UM (maintenance update team) milestone |
| `qa_due_at` | datetime \| null | Due date of the QA milestone; currently equal to `release_due_at` |
| `release_due_at` | datetime \| null | Final deadline by which the update must be released; `null` when no SLA applies, otherwise the Coordinated Release Date when one is set and the SLA deadline when none is; currently equal to `qa_due_at` |
| `milestones` | TrackMilestones | Per-phase milestone status of this track |
| `current_phase` | string \| null | First phase not yet completed: `triage`, `submission`, `um`, `qa`; `done` when every applicable phase is completed; `null` when no SLA applies or an unobservable (`null`) phase is reached before any pending or overdue phase. See [ticket-deadlines.md](ticket-deadlines.md#current-phase) |

**TrackMilestones** — milestone status per phase of one track. Every member has
the value `done`, `pending` (not completed, due date not past), `overdue` (not
completed, due date past), `not_applicable`, or `null` (no SLA, or the phase is
not observable for this track). A milestone `pending` is unrelated to
`delivery_status = pending`. See
[ticket-deadlines.md](ticket-deadlines.md#track-milestones):

| Field | Type | Description |
|-------|------|-------------|
| `triage` | string \| null | VA (Vulnerability Analyst) affectedness decision |
| `submission` | string \| null | Maintainer submission: a submission request (SR), or a pull request that carries the fix for a Git track |
| `um` | string \| null | UM (maintenance update team) maintenance update: a release request (RR), or a codestream pull request for a Git track |
| `qa` | string \| null | QA testing and publication to every actionable eligible Product |

**PackageDetail** — package within a ticket (detail view only):

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | TicketPackage primary key |
| `package_name` | string | Source package name |
| `tracks` | TrackDetail[] | Tracks (codestreams) for this package |
| `deleted_at` | datetime \| null | Direct manual-exclusion timestamp |
| `actionable` | boolean | Whether the package has at least one actionable track and is not manually excluded |
| `non_actionable_reason` | string \| null | `package_excluded` or `no_actionable_tracks`; `null` when actionable |
| `maintainers` | UserSummary[] | Current User reference of every `TicketPackageMaintainer` association of the package, ordered by `username` (Unicode code point); empty when the package has none. See `docs/features/packages/package-maintainership.md` (API Privacy and Filtering) |

#### TicketSummary

Returned by the list endpoint. Provides enough information for table
views without the full package tree.

| Field | Type | Description |
|-------|------|-------------|
| `ticket_id` | string | Canonical Ticket identity (`SNTL-{n}`) |
| `status` | string | TicketStatus enum: `new`, `analysis`, `analyzed`, `resolved`, `ignored`, `duplicated` |
| `ignore_reason` | string \| null | Why the Ticket is ignored: `not_shipped`, `cve_rejected`, `cna_policy`, or `other`; `null` unless `status` is `ignored`. See [Ignore Reason](#ignore-reason) |
| `severity` | string \| null | Resolved severity (CVSS-derived → manual fallback). Values: `critical`, `high`, `medium`, `low`, `none`, or `null` if unresolved. `null` = no CVSS data and no manual severity set. `"none"` = CVSS score 0.0 (informational) |
| `priority` | string \| null | Effective priority (manual override, otherwise automatic): `p1`, `p2`, `p3`, `p4`, or `null` when not yet prioritizable. See [ticket-priority.md](ticket-priority.md) |
| `priority_automatic` | string \| null | System-derived priority (`Ticket.priority_auto`): `p1`–`p4`, or `null` when not yet prioritizable |
| `priority_override` | string \| null | Manual override (`Ticket.priority_override`): `p1`–`p4`, or `null` when no override is set |
| `priority_override_by` | UserSummary \| null | Current profile of the user who set the current override, including `active = false` when deactivated; `null` when no override is set. See [ticket-priority.md](ticket-priority.md#persistence-and-effective-priority) |
| `priority_override_at` | datetime \| null | When the current override was set (UTC): the time of the change that set its current value, equal to the `created_at` of that change's `priority_changed` event; `null` when no override is set |
| `priority_automatic_basis` | PriorityBasis | What `priority_automatic` is based on |
| `assignee` | UserSummary \| null | Current assignee, or `null` if unassigned |
| `title` | string \| null | The Ticket's own title, or `null` when it has none. When set, it represents the Ticket instead of `cve.title`; when `null`, `cve.title` does, if any. See [Title and Description](#title-and-description) |
| `cve` | CVESummary \| null | Associated CVE summary, or `null` if no CVE |
| `duplicate_of_ticket_id` | string \| null | Duplicate target Ticket identity (`SNTL-{n}`), or `null` |
| `is_confidential` | boolean | Whether the ticket is confidential |
| `coordinated_release_at` | datetime \| null | Coordinated Release Date (embargo publication instant, UTC), or `null` when none is set. When set and an SLA applies, it is `release_due_at` and the due dates divide the window from `created_at` to it, also on a non-confidential Ticket that retains it. See [Coordinated Release Date](#coordinated-release-date) |
| `triage_due_at` | datetime \| null | Due date of the VA triage milestone; `null` when no SLA applies (manual zone or severity `none`). The due dates divide the window from `created_at` to the Coordinated Release Date when one is set, otherwise the SLA window. See [ticket-deadlines.md](ticket-deadlines.md#due-dates) |
| `submission_due_at` | datetime \| null | Due date of the maintainer submission milestone |
| `um_due_at` | datetime \| null | Due date of the UM (maintenance update team) milestone |
| `qa_due_at` | datetime \| null | Due date of the QA milestone; currently equal to `release_due_at` |
| `release_due_at` | datetime \| null | Final deadline by which the update must be released; `null` when no SLA applies, otherwise the Coordinated Release Date when one is set and the SLA deadline when none is; currently equal to `qa_due_at` |
| `current_phase` | string \| null | Earliest open phase of the Ticket among the phases that Sentinel observes: `triage` (Ticket `new` or `analysis`), `submission`, `um`, or `qa` (the Ticket is not `resolved` and at least one track has that milestone `pending` or `overdue`). A phase that a track reports as `null` (not observable) does not hold it back. `null` when no SLA applies. Otherwise `done` when the Ticket is `resolved`, or when no phase is open and no track has an unobservable (`null`) milestone; `null` when no phase is open, the Ticket is not `resolved`, and a track has an unobservable milestone. Differs from the track `current_phase`. See [ticket-deadlines.md](ticket-deadlines.md#ticket-current-phase) |
| `current_phase_milestone` | string \| null | Milestone status of `current_phase`: `overdue` when the Ticket matches the `overdue` filter value of its current phase, otherwise `pending`; `null` when `current_phase` is `done` or `null`. Values are exactly `pending` and `overdue`. Unrelated to `delivery_status = pending` |
| `package_names` | string[] | Exact-deduplicated package names whose `TicketPackage.deleted_at IS NULL`, ordered by ascending Unicode code point (e.g., `["curl", "openssl-3"]`). Product lifecycle actionability does not remove an included package name |
| `created_at` | datetime | Creation timestamp (UTC) |
| `updated_at` | datetime | Last modification timestamp (UTC) |

#### TicketDetail

Returned by the detail endpoint and all mutation endpoints. It repeats the
shared Ticket fields explicitly, replaces the compact `package_names`
projection with the full package tree, and uses expanded CVE data.

| Field | Type | Description |
|-------|------|-------------|
| `ticket_id` | string | Canonical Ticket identity (`SNTL-{n}`) |
| `status` | string | TicketStatus enum: `new`, `analysis`, `analyzed`, `resolved`, `ignored`, `duplicated` |
| `ignore_reason` | string \| null | Why the Ticket is ignored, as in `TicketSummary` |
| `severity` | string \| null | Resolved severity (CVSS-derived → manual fallback). Values: `critical`, `high`, `medium`, `low`, `none`, or `null` if unresolved. `null` = no CVSS data and no manual severity set. `"none"` = CVSS score 0.0 (informational) |
| `priority` | string \| null | Effective priority: `priority_override` when set, otherwise `priority_automatic`. Values `p1`–`p4` or `null` |
| `priority_automatic` | string \| null | System-derived priority (`Ticket.priority_auto`): `p1`–`p4`, or `null` when not yet prioritizable |
| `priority_override` | string \| null | Manual override (`Ticket.priority_override`): `p1`–`p4`, or `null` when no override is set |
| `priority_override_by` | UserSummary \| null | User who set the current override, as in `TicketSummary` |
| `priority_override_at` | datetime \| null | When the current override was set (UTC), as in `TicketSummary` |
| `priority_automatic_basis` | PriorityBasis | What `priority_automatic` is based on |
| `assignee` | UserSummary \| null | Current assignee, or `null` if unassigned |
| `title` | string \| null | The Ticket's own title, as in `TicketSummary` |
| `description` | string \| null | The Ticket's own description, or `null` when it has none. When set, it represents the Ticket instead of `cve.description`; when `null`, `cve.description` does, if any. See [Title and Description](#title-and-description) |
| `cve` | CVEDetail \| null | Expanded CVE data with dates, or `null` if no CVE |
| `duplicate_of_ticket_id` | string \| null | Duplicate target Ticket identity (`SNTL-{n}`), or `null` |
| `is_confidential` | boolean | Whether the ticket is confidential |
| `coordinated_release_at` | datetime \| null | Coordinated Release Date (embargo publication instant, UTC), or `null` when none is set. When set and an SLA applies, it is `release_due_at` and the due dates divide the window from `created_at` to it, also on a non-confidential Ticket that retains it. See [Coordinated Release Date](#coordinated-release-date) |
| `triage_due_at` | datetime \| null | Due date of the VA triage milestone; `null` when no SLA applies (manual zone or severity `none`). The due dates divide the window from `created_at` to the Coordinated Release Date when one is set, otherwise the SLA window. See [ticket-deadlines.md](ticket-deadlines.md#due-dates) |
| `submission_due_at` | datetime \| null | Due date of the maintainer submission milestone |
| `um_due_at` | datetime \| null | Due date of the UM (maintenance update team) milestone |
| `qa_due_at` | datetime \| null | Due date of the QA milestone; currently equal to `release_due_at` |
| `release_due_at` | datetime \| null | Final deadline by which the update must be released; `null` when no SLA applies, otherwise the Coordinated Release Date when one is set and the SLA deadline when none is; currently equal to `qa_due_at` |
| `current_phase` | string \| null | Earliest open phase of the Ticket among the phases that Sentinel observes, as in `TicketSummary`. See [ticket-deadlines.md](ticket-deadlines.md#ticket-current-phase) |
| `current_phase_milestone` | string \| null | Milestone status of `current_phase`, as in `TicketSummary` |
| `packages` | PackageDetail[] | Full package/track/product tree, with the maintainers of each package |
| `created_at` | datetime | Creation timestamp (UTC) |
| `updated_at` | datetime | Last modification timestamp (UTC) |

`TicketDetail` does not include `package_names`; `packages[].package_name`
provides the full-tree equivalent. Unlike `TicketSummary`, it includes the
Ticket's `description` and, in `cve`, the CVE's. `duplicate_of_ticket_id` is
selected from the referenced target's `sequence_id`; no duplicate chain is
followed and no other target content is loaded or exposed.

#### TicketConvergenceDispatchResponse

Returned only by the asynchronous Ticket convergence rerun action.

| Field | Type | Description |
|---|---|---|
| `ticket_id` | string | Canonical external identity of the accessible Ticket (`SNTL-{n}`) |
| `task_id` | string | Transient Celery ID of the newly published root convergence task |

The `task_id` is correlation data only. It is not a durable run resource, has
no status or progress endpoint, and is not a `FetcherRun` identifier.

#### Endpoint → Schema Mapping

| Endpoint | Response Schema |
|----------|----------------|
| `GET /api/v1/tickets` | `TicketSummary[]` (paginated) |
| `GET /api/v1/tickets/assignees` | `UserSummary[]` (paginated) |
| `GET /api/v1/tickets/{ticket_id}` | `TicketDetail` |
| `POST /api/v1/tickets` | `TicketDetail` (201 Created) |
| `PATCH /api/v1/tickets/{ticket_id}` | `TicketDetail` |
| `POST .../associate-cve` | `TicketDetail` |
| `PATCH .../severity` | `TicketDetail` |
| `PATCH .../priority` | `TicketDetail` |
| `PATCH .../assignee` | `TicketDetail` |
| `POST .../ignore` | `TicketDetail` |
| `POST .../duplicate` | `TicketDetail` |
| `POST .../reopen` | `TicketDetail` |
| `POST .../revert-duplicate` | `TicketDetail` |
| `POST .../rerun-reactivation` | `TicketConvergenceDispatchResponse` (202 Accepted) |
| `PATCH .../confidentiality` | `TicketDetail` |
| `PATCH .../coordinated-release-date` | `TicketDetail` |
| `GET .../access` | `TicketAccessGrantResponse[]` (unpaginated) |
| `POST .../access` | `TicketAccessGrantResponse` (200 existing, 201 created) |
| `DELETE .../access/{user}` | No body (204 No Content) |

### List Tickets

```
GET /api/v1/tickets
```

**`Access: Authenticated`**
- **Response schema**: `TicketSummary[]` (paginated)

Lists tickets with filtering, search, pagination, and sorting.

Query parameters:

- `search` (string, optional): free-text search across `SNTL-{n}`
  identifier (prefix-match on numeric part), CVE ID (case-insensitive
  prefix-match),
  package names (case-insensitive substring), external identifiers
  such as GHSA-IDs (prefix-match, case-insensitive), and the titles of the
  Ticket and of its CVE (case-insensitive substring). See
  [Search](#search) for detailed matching behavior per field.
- `status` (string, repeatable, optional): filter by ticket status.
  Accepts one or more values from: `new`, `analysis`, `analyzed`,
  `resolved`, `ignored`, `duplicated`. When multiple values are provided,
  tickets matching any of the specified statuses are returned.
- `ignore_reason` (string, repeatable, optional): filter by
  [ignore reason](#ignore-reason). Accepts one or more values from:
  `not_shipped`, `cve_rejected`, `cna_policy`, `other`. A Ticket that is not
  `Ignored` has no reason and matches no value. Multiple values use OR
  semantics; invalid values follow Enum Filter Validation in
  `docs/api-spec.md`.
- `cna` (string, repeatable, optional): `org_id` of a CNA
  (`docs/features/tickets/cna.md`, CNA of a CVE). Matches the Tickets whose
  CVE's CNA has one of the values; multiple values use OR semantics. A Ticket
  without a CVE, or whose CVE has no CNA, matches no value, and an unknown
  value matches nothing and never returns 404. Each value must be a UUID in the
  hyphenated form; another value produces the global `422 VALIDATION_ERROR`
  (`docs/api-spec.md`, CNA Identifier Resolution). Combined with
  `ignore_reason=cna_policy`, it lists the Tickets that the policy ignored
  whose CVE currently belongs to one of those CNAs.
- `assignee` (string, optional): filter by assignee. Accepts a user UUID,
  a username, or the special value `none` to return only unassigned
  tickets. `none` is a reserved username (`docs/api-spec.md`, User
  Identifier Resolution), so it never selects a user.
- `severity` (string, repeatable, optional): filter by severity level.
  Accepts one or more values from: `critical`, `high`, `medium`, `low`,
  `none`, `unresolved`. `none` matches tickets with severity `None`
  (CVSS score 0.0). `unresolved` matches tickets with `NULL` severity
   (no CVSS data and no manual severity set).
- `priority` (string, repeatable, optional): filter by effective priority.
  Accepts one or more values from: `p1`, `p2`, `p3`, `p4`, `unresolved`.
  `unresolved` matches Tickets whose effective priority is `NULL` (no override
  and no automatic value). Multiple values use OR semantics; invalid values
  follow Enum Filter Validation in `docs/api-spec.md`.
- `overdue` (string, repeatable, optional): filter by past-due, uncompleted
  milestones. Accepts one or more values from: `triage`, `submission`, `um`,
  `qa`. Multiple values use OR semantics; invalid values follow Enum Filter
  Validation in `docs/api-spec.md`. See
  [ticket-deadlines.md](ticket-deadlines.md#ticket-level-overdue-filter) for
  the exact match rules.
- `current_phase` (string, repeatable, optional): filter by the Ticket's
  `current_phase`. Accepts one or more values from: `triage`, `submission`,
  `um`, `qa`, `done`. A Ticket whose `current_phase` is `null` matches no
  value. Multiple values use OR semantics; invalid values follow Enum Filter
  Validation in `docs/api-spec.md`. Combined with the same `overdue` value
  (for example `current_phase=um&overdue=um`), it lists the Tickets whose
  current phase is past due. See
  [ticket-deadlines.md](ticket-deadlines.md#current-phase-filter).
- `maintainer` (string, optional): User UUID or exact username per User
  Identifier Resolution. Matches Tickets with at least one included
  `TicketPackage` associated to that User through
  `TicketPackageMaintainer`. Unknown filter values return an empty result, not
  404. Email input is not accepted.
- `product` (string, optional): canonical Product CPE, matched exactly and
  case-sensitively against the catalog `Product.cpe`, without trimming or
  normalization, like the `cpe` filter of `GET /api/v1/products`
  (`docs/features/packages/product-catalog.md`, List Products). Matches Tickets
  with at least one `TicketPackageProduct` occurrence of that Product that is
  not effectively excluded: its package, track, and Product `deleted_at` are
  all `NULL` (`docs/features/packages/package-model.md`, Manual Exclusion
  Markers). A historical Product (`docs/features/packages/product-catalog.md`,
  List Products) matches like a current one. An unknown CPE returns an empty
  result, not 404.
- `track` (string, optional): track reference, matched exactly and
  case-sensitively against `TicketPackageTrack.reference`, without trimming or
  normalization, for both workflows: an IBS codestream project name, such as
  `SUSE:SLE-15-SP6:Update`, or a Git codestream name, such as `SUSE:SLFO:1.2`.
  Matches Tickets with at least one track of that reference that is not
  effectively excluded: its package and track `deleted_at` are both `NULL`. An
  unknown reference returns an empty result, not 404.
- `duplicate_of_ticket_id` (string, optional): canonical `SNTL-{n}` identity of
  an original Ticket. Matches the Tickets whose `duplicate_of_ticket_id` is
  that value, the duplicates of that Ticket (see Duplicate filter below). A
  value outside the canonical grammar and range of `docs/api-spec.md` (Ticket
  Identifier Resolution) produces the global `422 VALIDATION_ERROR`, like the
  request-body member of [Mark Ticket as Duplicate](#mark-ticket-as-duplicate),
  whose pattern and length bound the parameter also publishes. A canonical
  value that identifies no Ticket, or a Ticket that the caller cannot see, is
  not an error and never returns 404: an unknown value returns an empty
  result, and the visibility of the named Ticket has no effect.
- `is_confidential` (boolean, optional): `true` matches the confidential
  Tickets, `false` the non-confidential ones (see Embargo filters below).
- `coordinated_release_passed` (boolean, optional): `true` matches the
  confidential Tickets whose Coordinated Release Date is at or before the
  evaluation instant of the response; `false` matches every other Ticket (see
  Embargo filters below).
- `page` (integer, optional): page number for pagination (default: 1).
- `per_page` (integer, optional): items per page (default: 20).
- `sort_by` (string, optional): field to sort by (default: `created_at`).
  Valid values: `created_at`, `updated_at`, `severity` (semantic ordering, see Sorting),
  `priority` (effective priority, semantic ordering, see Sorting; `NULL` sorts last),
  `status` (semantic ordering, see Sorting), `ticket_id` (sorts by numeric `sequence_id`),
  `triage_due_at`, `submission_due_at`, `um_due_at`, `qa_due_at`,
  `release_due_at` (Ticket-level due dates; `NULL` sorts last, see
  [ticket-deadlines.md](ticket-deadlines.md#sorting)), `current_due_at` (the
  due date of the Ticket's current phase, or `release_due_at` when the current
  phase is `null` and the Ticket has due dates; `NULL` sorts last), and
  `priority_then_current_due` (effective priority, semantic ordering, see
  Sorting, then the current due date; with the default `desc`, `P1` first and
  the earliest current due date first within one priority; `NULL` sorts last
  for each key). See
  [ticket-deadlines.md](ticket-deadlines.md#current-due-date) for both.
  `coordinated_release_at` is also valid (the stored Coordinated Release Date;
  `NULL` sorts last, see Embargo filters below).
- `sort_order` (string, optional): `asc` or `desc` (default: `desc`).

**Product and track filters.** When both `product` and `track` are supplied,
they apply to the same occurrence rather than as two independent conditions
on the Ticket, as `docs/api-spec.md` (Filtering) permits: a Ticket matches
when at least one occurrence of the Product that is not effectively excluded
lies under a track of that reference. Other Products under the same track
neither add nor prevent a match. An occurrence of the Product under another
track, or a track of that reference without such an occurrence, does not match
on its own and does not prevent a match through another occurrence. Every
other filter combines with them by AND.

Only manual exclusion decides whether an occurrence qualifies. Product
lifecycle and EOL, eligibility and its override, affectedness, delivery,
Product release, and Ticket status have no effect, so neither filter depends on
the evaluation instant. Both filters narrow the Tickets that the caller can see
and change no visibility rule ([Confidentiality Filtering](#confidentiality-filtering);
`docs/features/identity/rbac.md`, Scope and Confidential Ticket Visibility).

A package that an IBS codestream inherits through a link from an older
codestream is tracked in its origin codestream
(`docs/features/packages/package-model.md`, Codestream), so `track` with the
inheriting codestream does not find a Ticket through that package. `product`
finds the Tickets of a Product whichever track delivers the package to it.

**Duplicate filter.** An original is never Duplicated
([Duplicate Handling](#duplicate-handling), Invariant), so
`duplicate_of_ticket_id` lists the complete, flat set of the duplicates of the
named Ticket, each in status `duplicated`. The filter reads the current link:
it lists the duplicates that a Mark-as-Duplicate repoint has moved to the named
Ticket (Mark-as-Duplicate Operation, step 6), and no longer lists a Ticket
under an original that a repoint has moved it away from, nor a Ticket whose
link Revert Duplicate has cleared. A value that names a Duplicated Ticket
returns an empty result. Every other filter combines with it by AND.

The filter narrows the Tickets that the caller can see and changes no
visibility rule ([Confidentiality Filtering](#confidentiality-filtering)): a
duplicate that the caller cannot see is neither listed nor counted, while the
visibility of the named Ticket has no effect. Every listed row already carries
the identifier of its original as `duplicate_of_ticket_id`
([Identifier Disclosure Boundary](#identifier-disclosure-boundary)), so the
filter discloses no identifier, and an original that the caller cannot see and
that has no duplicate visible to the caller returns the same response as an
unknown value. The repoint of Mark-as-Duplicate also moves the duplicates of
the source that the caller cannot see
([ticket-service.md](ticket-service.md#mark_as_duplicate)), so a client that
names the duplicates of a Ticket before marking it as duplicate, for example
in the confirmation of that operation, names the visible ones only.

**Embargo filters.** `is_confidential` and `coordinated_release_passed` list
the confidential Tickets and, among them, those whose
[Coordinated Release Date](#coordinated-release-date) has passed, whose
declassification an authorized user has yet to perform:

- The `is_confidential` filter matches the Tickets whose `is_confidential`
  equals its value.
- `coordinated_release_passed=true` matches a Ticket exactly when it is
  confidential and its `coordinated_release_at` is set and at or before the
  evaluation instant. `coordinated_release_passed=false` matches every Ticket
  that `true` does not match: a non-confidential Ticket, a confidential Ticket
  without a CRD, and one whose CRD lies after the instant. A CRD retained on a
  non-confidential Ticket no longer marks an embargo and therefore never
  matches `true`, although it still decides the due dates.

The boundary is inclusive because SUSE may publish from the CRD onward, while a
due date is past only strictly before the instant. The comparison uses the one
evaluation instant of the response, which also decides its milestone statuses
and the `overdue` filter
([ticket-deadlines.md](ticket-deadlines.md#evaluation-instant)), so the rows
and `meta.total` agree and do not depend on the client's clock. Ticket status
has no effect on either filter: a confidential `Resolved`, `Ignored`, or
`Duplicated` Ticket whose CRD has passed still matches, because its
confidentiality and its CRD remain editable in every status. The two filters
combine with each other and with every other filter by AND; for example
`is_confidential=true&coordinated_release_passed=false` lists the confidential
Tickets whose CRD has not passed or that have none.

`sort_by=coordinated_release_at` orders by the stored `coordinated_release_at`,
a CRD retained on a non-confidential Ticket included, so that the order agrees
with the `coordinated_release_at` of the returned rows. Tickets without a CRD
sort last in both directions under Nullable Sort Field Ordering in
`docs/api-spec.md`. With `is_confidential=true` and `sort_order=asc`, the
sort therefore lists the confidential Tickets with the earliest CRD first, the
passed CRDs before the coming ones, and those without a CRD last.

Both filters narrow the Tickets that the caller can see, require no
capability, and change no visibility rule
([Confidentiality Filtering](#confidentiality-filtering);
`docs/features/identity/rbac.md`, Scope and Confidential Ticket Visibility).
Every listed row already carries `is_confidential` and
`coordinated_release_at`, so neither filter discloses anything that the rows do
not.

Response: paginated `TicketSummary` array in standard
`{"data": [...], "meta": {...}}` envelope (200 OK).

### List Ticket Assignees

```
GET /api/v1/tickets/assignees
```

**`Access: Authenticated`**
- **Response schema**: `UserSummary[]` (paginated)

Lists the users who are the current assignee of at least one Ticket that the
caller can see, in any status, each once. A client reads it, for example, to
offer the values of the `assignee` filter of [List Tickets](#list-tickets):
the users whose Tickets that filter can find, a former analyst included,
without the users who never were the assignee of a Ticket.

Query parameters:

- `search` (string, optional): the search of List Users
  (`docs/features/identity/user-management.md`, List Users): a
  case-insensitive substring of the user's `username`, `email`, or
  `full_name`, with its minimum length of 2 characters. A shorter value
  produces the global `422 VALIDATION_ERROR`. The OpenAPI document publishes
  the minimum length.
- `page` (integer, optional): page number for pagination (default: 1).
- `per_page` (integer, optional): items per page (default: 20).

The endpoint declares no other parameter: `sort_by`, `sort_order`, and the
filters of List Tickets are not declared, so a supplied value is ignored
(`docs/api-spec.md`, Undeclared Query Parameters).

Response: paginated `UserSummary` array in the standard
`{"data": [...], "meta": {...}}` envelope (200 OK):

```json
{
  "data": [
    {
      "id": "uuid",
      "username": "fictional.analyst",
      "full_name": "Fictional Analyst",
      "active": false,
      "bot": false,
      "avatar_url": null
    }
  ],
  "meta": {
    "total": 4,
    "page": 1,
    "per_page": 20
  }
}
```

**Notes**:

- For one database state, `data` and `meta.total` cover exactly the users for
  whom `GET /api/v1/tickets?assignee={id}` returns at least one Ticket to the
  same caller: each User whose UUID is the `assignee_id` of at least one
  Ticket visible to the caller, once, whatever the number, statuses, and
  confidentiality of those Tickets. An unassigned Ticket adds no entry; a
  client offers the value `none` of the `assignee` filter itself.
- Each entry is the complete current User reference (`docs/api-spec.md`, User
  References in Responses). An inactive user and a bot account are listed
  like every other assignee: a change that makes a user ineligible to be an
  assignee clears only the assignments of Tickets in `New`, `Analysis`, or
  `Analyzed`, so the user remains the assignee of their `Resolved`,
  `Ignored`, and `Duplicated` Tickets (`docs/features/identity/rbac.md`,
  Business Rule 10, Retroactive). A client tells them apart by `active` and
  `bot`.
- Entries are ordered by `username` in ascending Unicode code-point order,
  independent of database collation; usernames are unique, so the order is
  total and the pages are deterministic. The order is fixed, like that of the
  User references of a package's maintainers and of List Ticket Actors
  ([ticket-audit-log.md](ticket-audit-log.md#list-ticket-actors)), because a
  client lists the users by name.
- The list is paginated, unlike List Ticket Actors, because its size is
  bounded by the users who were ever the assignee of a Ticket, which grows
  with every analyst who joins and leaves, and not by one Ticket.
- The search, like that of List Users, also matches the `email`, which the
  User reference does not return. It reveals no value that the caller cannot
  read: the user directory returns the email of every user to every
  authenticated caller (`docs/features/identity/user-management.md`, Security
  Considerations).

The candidate set is established from the Tickets that the caller can see,
under the canonical predicate in `docs/features/identity/rbac.md` (Scope and
Confidential Ticket Visibility), before the search, the total, and the page
slicing ([Read Atomicity](#read-atomicity)). A user who is the assignee only
of Tickets that the caller cannot see is neither listed nor counted, so the
endpoint discloses no assignee that List Tickets filtered by `assignee` would
not. The path identifies no Ticket, so the endpoint has no not-found
response: a caller who sees no assigned Ticket receives an empty page with
`meta.total = 0`. The route delegates to
`ticket_service.list_ticket_assignees()`
([ticket-service.md](ticket-service.md#list_ticket_assignees)).

The literal segment `assignees` takes the position of `{ticket_id}` of
[Get Ticket](#get-ticket); it is outside the canonical `SNTL-{n}` grammar, so
it shadows no Ticket (`docs/api-spec.md`, Ticket Identifier Resolution).

> **Design note — a Ticket read, not a directory filter**: the set depends on
> the caller's Ticket visibility, which no field of the directory entry
> carries, and the directory filters only on the fields that its entry
> returns (`docs/features/identity/user-management.md`, Access Level
> Requirements, Design note — two audiences). A filter of List Users would
> also break that rule's guarantee that a query reveals no withheld value.
> The directory filters approximate the set but miss users: by
> `assignment_eligibility`, every inactive user, and by `role`, every user
> who lost the analyst role, both of whom remain the assignee of their closed
> Tickets; the whole directory lists every user account, most of whom never
> had a Ticket. The read therefore belongs to the Tickets, beside List
> Tickets, whose `assignee` filter it serves. It lists only the current
> assignee, which is what that filter matches; the earlier assignees of a
> Ticket are recorded only by its audit log.

### Get Ticket

```
GET /api/v1/tickets/{ticket_id}
```

**`Access: Authenticated`**
- **Response schema**: `TicketDetail`

Returns a single Ticket by canonical `SNTL-{n}` through
`ticket_service.get_ticket_detail()`. The service owns SNTL resolution,
visibility-constrained selection, CVE and assignee projection, duplicate-target
identity, and composition of the package-owned full tree, which names the
maintainers of each package. Source maintainership data, such as SMELT
responses, emails, and groups, is not included. The endpoint validates
transport input, supplies caller information, maps service outcomes, and
performs no business ORM query or response assembly.

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

### Create Ticket

```
POST /api/v1/tickets
```

**`Capability: create_ticket`**
- **Response schema**: `TicketDetail` (201 Created)

Creates a ticket manually. The creating user is automatically assigned, and
the Ticket starts in `Analysis`, if the locked-current user is eligible to be
the assignee of the new Ticket — see [Manual Creation](#manual-creation) and
[Auto-Assignment on Unassigned Tickets](#auto-assignment-on-unassigned-tickets).

Request body:

```json
{
  "cve_id": "CVE-2024-1234",
  "title": "Fictional authentication bypass in fictional-openssh",
  "description": "Reported privately by a fictional researcher.",
  "is_confidential": true,
  "coordinated_release_at": "2026-10-06T14:00:00Z"
}
```

- `title` (string | null, optional): the Ticket's own
  [title](#title-and-description), 1 through 256 characters, not
  whitespace-only, not trimmed. Omitted or `null` creates the Ticket without
  a title. Accepted with and without `cve_id`. Another value, such as an
  empty, whitespace-only, or longer string, produces the global
  `422 VALIDATION_ERROR`
- `description` (string | null, optional): the Ticket's own
  [description](#title-and-description), 1 through 4096 characters, not
  whitespace-only, not trimmed. Omitted or `null` creates the Ticket without
  a description. Another value produces the global `422 VALIDATION_ERROR`
- `cve_id` (string, optional): CVE identifier string to associate with
  the ticket. If provided, it must match the canonical CVE-ID format
  (`^CVE-[0-9]{4}-[0-9]{4,}$`, validated via
  `core.identifiers.is_valid_cve_id`); on mismatch → 422
  `CVE_INVALID_FORMAT`. Empty strings are rejected like any other
  non-matching value — clients that intend "no CVE" must omit the field
  or send `null`. If the CVE is not in the database, a minimal CVE record
  is created and on-demand freshness fetch is prepared regardless of whether
  the CVE was new or already present (see
  `docs/features/tickets/cve-service.md`, "On-Demand Fetch: fetch_single_cve")
- `severity` (string, optional): initial manual severity (critical,
  high, medium, low, none). If omitted, severity is `null` (unresolved)
  until set by the user. Must not be provided when `cve_id` is also
  provided — severity is derived from CVSS; providing both yields 409
  `TICKET_SEVERITY_DERIVED`
- `is_confidential` (boolean, optional): if `true`, the ticket is
  created as confidential. When the field is present (`true` or `false`),
  it requires the `manage_confidentiality` capability in addition to
  `create_ticket`; if the caller lacks `manage_confidentiality`, the
  endpoint returns 403 `AUTH_INSUFFICIENT_PERMISSION`. When the field is
  absent, the Ticket is created non-confidential and the capability is not
  checked (see [rbac.md](../identity/rbac.md), Business Rule 13). Omitting
  the field is therefore not equivalent to sending `false`, and the OpenAPI
  document publishes no default for it
- `coordinated_release_at` (datetime | null, optional): initial
  [Coordinated Release Date](#coordinated-release-date). Accepted only
  together with `is_confidential: true`; a non-null value with
  `is_confidential` omitted or `false` fails schema validation with the global
  `422 VALIDATION_ERROR`. Omitting the field or sending `null` creates the
  Ticket without a CRD. A value without a UTC offset is interpreted as UTC; a
  value with an offset is converted to UTC. A value before the creation
  instant of the Ticket, its `created_at`, is rejected with
  `422 TICKET_COORDINATED_RELEASE_BEFORE_CREATION`; this
  check follows those of `TICKET_SEVERITY_DERIVED` and `CVE_INVALID_FORMAT`
  and precedes that of `TICKET_CVE_CONFLICT`. The value has the bounds of
  [Set Coordinated Release Date](#set-coordinated-release-date), whose
  latest accepted instant is `9999-12-31T23:59:59.999998Z`. Because the field
  requires `is_confidential: true`, it is covered by the same
  `manage_confidentiality` requirement

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(201 Created).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 422 | `CVE_INVALID_FORMAT` | `cve_id` provided but does not match `^CVE-[0-9]{4}-[0-9]{4,}$` or exceeds 20 characters |
| 422 | `TICKET_COORDINATED_RELEASE_BEFORE_CREATION` | `coordinated_release_at` is before the creation instant of the Ticket |
| 409 | `TICKET_CVE_CONFLICT` | CVE is already associated with another Ticket. Response includes `existing_ticket_id` (`SNTL-{n}`) |
| 409 | `TICKET_SEVERITY_DERIVED` | Both `cve_id` and `severity` provided; severity is auto-derived from CVSS |

### Update Ticket

```
PATCH /api/v1/tickets/{ticket_id}
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Sets, changes, or clears the Ticket's own
[title and description](#title-and-description) through
`ticket_service.update_ticket()` (see
[ticket-service.md](ticket-service.md#update_ticket)). The request follows
Partial Update Semantics in `docs/api-spec.md`.

Request body:

```json
{
  "title": "Fictional heap overflow in fictional-libarchive",
  "description": "Reported by a fictional researcher."
}
```

To clear the title and return the Ticket to the title of its CVE, if any:

```json
{
  "title": null
}
```

- `title` (string | null, optional): a string of 1 through 256 characters,
  not whitespace-only and not trimmed, sets or replaces the title; JSON `null`
  clears it; omitted keeps it
- `description` (string | null, optional): a string of 1 through 4096
  characters, not whitespace-only and not trimmed, sets or replaces the
  description; JSON `null` clears it; omitted keeps it

A body without either member, or with another value of either, such as an
empty, whitespace-only, or longer string, produces the global
`422 VALIDATION_ERROR`; a body without either member carries the message
`At least one field must be provided.`

The operation is valid in every Ticket status, `Ignored` and `Duplicated`
included: it changes only supplementary editorial metadata, does not call
`ensure_ticket_operable()`, and never returns `TICKET_NOT_MUTABLE`. It never
auto-assigns, reconciles, changes status, or exits the manual zone.

After the locked-current accessibility check (`404 TICKET_NOT_FOUND`), a
request whose supplied values equal the stored ones is an idempotent success
that writes nothing, keeps `updated_at`, and creates no audit event. An
effective change creates one `title_changed` event when the title changes and
one `description_changed` event when the description changes, in this order
([ticket-audit-log.md](ticket-audit-log.md#event-type-contract)). Concurrent
updates serialize on the Ticket: the last committed value of each field
stands, and the audit log records every change with its true previous value.

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

The endpoint has no endpoint-specific errors.

### Associate CVE

```
POST /api/v1/tickets/{ticket_id}/associate-cve
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Associates a CVE with a ticket that does not have one. A minimal CVE record is
created only when needed. The service always prepares on-demand freshness fetch,
including for an existing CVE (see `docs/features/tickets/cve-service.md`,
"On-Demand Fetch: fetch_single_cve").

Request body:

```json
{
  "cve_id": "CVE-2024-1234"
}
```

- `cve_id` (string, required): CVE identifier string. Must match the
  canonical CVE-ID format (`^CVE-[0-9]{4}-[0-9]{4,}$`, validated via
  `core.identifiers.is_valid_cve_id`); on mismatch → 422
  `CVE_INVALID_FORMAT`

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 422 | `CVE_INVALID_FORMAT` | `cve_id` does not match `^CVE-[0-9]{4}-[0-9]{4,}$` or exceeds 20 characters |
| 400 | `TICKET_CVE_ALREADY_SET` | Ticket already has a CVE associated |
| 409 | `TICKET_CVE_CONFLICT` | CVE is already associated with another Ticket. Response includes `existing_ticket_id` (`SNTL-{n}`) |

### Set Severity Manual

```
PATCH /api/v1/tickets/{ticket_id}/severity
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Sets or clears the manual severity for a ticket without a CVE.

Request body:

```json
{
  "severity": "high"
}
```

To clear the manual severity (revert to unresolved):

```json
{
  "severity": null
}
```

- `severity` (string | null, required): a string value (critical, high,
  medium, low, none) sets the manual severity; JSON `null` clears it
  (sets `severity_manual` to SQL NULL = unresolved)

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `TICKET_SEVERITY_DERIVED` | Ticket has an associated CVE (severity is derived from CVSS) |

### Set Priority Override

```
PATCH /api/v1/tickets/{ticket_id}/priority
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Sets, changes, or clears the manual priority override through
`ticket_service.set_priority_override()` (see
[ticket-priority.md](ticket-priority.md#set_priority_override)). The override
is sticky: automatic priority refresh never changes or clears it. The automatic
value remains visible as `priority_automatic`.

Request body:

```json
{
  "priority": "p2"
}
```

To clear the override and return to the automatic priority:

```json
{
  "priority": null
}
```

- `priority` (string | null, required): `p1`, `p2`, `p3`, or `p4` sets the
  override; JSON `null` clears it. Any other value, or an omitted field,
  produces the global `422 VALIDATION_ERROR`

An unchanged request is an idempotent success with no audit event; it keeps
`priority_override_by` and `priority_override_at`, also when another user
sends it. An effective change may auto-assign the acting user and creates one
`priority_changed` event. Setting or changing the override records the acting
user and the time of the change as its provenance; clearing it clears both.
The endpoint has no endpoint-specific errors.

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

### Assign Ticket

```
PATCH /api/v1/tickets/{ticket_id}/assignee
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Assigns or reassigns a ticket, or lets its current assignee unassign
themselves. See [Reassignment](#reassignment) for reassignment rules,
[Self-Unassignment](#self-unassignment) for unassignment, and
[Auto-Assignment on Unassigned Tickets](#auto-assignment-on-unassigned-tickets)
for auto-assignment behavior.

Request body:

```json
{
  "user_id": "jdoe"
}
```

Self-unassignment request:

```json
{
  "user_id": null
}
```

Reassignment request that expects the Ticket to be assigned to the user with
the given UUID:

```json
{
  "user_id": "jdoe",
  "expected_assignee_id": "01994c20-7c00-7000-8000-000000000003"
}
```

- `user_id` (string | null, required): a string is the UUID or username of the
  target user, who must be eligible to be the assignee of the Ticket (see
  [Reassignment](#reassignment), Target constraint), and assigns or
  reassigns the Ticket through `ticket_service.assign_ticket()`.
  JSON `null` clears the caller's own assignment through
  `ticket_service.unassign_ticket()`. An omitted field or a value of another
  type produces the global `422 VALIDATION_ERROR`
- `expected_assignee_id` (string | null, optional): the assignee that the
  client expects the Ticket to have (see [Reassignment](#reassignment),
  Expected assignee): the `id` of the `assignee` that the client last read, or
  JSON `null` for a Ticket that it read without an assignee. When omitted, no
  check applies. It accepts only a UUID, which is compared by value and never
  resolved (`docs/api-spec.md`, User Identifier Resolution): a username or any
  other value produces the global `422 VALIDATION_ERROR`, and a UUID that
  identifies no user is an ordinary mismatch

`null` never clears another user's assignment: a Ticket assigned to someone
else can only be reassigned. The target-user errors (`USER_NOT_FOUND`,
`TICKET_ASSIGNEE_INACTIVE`, `TICKET_ASSIGNEE_NOT_ELIGIBLE`, in this order of
precedence) apply only to a string `user_id`, and `TICKET_ASSIGNEE_NOT_CALLER`
only to `null`. `TICKET_ASSIGNEE_CHANGED` applies to both forms and is decided
last, after the idempotent success and every other error. For both forms,
Ticket accessibility (`404 TICKET_NOT_FOUND`) and operability (`409
TICKET_NOT_MUTABLE`) precede every endpoint-specific error.

System-initiated unassignment may also occur as a side effect of a change
that makes the assignee ineligible, such as deactivation, a role-origin
removal, bot marking, or making the Ticket confidential (see
[Reassignment](#reassignment)). Neither
self-unassignment nor system unassignment changes the ticket status: the ticket
remains in its current status and appears in the unassigned ticket queue
(`?assignee=none`) awaiting a new assignee (see
[ticket-mutations.md](ticket-mutations.md#assignment-eligibility-sanitization)
and the [Architectural Invariant](#architectural-invariant)).

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `TICKET_ASSIGNEE_NOT_ELIGIBLE` | Active target user is not eligible to be the assignee of the Ticket: a bot account, without the `triage_ticket` capability, or without effective scope `all` when the Ticket is confidential |
| 404 | `USER_NOT_FOUND` | Target user not found |
| 409 | `TICKET_ASSIGNEE_INACTIVE` | Target user is inactive |
| 409 | `TICKET_ASSIGNEE_NOT_CALLER` | `user_id` is `null` and another user is the current assignee |
| 409 | `TICKET_ASSIGNEE_CHANGED` | `expected_assignee_id` is present and differs from the current assignee, and the request is not an idempotent success |

### Ignore Ticket

```
POST /api/v1/tickets/{ticket_id}/ignore
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Marks a ticket as Ignored with the reason why it is ignored, through
`ticket_service.ignore_ticket()`. Allowed transitions: New → Ignored,
Analysis → Ignored (see [Status Transitions](#status-transitions)). If
the ticket has no assignee, auto-assignment applies (see
[Auto-Assignment on Unassigned Tickets](#auto-assignment-on-unassigned-tickets)).

Request body:

```json
{
  "reason": "not_shipped"
}
```

- `reason` (string, required): the [ignore reason](#ignore-reason) of the
  Ticket: `not_shipped`, `cve_rejected`, or `other`. An omitted field, `null`,
  or any other value, the system reason `cna_policy` included, produces the
  global `422 VALIDATION_ERROR`. `cve_rejected` is accepted only while the
  Ticket has a CVE whose `cve_state` is `REJECTED`; otherwise the request
  fails with `409 TICKET_CVE_NOT_REJECTED`

Ticket accessibility (`404 TICKET_NOT_FOUND`), then operability
(`409 TICKET_NOT_MUTABLE`), then `TICKET_INVALID_TRANSITION`, then
`TICKET_CVE_NOT_REJECTED` decide a request in this order. A rejected request
assigns nothing and creates no audit event. The `status_change` event of the
transition into `Ignored` records the reason (see
[ticket-audit-log.md](ticket-audit-log.md#detail-jsonb-schema-contract)).

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `TICKET_INVALID_TRANSITION` | Current status does not allow transition to Ignored |
| 409 | `TICKET_CVE_NOT_REJECTED` | `reason` is `cve_rejected` and the Ticket has no CVE or its CVE is not `REJECTED` |

### Mark Ticket as Duplicate

```
POST /api/v1/tickets/{ticket_id}/duplicate
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Marks a ticket as a duplicate of another non-Duplicated ticket. If other
tickets currently point to the source, they are atomically repointed
to the target. See [Duplicate Handling](#duplicate-handling) for the
invariant and error conditions.

Request body:

```json
{
  "duplicate_of_ticket_id": "SNTL-42"
}
```

- `duplicate_of_ticket_id` (string, required): canonical `SNTL-{n}` identity of
  the target Ticket. Malformed syntax is a Pydantic `422 VALIDATION_ERROR`

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `TICKET_SELF_DUPLICATE` | Source and target are the same ticket |
| 404 | `TICKET_NOT_FOUND` | The well-formed target `duplicate_of_ticket_id` is missing or inaccessible |
| 409 | `TICKET_DUPLICATE_TARGET_DUPLICATED` | Target ticket is itself Duplicated (use its target instead) |
| 409 | `TICKET_DUPLICATE_CONCURRENT_MODIFICATION` | A dependent is locked by a concurrent operation; retry |

### Reopen Ticket

```
POST /api/v1/tickets/{ticket_id}/reopen
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Reopens an Ignored ticket. If the locked-current calling user is eligible to be
the assignee of the Ticket, they become the new assignee; otherwise,
the ticket retains its current assignee (or remains unassigned). After
assignment (if applicable), the workflow enters the gate zone at the
unconditional `Analysis` floor and clears the
[ignore reason](#ignore-reason), then
`ticket_service._complete_manual_zone_exit()` synchronously converges existing
automatic Product eligibility and evaluates upward exactly once. The
result is Analysis, Analyzed, or Resolved based on current gate conditions,
independent of assignee presence. See [Ignored](#ignored)
for the full reopen behavior and audit trail.

No request body is required.

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `TICKET_INVALID_TRANSITION` | Ticket is not in Ignored status |

This endpoint is **not** subject to `ensure_ticket_operable`
(it is the dedicated exit from the Ignored manual-zone status).

### Revert Duplicate Status

```
POST /api/v1/tickets/{ticket_id}/revert-duplicate
```

**`Capability: triage_ticket`**
- **Response schema**: `TicketDetail`

Reverts a Duplicated ticket into the gate zone. If the locked-current user who
performed the revert is eligible to be the assignee of the Ticket, the ticket
is reassigned to them; otherwise, the ticket retains its current
assignee. After clearing the duplicate link, the service enters the
`Analysis` floor, synchronously converges existing automatic Product
eligibility, and evaluates upward exactly once. The result is `Analysis`,
`Analyzed`, or `Resolved` from current gate conditions.
See [Duplicate Handling](#duplicate-handling) for revert behavior and
status reconciliation.

No request body is required.

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `TICKET_INVALID_TRANSITION` | Ticket is not in Duplicated status |

This endpoint is **not** subject to `ensure_ticket_operable` (it is the
dedicated exit from the Duplicated manual-zone status).

### Rerun Ticket Convergence

```text
POST /api/v1/tickets/{ticket_id}/rerun-reactivation
```

Reruns the complete Ticket convergence workflow from its beginning. This is an
asynchronous recovery action for a terminal convergence-wrapper failure, an
individual catch-up failure, or a lost or unconfirmed initial publication; it
does not directly change Ticket status.

**`Capability: triage_ticket OR manage_fetchers`**

The capabilities are alternatives. The authorization dependency accepts the
request when the authenticated caller holds either capability and returns the
same generic `403 AUTH_INSUFFICIENT_PERMISSION` when neither is present.

**Request body**: none.

**Response** (`202 Accepted`):

```json
{
  "data": {
    "ticket_id": "SNTL-42",
    "task_id": "01994c20-7c00-7000-8000-000000000002"
  }
}
```

The response uses `TicketConvergenceDispatchResponse`; see
[Response Schemas](#response-schemas).

**Behavior and ordering**:

1. Authenticate the caller.
2. Require at least one of `triage_ticket` or `manage_fetchers`, without loading
   the Ticket. A caller lacking both receives the generic 403 before Ticket
   accessibility, regardless of Ticket existence.
3. Under `FOR UPDATE` in one short service-owned transaction, resolve the
   locked-current Ticket and its accessibility.
   A missing or invisible Ticket returns `404 TICKET_NOT_FOUND`; either
   capability alone never grants visibility.
4. From that same locked state, require status
   `Analysis`, `Analyzed`, or `Resolved`. `New`, `Ignored`, and `Duplicated`
   raise `InvalidTransitionError` and return
   `409 TICKET_INVALID_TRANSITION`. The operation commits and closes that
   transaction, releasing the lock, before any broker I/O.
5. Perform one initial publication attempt for the root Ticket convergence task
   and return its ID with 202. A publication attempt that raises the broker
   operational error returns `503 CELERY_UNAVAILABLE` before the response is
   transmitted, with fixed detail
   `"Ticket convergence could not be dispatched to the task broker"` and no
   durable run or progress record. The response never includes broker exception
   text, host, port, URL, credentials, or traceback. An ambiguous broker
   acknowledgement may still have accepted the task; a later request may
   therefore duplicate work.

The operation registers no post-commit callback and does not depend on an
exception raised during the API transaction dependency's teardown or callback
loop; its failure mapping comes from the requested dispatch itself. Publication
terms follow `ticket-service.md` (Ticket Convergence, Publication vocabulary).

This endpoint does not call `ensure_ticket_operable()` and never returns
`TICKET_NOT_MUTABLE`. Repeated and concurrent accepted requests are allowed;
they never return a conflict and each may publish a complete workflow. The
workflow's current-state, idempotent mutation boundaries make duplicate work
safe.

The action creates no dedicated `TicketAuditEvent`. The request and workflow
outcomes are operational evidence in structured logs; effective delegated
package, eligibility, release, affectedness, and status mutations create only
their existing domain events. Request-side logs use the existing `request_id`
correlation and do not add a separate requesting-user field. A generic
`POST /api/v1/fetchers/{fetcher_name}/trigger` runs one complete fetcher over
its normal scope and is not equivalent: it neither enumerates this Ticket's
persisted package markers nor preserves the ordered complete convergence
workflow. No package/phase/fetcher selector, progress API, or CLI wrapper is
defined.

**Error responses**:

| Status | Code | Condition |
|---|---|---|
| 409 | `TICKET_INVALID_TRANSITION` | Locked-current status is `New`, `Ignored`, or `Duplicated` |
| 503 | `CELERY_UNAVAILABLE` | Initial publication raised the broker operational error; the response uses fixed sanitized detail |

### Set Confidentiality

```
PATCH /api/v1/tickets/{ticket_id}/confidentiality
```

**`Capability: manage_confidentiality`**
- **Response schema**: `TicketDetail`
- **Request body**: `{ "is_confidential": boolean }`
- **Idempotency**: If the ticket already has the requested value, the
  operation returns 200 OK without side effects.

Sets the confidentiality status of a ticket. See
[ticket-service.md](ticket-service.md#set_confidentiality) for the
service-layer contract (locking, audit events).

An effective transition to non-confidential deletes all explicit manual grants
atomically. A later transition back to confidential does not recreate them.
Persisted package-maintainer associations are not grants and remain unchanged.
The grant deletion is an intrinsic confidentiality-state consequence, so the
client-facing operation remains a field-setting PATCH under the mutation
conventions in `docs/api-spec.md`. Although the grant rows are separate
entities, they have no valid retained lifecycle after the parent becomes
non-confidential; their deletion is therefore a mandatory cascade of setting
the parent field, not a separately requested destruction command.
This endpoint is a genuine exception to the mutation-path derivation of
`TICKET_NOT_MUTABLE`: it does not call `ensure_ticket_operable()` and is valid
while the Ticket remains Ignored or Duplicated because it changes visibility,
not workflow or gate state.

An effective transition to non-confidential leaves `coordinated_release_at`
unchanged; a retained CRD keeps deciding the remediation deadlines and stays
editable (see [Coordinated Release Date](#coordinated-release-date)).

An effective transition to confidential of a Ticket in `New`, `Analysis`, or
`Analyzed` clears an assignee who is not eligible to be the assignee of a
confidential Ticket, such as a restricted analyst, including one who sees the
Ticket through an explicit grant or package maintainership
(`docs/features/identity/rbac.md`, Business Rule 10). Like the grant deletion
above, the clear is a mandatory consequence of setting the field: the
assignment-eligibility re-evaluation of the Ticket, not a separately
requested command. It creates a system `assignment` event in the same
transaction; the status is unchanged, the
response shows `assignee: null`, and the Ticket appears in the unassigned
queue, where the caller, who holds `manage_confidentiality` and therefore
scope `all` with the predefined roles, can take it. In `Resolved`, `Ignored`,
and `Duplicated` the assignee is retained, so that this endpoint never
changes the assignment of a `Resolved` or manual-zone Ticket; reconciliation
clears an ineligible assignee if the Ticket later returns to `Analysis` or
`Analyzed`
([Assignment Eligibility Sanitization](ticket-mutations.md#assignment-eligibility-sanitization)).

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

### Set Coordinated Release Date

```
PATCH /api/v1/tickets/{ticket_id}/coordinated-release-date
```

**`Capability: manage_confidentiality`**
- **Response schema**: `TicketDetail`

Sets the [Coordinated Release Date](#coordinated-release-date) of a
confidential Ticket, or changes or clears the CRD of a Ticket that has one,
confidential or not, through `ticket_service.set_coordinated_release_date()`
(see [ticket-service.md](ticket-service.md#set_coordinated_release_date)). A
change moves the remediation deadlines of the Ticket, and a clear returns them
to the SLA window
([ticket-deadlines.md](ticket-deadlines.md#coordinated-release-window)).

Request body:

```json
{
  "coordinated_release_at": "2026-10-06T14:00:00Z"
}
```

To clear the CRD:

```json
{
  "coordinated_release_at": null
}
```

- `coordinated_release_at` (datetime | null, required): a datetime sets or
  replaces the CRD; JSON `null` clears it. A value without a UTC offset is
  interpreted as UTC; a value with an offset is converted to UTC. A value
  before the Ticket's `created_at` is rejected with
  `422 TICKET_COORDINATED_RELEASE_BEFORE_CREATION`; a past instant at or after
  `created_at` is accepted. The latest accepted instant is
  `9999-12-31T23:59:59.999998Z`: the last microsecond of year 9999, which the
  database driver stores as `infinity`, and an offset value whose UTC
  conversion leaves the representable range produce the global
  `422 VALIDATION_ERROR`, like an omitted field or a non-datetime value

A non-confidential Ticket without a CRD rejects every request, `null`
included, with `409 TICKET_NOT_CONFIDENTIAL`: a CRD is set only on a
confidential Ticket. The checks follow the locked-current accessibility check
(`404 TICKET_NOT_FOUND`) in this order: confidentiality or a stored CRD
(`409`), then the creation bound (`422`). A request that passes them and
leaves the value unchanged (the same UTC instant, or `null` when no CRD is
set) is an idempotent success with no audit event. An effective change creates
one `coordinated_release_changed` event. The operation never auto-assigns,
reconciles, or changes Ticket status.

This endpoint is a genuine exception to the mutation-path derivation of
`TICKET_NOT_MUTABLE`: it does not call `ensure_ticket_operable()` and is valid
while the Ticket remains Ignored or Duplicated, because it changes embargo
metadata and the informational deadlines that derive from it rather than
workflow or gate state.

Response: `TicketDetail` object in standard `{"data": ...}` envelope
(200 OK).

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `TICKET_NOT_CONFIDENTIAL` | Ticket is not confidential and has no CRD |
| 422 | `TICKET_COORDINATED_RELEASE_BEFORE_CREATION` | `coordinated_release_at` is before the Ticket's `created_at` |

### Access Grant Management

Endpoints to list and manage `TicketAccessGrant` records. Listing requires only
that the caller can see the Ticket; granting and revoking require the
`manage_confidentiality` capability.

#### List Access Grants

```
GET /api/v1/tickets/{ticket_id}/access
```

List all users with explicit access grants for a confidential ticket.

**`Access: Authenticated`**
- **Response** (200 OK, unpaginated):
  ```json
  {
    "data": [
      {
        "user": {
          "id": "uuid",
          "username": "jdoe",
          "full_name": "John Doe",
          "active": true,
          "bot": false,
          "avatar_url": null
        },
        "granted_at": "2025-03-15T10:30:00Z",
        "granted_by": {
          "id": "uuid",
          "username": "asmith",
          "full_name": "Alice Smith",
          "active": true,
          "bot": false,
          "avatar_url": null
        }
      }
    ]
  }
  ```
  *Note: Unpaginated because explicit access grants per ticket are a
  bounded dataset (typically a handful of users).*

The response uses `TicketAccessGrantResponse` and is ordered by
`granted_at ASC, user.id ASC`. Inactive target or granting users remain fully
projected from current User state with `active = false`. This fixed order is not
client-configurable; `sort_by` and `sort_order` are not accepted because the
unpaginated dataset is bounded and has one canonical provenance order.

Every caller who can see the Ticket (`docs/features/identity/rbac.md`, Scope
and Confidential Ticket Visibility) lists the same grants, whatever the
caller's capabilities. The accessible parent Ticket and its grants derive from
one database operation or equivalent single database view
([ticket-service.md](ticket-service.md#list_access_grants)). Missing and
inaccessible Tickets both return `404 TICKET_NOT_FOUND`; an inaccessible Ticket
never produces an empty list.

> **Design note — visibility, not capability**: the users that this list
> returns are no secret from a caller who can see the Ticket. Its audit log
> names the target and the acting user of every manual grant and revoke
> ([ticket-audit-log.md](ticket-audit-log.md#event-type-contract)), and the
> user directory describes every user
> (`docs/features/identity/user-management.md`, Security Considerations).
> Requiring a capability to list them would therefore protect no one, while a
> client that shows who has access to an embargoed Ticket would have to
> reconstruct the current grants from audit history, which records event-time
> usernames and is never an input to current state
> ([ticket-audit-log.md](ticket-audit-log.md#service-contract)). Changing the
> grants remains reserved to `manage_confidentiality`.

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `TICKET_NOT_CONFIDENTIAL` | Ticket is not confidential |

#### Grant Access

```
POST /api/v1/tickets/{ticket_id}/access
```

Grant explicit access to a user on a confidential ticket.

**`Capability: manage_confidentiality`**
- **Request body**: `{ "user": str }` (Accepts UUID or username per User
  Identifier Resolution convention; the service stabilizes the target under
  the User-then-Ticket lock contract in `ticket-service.md`).
- **Idempotency**: If the grant already exists, returns 200 OK with the
  existing grant data (reflecting the original `granted_by` and
  `granted_at`), without creating an audit event. This existing-grant result
  applies even when the target is currently inactive and returns that target
  with `active = false`. Otherwise, creation requires an active target, creates
  the grant, and returns 201 Created.
- **Response** (200 OK or 201 Created): The grant object wrapped in the
  standard `{"data": <grant>}` envelope. The grant object has the same
  shape as items in the list response.
- **Audit**: A newly created grant creates `TicketAuditEvent` with
  `event_type = access_grant_added`; an existing grant creates no event.

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `USER_NOT_FOUND` | Target user not found |
| 409 | `TICKET_NOT_CONFIDENTIAL` | Ticket is not confidential |
| 409 | `USER_INACTIVE` | Target user is inactive and no grant currently exists |

This endpoint is a genuine exception to the mutation-path derivation of
`TICKET_NOT_MUTABLE`: it does not call `ensure_ticket_operable()`, is valid
while the confidential Ticket remains Ignored or Duplicated, and does not
assign, reconcile, or change Ticket status.

#### Revoke Access

```
DELETE /api/v1/tickets/{ticket_id}/access/{user}
```

Revoke explicit access from a user on a confidential ticket. The
`{user}` path parameter is of type `str` and accepts either a UUID or
username. Revocation remains valid when that user is inactive.

**`Capability: manage_confidentiality`**
- **Idempotency**: If the grant does not exist, returns 204 No Content
  without creating an audit event.
- **Response**: 204 No Content.
- **Audit**: An effective deletion creates `TicketAuditEvent` with
  `event_type = access_grant_removed`; an absent-grant no-op creates no event.

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `USER_NOT_FOUND` | Target user not found |
| 409 | `TICKET_NOT_CONFIDENTIAL` | Ticket is not confidential |

This endpoint is a genuine exception to the mutation-path derivation of
`TICKET_NOT_MUTABLE`: it does not call `ensure_ticket_operable()`, is valid
while the confidential Ticket remains Ignored or Duplicated, and does not
assign, reconcile, or change Ticket status.

## Data Model

See `docs/data-model.md` for the full schema. Key fields on the Ticket
table:

| Column            | Type        | Constraints                  | Description |
|-------------------|-------------|------------------------------|-------------|
| id                | UUID        | PK                           | Internal identifier |
| sequence_id       | INTEGER     | UNIQUE, NOT NULL, auto-increment | Human-readable ID, exposed as `SNTL-{n}` |
| cve_id            | UUID        | FK(cve.id), UNIQUE, nullable | Associated CVE (optional) |
| status            | VARCHAR(20) | NOT NULL, DEFAULT New        | Ticket status |
| title             | VARCHAR(256) | nullable                    | The Ticket's own title. See [Title and Description](#title-and-description) |
| description       | VARCHAR(4096) | nullable                   | The Ticket's own description. See [Title and Description](#title-and-description) |
| ignore_reason     | VARCHAR(20) | nullable                     | Why the Ticket is ignored (`not_shipped`, `cve_rejected`, `cna_policy`, `other`); set exactly while `status = Ignored` (`chk_ticket_ignore_reason_status_coherence`). See [Ignore Reason](#ignore-reason) |
| assignee_id       | UUID        | FK(user.id), nullable        | Current assignee. See [Reassignment](#reassignment), Target constraint |
| severity_manual | VARCHAR(20) | nullable                     | Manual severity (Critical, High, Medium, Low, None). NULL = not set (unresolved). `None` = an authorized acting user explicitly set informational severity (CVSS score 0.0). Used when `cve_id IS NULL`. Cleared to NULL by `associate_cve` when a CVE is linked. Mutually exclusive with `cve_id` (`chk_ticket_severity_manual_cve_exclusive`) |
| duplicate_of_id   | UUID        | FK(ticket.id), nullable      | Original ticket when Duplicated |
| priority_auto     | VARCHAR(10) | nullable                     | System-derived priority. See [ticket-priority.md](ticket-priority.md) |
| priority_override | VARCHAR(10) | nullable                     | Sticky manual priority override. See [ticket-priority.md](ticket-priority.md) |
| priority_override_by_id | UUID  | FK(user.id), nullable        | User who set the current override; `NULL` exactly when `priority_override` is `NULL` (`chk_ticket_priority_override_provenance`). See [ticket-priority.md](ticket-priority.md#persistence-and-effective-priority) |
| priority_override_at | TIMESTAMPTZ | nullable                 | When the current override was set; `NULL` exactly when `priority_override` is `NULL` |
| created_at        | TIMESTAMPTZ   | NOT NULL, DEFAULT            | Record creation timestamp |
| updated_at        | TIMESTAMPTZ   | NOT NULL, DEFAULT            | Record update timestamp |
| is_confidential   | BOOLEAN       | NOT NULL, DEFAULT FALSE      | Confidentiality flag. See [Confidential Tickets](#confidential-tickets) |
| coordinated_release_at | TIMESTAMPTZ | nullable                | Coordinated Release Date, never before `created_at` (`chk_ticket_coordinated_release_not_before_creation`). See [Coordinated Release Date](#coordinated-release-date) |

## Security

- Viewing ticket lists and details, the users who are the assignee of a
  visible ticket, the ticket audit log
  (`docs/features/tickets/ticket-audit-log.md`), and the access grants of a
  confidential ticket: any authenticated user, regardless of role.
  Confidential tickets are invisible to users whose effective scope is not
  `all` (unless they have an explicit `TicketAccessGrant` or included-package
  maintainer association) — see [Confidential Tickets](#confidential-tickets)
- Creating tickets: `create_ticket` capability
- Assigning, unassigning oneself, changing status, associating CVE, setting
  manual severity, setting, changing, or clearing the priority override, and
  setting, changing, or clearing the Ticket's title and description:
  `triage_ticket` capability
- Refetching an accessible CVE: `triage_ticket` capability
- Rerunning complete Ticket convergence: `triage_ticket` OR
  `manage_fetchers`, plus ordinary Ticket visibility
- Managing packages: `manage_packages` capability
- Setting confidentiality, granting and revoking access, setting the
  Coordinated Release Date: `manage_confidentiality` capability
- See `docs/features/identity/rbac.md` for the full permission model

## Cross-references

- `docs/features/tickets/ticket-service.md` — service-layer contract for Ticket
  lifecycle operations, cross-domain compositions, and confidentiality
  management
- `docs/features/tickets/ticket-mutations.md` — CVSS/severity mutations,
  `reconcile_ticket_status()`, `auto_assign_actor()`, concurrency rules,
  and architectural test requirements
- `docs/features/packages/package-service.md` — package-centric mutations,
  orchestration, and query operations (populates `TicketDetail.packages`)
- `docs/features/packages/package-model.md` — package tree and manual
  exclusion markers, which the `product` and `track` filters consume
- `docs/features/packages/product-catalog.md` — Product identity by canonical
  CPE
- `docs/api-spec.md` — global API conventions (envelope format, error codes,
  pagination, shared 422 responses)
- `docs/features/tickets/ticket-audit-log.md` — audit event contract, detail
  JSONB schema
- `docs/features/identity/rbac.md` — Endpoint Permission Map
- `docs/features/tickets/ticket-priority.md` — Ticket priority, exploitation
  classification, automatic refresh, and manual override
- `docs/features/tickets/ticket-deadlines.md` — remediation SLA, per-track
  milestones, Ticket current phase, overdue and current-phase filters, and
  due-date sorting
- `docs/features/packages/package-maintainership.md` — package-wide maintainer
  acquisition and dynamic visibility
- `docs/features/packages/maintainer.md` — authoritative maintainer workbench
  classification and per-Ticket response
- `docs/features/tickets/cna.md` — CNA of a CVE, `CNASummary`, and the
  auto-ignore policy behind the reason `cna_policy`
