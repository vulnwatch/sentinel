# Ticket Audit Log

## Purpose

Provide a complete, searchable audit trail for every ticket in Sentinel. Each
effective Ticket-related mutation creates exactly the event or events required
by its owning domain contract, or follows an explicit no-event contract in the
canonical matrix below. A mutation covered by neither is an undefined audit
boundary and must not be implemented. Audit events record semantic domain
changes, not mutation attempts, operational workflow progress, or every factual
write associated with a Ticket.
Users can browse, filter, and search the history through the audit-log API
endpoint, list the users who acted on a Ticket through List Ticket Actors, and
review their own actions across Tickets through List My Ticket Events.

The `TicketAuditLog` subclass of `BaseAuditLog` provides the event creation
helper and registers this audit trail in the global registry. See
`docs/features/platform/audit-trail-infrastructure.md` for the base class
contract.

## Data Model

The `TicketAuditEvent` table and `TicketAuditEventType` enum are defined in
`docs/data-model.md`. This specification defines the **contract** for how
each event type must be populated.

### Event Type Contract

When the canonical mutation matrix requires an event, the owning service
populates it according to this table. The enum remains a closed inventory of 33
event types; an explicit no-event boundary is not represented by an additional
event type.

| `event_type` | Trigger | `user_id` | `old_value` | `new_value` | `comment` | `detail` |
|---|---|---|---|---|---|---|
| `status_change` | Ticket status transitions (manual or system-initiated) | Authorized acting user for direct manual transitions, including the `Ignored → Analysis` of a user's reopen; `NULL` for derived or automatic transitions, including the gate result above `Analysis` that follows a user's reopen and the transition of the automatic reopen | Previous status (e.g., `New`) | New status (e.g., `Analysis`) | Exactly `CVE rejected` for the automatic CVE rejection and `CNA auto-ignore policy` for the automatic ignore of the CNA policy; otherwise `NULL`, also for a user's ignore with the reason `cve_rejected` | `{"ignore_reason": "..."}` for a transition into `Ignored`; otherwise `NULL` (see detail contract) |
| `assignment` | Ticket assigned, reassigned, unassigned by its assignee, or system-unassigned | Authorized acting user for direct assignment, auto-assignment, and self-unassignment; `NULL` for system unassignment | Previous assignee username or `NULL` | New assignee username or `NULL` (unassigned) | `NULL` for assignment, reassignment, and self-unassignment; system unassignment uses `Unassigned from {username}: {reason}` with a closed reason below | `NULL` |
| `duplicate_set` | Ticket marked as duplicate | Authorized acting user | `NULL` | `SNTL-{n}` identifier of the original ticket | `NULL` | `NULL` |
| `duplicate_removed` | Duplicate mark reverted | Authorized acting user | `SNTL-{n}` identifier of the original ticket | `NULL` | `NULL` | `NULL` |
| `duplicate_target_changed` | Atomic repoint: the ticket's `duplicate_of_id` was updated within the same transaction as the triggering mark-as-duplicate operation, because the ticket's previous target was itself marked as duplicate | `NULL` | `SNTL-{n}` identifier of the previous target | `SNTL-{n}` identifier of the new target | `NULL` | `{"triggered_by_ticket": "SNTL-{n}"}` — the identifier of the ticket whose mark-as-duplicate operation triggered this repoint |
| `package_added` | Package tree created or incrementally completed (manual or automatic). One event per invocation that creates at least one package, track, or Product record; child records do not generate separate events. A completely no-op invocation creates no `package_added` event. | Acting user for manual, `NULL` for automatic | `NULL` | Package name | User-facing API: `NULL`; automatic workflow: exactly `CVE package resolution`, `Product catalog backfill`, or `Ticket convergence` | `NULL` |
| `package_maintainer_added` | Package resolution creates one `TicketPackageMaintainer` association | `NULL` | `NULL` | Event-time target username | `NULL` | `{"package": "fictional-package"}` |
| `package_excluded` | Package directly soft-deleted by an authorized acting user. Child tracks and Products are not modified and do not generate events; they become effectively excluded through the hierarchy | Acting user | Package name | `NULL` | `NULL` | `NULL` |
| `package_restored` | Directly excluded package restored to ticket. Only the package record is restored — child records are not modified | Acting user | `NULL` | Package name | `NULL` | `NULL` |
| `track_status_changed` | Track status changed (authorized user action, including CVE-less `manage_packages` or unrestricted `admin_ticket_ops` FIXED, or release detection) | Acting user for user-attributed changes, `NULL` for automatic transitions (e.g., release detected sets FIXED) | Old status | New status | `NULL` | `{"track": "...", "package": "..."}` (see detail contract) |
| `product_released` | Product release evidence recorded: an advisory, a track release, a release build that the Product's pool ships, the codestream GA project, a build that a repository of the Product ships, or the changelogs of the builds that it ships | `NULL` | `NULL` | Recorded `released_at` timestamp in UTC ISO 8601 format; `NULL` for Product GA, codestream GA, shipped build, and shipped changelog evidence, which have no time | `NULL` | Product subject plus `evidence` and its context (see detail contract) |
| `ticket_created` | Ticket created (CVE ingestion or manual creation) | `NULL` for automatic creation, creating user for manual creation | `NULL` | `NULL` | Exactly `Ticket created manually`, or `CVE ingested from {source}` using the canonical source label in `cve-service.md` | `NULL` |
| `cve_associated` | CVE associated with a ticket that previously had no CVE | Acting user for explicit association; creating user or `NULL` when included in Ticket creation | `NULL` | CVE-ID string (e.g., `"CVE-2024-1234"`) | `NULL` | `NULL` |
| `title_changed` | The Ticket's own title set, changed, or cleared, including when supplied at manual creation (see `tickets.md`, Title and Description) | Acting user (creating user at creation) | Previous title or `NULL` | New title or `NULL` | `NULL` | `NULL` |
| `description_changed` | The Ticket's own description set, changed, or cleared, including when supplied at manual creation | Acting user (creating user at creation) | Previous description or `NULL` | New description or `NULL` | `NULL` | `NULL` |
| `severity_changed` | CVSS resolution changes `CVE.severity`, an authorized user sets/clears manual severity, or CVE association hands over from manual to CVSS-derived severity | `NULL` for every CVSS-derived value, including association handover; acting user only for direct `set_severity_manual()` and for manual severity supplied at manual Ticket creation | Old severity (e.g., `High`) or `NULL` | New severity (e.g., `Critical`) or `NULL` | `NULL` | `NULL` |
| `priority_changed` | An automatic refresh changes the Ticket's effective priority, or an authorized user sets, changes, or clears the priority override (see `ticket-priority.md`) | `NULL` for automatic changes; acting user for override changes | Previous effective priority (`P1`–`P4`) or `NULL` | New effective priority (`P1`–`P4`) or `NULL`; may equal the old value for an override change | `NULL` | `NULL` for automatic changes; `{"override_action": "..."}` for override changes (see detail contract) |
| `cvss_assessment_changed` | CVSS assessment added, modified, or removed | Acting user for manual SUSE changes, `NULL` for trusted external ingestion | Previous canonical `"provider_name vX.Y vector_string (score)"` or `NULL` if new | Current canonical `"provider_name vX.Y vector_string (score)"` or `NULL` if removed | `NULL` | `NULL` |
| `product_eligibility_changed` | Product eligibility or its manual-override ownership changed due to CVSS/default-version recalculation, reactivation, lifecycle phase transition (Reactive Support), threshold change, or authorized-user override | Authorized acting user for direct overrides, `NULL` for system-triggered changes | Old eligibility (`true` or `false`) | New eligibility (`true` or `false`); may equal old value for a metadata-only override set/clear | `NULL` | Product subject plus `reason` and conditional `override_action` (see detail contract) |
| `track_excluded` | Track directly soft-deleted by an authorized acting user. Child Products are not modified and do not generate events; they become effectively excluded through the hierarchy | Acting user | Track name | `NULL` | `NULL` | `{"track": "...", "package": "..."}` (see detail contract) |
| `track_restored` | Directly excluded track restored to ticket. Only the track record is restored — child products are not modified | Acting user | `NULL` | Track name | `NULL` | `{"track": "...", "package": "..."}` (see detail contract) |
| `product_excluded` | Product directly soft-deleted by an authorized acting user | Acting user | Product display name | `NULL` | `NULL` | Product subject (see detail contract) |
| `product_restored` | Directly excluded product restored to ticket | Acting user | `NULL` | Product display name | `NULL` | Product subject (see detail contract) |
| `confidentiality_changed` | Ticket `is_confidential` flag toggled; when changing `true` to `false`, all explicit grants are deleted in the same transaction | Acting user | `"true"` or `"false"` | `"true"` or `"false"` | `NULL` | `NULL` |
| `coordinated_release_changed` | Coordinated Release Date set on a confidential Ticket, including when supplied at manual creation, or changed or cleared, also after declassification (see `tickets.md`, Coordinated Release Date) | Acting user (creating user at creation) | Previous CRD in UTC ISO 8601 format (e.g., `2026-10-06T14:00:00Z`) or `NULL` | New CRD in UTC ISO 8601 format or `NULL` | `NULL` | `NULL` |
| `access_grant_added` | User manually granted explicit access to a confidential ticket | Acting user | `NULL` | Target username | `NULL` | `NULL` |
| `access_grant_removed` | User manually revoked explicit access to a confidential ticket | Acting user | Target username | `NULL` | `NULL` | `NULL` |
| `reference_added` | Manual reference added to ticket | Acting user | `NULL` | Reference URL | `NULL` | `NULL` |
| `reference_deleted` | Manual reference deleted from ticket | Acting user | Reference URL | `NULL` | `NULL` | `NULL` |
| `reference_url_changed` | Manual reference URL changed via PATCH | Acting user | Previous URL | New URL | `NULL` | `NULL` |
| `reference_type_changed` | Manual reference type changed via PATCH | Acting user | Previous type (e.g., `advisory`) or `NULL` | New type (e.g., `patch`) or `NULL` | `NULL` | `{"url": "..."}` (see detail contract) |
| `reference_title_changed` | Manual reference title changed via PATCH | Acting user | Previous title or `NULL` | New title or `NULL` | `NULL` | `{"url": "..."}` (see detail contract) |
| `reference_description_changed` | Manual reference description changed via PATCH | Acting user | Previous description or `NULL` | New description or `NULL` | `NULL` | `{"url": "..."}` (see detail contract) |

> **Severity value note**: `old_value` and `new_value` can be `NULL` for
> `severity_changed`. A transition from unresolved to resolved uses
> `old_value = NULL`; deleting the last winning assessment may produce
> `new_value = NULL`. For the manual-to-derived handover triggered by
> `associate_cve()`, the old value is the previous `severity_manual` and the
> new value is the CVSS-derived severity or `NULL`. `recalculate_cvss_chain()`
> emits this event from the previous value supplied by `associate_cve()`, with
> `user_id = NULL`, because Sentinel derives the result even though a user
> initiated the association.

**Rules**:

- `user_id` identifies the actor of the semantic event represented, not
  necessarily the initiator of a larger composed workflow. A direct authorized
  user action uses that acting user's UUID. A derived consequence uses `NULL`
  even when a user initiated the containing workflow. Derived system events
  include CVSS-derived severity, automatic Product eligibility, gate-derived
  status, assignment-eligibility sanitation, duplicate-dependent repointing, and
  package maintainership acquisition. Assignment eligibility, which controls
  assignment and auto-assignment, is defined once in
  `docs/features/identity/rbac.md` (Business Rule 10); this contract names no
  role.
- `product_released` is created only for an effective recording of Product
  release evidence, which changes `release_evidence` from NULL. No-match, an
  evaluation without evidence, malformed or retracted advisory, repository or
  IBS failure, duplicate evidence, and idempotent or concurrent no-op outcomes
  create no Ticket audit event.
- `delivery_status` changes create no `TicketAuditEvent`. Request/action
  provenance or the pull requests of a Git track, and the persisted track value,
  are their domain evidence; no `delivery_status_changed` event exists.
- A database loaded with the example dataset holds the same events with
  fictional data: `package_maintainer_added` from fictional maintainer emails
  instead of package resolution, and `product_released` from fictional
  advisory, track release, Product GA, codestream GA, shipped build, and
  shipped changelog evidence instead of Product release detection
  (`docs/features/platform/example-dataset.md`, Attribution). The events of
  its aged Tickets keep the times of the load, later than their backdated
  creation time (`docs/features/platform/example-dataset.md`, Aged Tickets).
- `old_value` and `new_value` store human-readable strings. For enum values,
  store the persisted value of the enum member, which can differ from the
  lowercase value that other API fields use for it: `New` or `Analysis` for a
  Ticket status, `High` or `None` for a severity, `P1` for a priority,
  `AFFECTED` or `NOT_AFFECTED` for a track status, and `advisory` for a
  reference type. The API returns these strings unchanged. For user
  references, store the username.
- A canonical CVSS assessment value has the exact form
  `"{provider_name} v{cvss_version} {vector_string} ({score:.1f})"`. The
  provider is the persisted canonical provider, the version and vector are the
  parser's canonical values, and score is the decimal base score. Created
  events use `old_value = NULL`; deleted events use `new_value = NULL`.
- An effective assessment mutation creates `cvss_assessment_changed` whenever
  the CVE has an associated Ticket, in every Ticket status. If the resulting
  unified `CVE.severity` changes, `severity_changed` follows it in the same
  transaction. Deferred-until-reactivation package propagation never defers
  these direct records.
- A ticketless CVE has no `TicketAuditEvent` target and creates no Ticket audit
  record. Unchanged, rejected, not-found, concurrent-loser no-op, and rolled-
  back assessment outcomes likewise create none.
- Event insertion order is deterministic. Ticket creation records
  `ticket_created` first, then optional assignment, optional title, optional
  description, optional manual severity, optional Coordinated Release Date,
  optional CVE association, and, for manual creation, optional automatic
  `priority_changed` events. An update of the Ticket's text records
  `title_changed` before `description_changed`. CVE association
  records `cve_associated` before its derived severity handover. An effective
  manual SUSE chain records optional `assignment`, optional system
  `New → Analysis`, `cvss_assessment_changed`, optional derived
  `severity_changed`, automatic Product eligibility events, optional automatic
  `priority_changed`, and optional final gate `status_change`, in that order.
  Every automatic `priority_changed` follows the severity and Product events of
  its workflow and precedes assignment-eligibility sanitation and the final
  gate event. A direct override records optional `assignment` and system
  `New → Analysis`, then `priority_changed`, then the optional final gate
  event. A user's reopen records optional `assignment`, the acting user's
  `status_change` `Ignored → Analysis`, automatic Product events, optional
  assignment-eligibility sanitation, then the optional system gate
  `status_change` from `Analysis`; the automatic reopen records the same
  Product and sanitation events, then one system `status_change` from
  `Ignored` to the evaluated status. An external chain begins with
  `cvss_assessment_changed` because it never assigns. Product events are ordered
  by `TicketPackageProduct.id` ascending; multiple maintainer events are ordered
  by `User.id` ascending; duplicate-dependent events follow the locked dependent
  Ticket UUID order; and a multi-field reference PATCH emits URL, type, title,
  then description events. These UUIDs are ordering inputs and are not added to
  event `detail`. Assignment-eligibility sanitation follows all gate-input events and
  precedes the final gate-derived `status_change`, which is always last.
- One trusted-external ingestion batch orders its effective assessment events by
  the Version Precedence of `cvss-scoring.md` (`4.0`, `3.1`, `3.0`, `2.0`), then
  canonical provider ascending by Unicode code point. It then emits at most one
  `severity_changed`, all changed Product events, at most one automatic
  `priority_changed`, and at most one final
  reconciliation event. If the transaction also
  creates a Ticket, `ticket_created` and `cve_associated` precede that batch.
  When the batch is empty or all-unchanged, the ingestion's own priority refresh
  emits the optional `priority_changed` after the batch. If it then applies CVE
  rejection, the exact `New -> Ignored` event follows the complete CVSS batch
  and priority refresh. Republication's manual-zone-exit events likewise follow
  the assessment writes and direct CVSS events; an `Ignored` Ticket's deferred
  Product events occur during that exit from the batch's final assessment set.
- Automatic Product recalculation creates exactly one event for each occurrence
  whose persisted boolean changes. Override-skipped, unchanged, manual-zone-
  deferred or skipped, rejected, not-found, and rolled-back Product outcomes
  create none. `Resolved` is not a deferred state. An authorized-user override
  set or clear remains an effective metadata mutation when
  `is_eligible_override` changes even if the boolean does not; that one event
  truthfully carries equal old/new booleans and the applicable
  `override_action`.
- `priority_changed` records the effective priority
  (`COALESCE(priority_override, priority_auto)`). An automatic refresh creates
  it only when the effective value changes; a `priority_auto` change masked by
  an override is an effective mutation with an explicit no-event contract. A
  direct override set, change, or clear always creates one event, even when the
  effective value is unchanged, carrying the applicable `override_action`.
- `comment` is system-generated human-readable text and is never user input or
  structured machine-readable data. Event types use `comment = NULL` unless the
  event table or the canonical vocabulary below specifies an exact value. A
  future user-note feature requires its own contract rather than ad-hoc audit
  comments.
- `detail` is used for structured machine-readable context (JSONB). Keys are
  validated per event type — see the detail JSONB Schema Contract below.
  Event types not listed in the contract MUST set `detail` to `NULL`.
- Product subject fields are event-time snapshots. Services populate them from
  the locked mutation context before changing the row. Audit reads and search
  never join current Product data to reconstruct historical meaning.
- Every effective direct exclusion or restoration creates exactly one event of
  its corresponding type for the selected marker, even when effective
  actionability was already false or remains false because of an ancestor or
  EOL. Assignment and Ticket status changes, when applicable, are separate
  events. Repeated-call losers, path/operability rejection, rollback, and
  lifecycle-only actionability changes create no exclusion/restoration event.
- An effective confidentiality `true` to `false` transition creates exactly one
  `confidentiality_changed` event. Its automatic deletion of every
  `TicketAccessGrant` creates no `access_grant_removed` event; that type is
  reserved for an effective manual revoke. User deactivation and reactivation
  retain grants and create no grant event. A later `false` to `true` transition
  does not recreate deleted grants and creates no grant event; besides its own
  `confidentiality_changed` event it creates only the system `assignment` of an
  ineligible assignee that it clears (see the matrix below). Neither direction
  modifies the Coordinated
  Release Date or creates a `coordinated_release_changed` event.
- `title_changed` and `description_changed` are created only when the stored
  text of their field changes: an unchanged value, including one supplied
  beside a changed field, and a rejected or rolled-back request create none.
  Their values are the complete stored texts, which the Ticket audit log
  returns to every caller who can see the Ticket and which remain after a
  later change or clear. CVE association, ingestion, and every other workflow
  leave the Ticket's text unchanged and create neither event.
- `coordinated_release_changed` is created only when the stored CRD changes. An
  unchanged value, including the same instant supplied with a different UTC
  offset, and a rejected or rolled-back request create no event. Values use the
  same UTC ISO 8601 serialization as API responses.
- All events include an implicit `created_at` timestamp set by the database
  default.
- Dispatching or executing the Ticket convergence workflow, including an
  operator rerun, creates no event of its own. Effective delegated domain
  mutations retain their existing event contracts. Operational request,
  retry, partial-failure, and terminal-failure evidence belongs in structured
  logs; audit history is never used as workflow provenance or current-state
  input.
- Publishing or executing post-ingest package resolution creates no event for
  the workflow outcome. Empty resolution, candidate no-match, excluded skip,
  inactive-Ticket termination, isolated package failure, partial completion,
  and terminal failure are operational log outcomes only. Effective delegated
  mutations retain their atomic `package_added` and
  `package_maintainer_added` events per independently committed package.

### Canonical Automatic Comment Vocabulary

The following values are exact and testable. No caller may substitute an
illustrative phrase or pass arbitrary text into a Ticket audit comment.

| Event and context | Exact `comment` |
|---|---|
| Manual Ticket creation | `Ticket created manually` |
| CVE-ingestion Ticket creation | `CVE ingested from {source}` |
| User-facing package addition | `NULL` |
| Post-ingest CVE package resolution | `CVE package resolution` |
| Product catalog backfill | `Product catalog backfill` |
| Ticket convergence package resolution | `Ticket convergence` |
| Assignment, reassignment, self-unassignment, assignment promotion, ordinary gate reconciliation, manual-zone entry or exit, and other normal status transitions | `NULL` |
| Automatic CVE rejection `New → Ignored` | `CVE rejected` |
| Automatic CNA-policy `New → Ignored` | `CNA auto-ignore policy` |
| System unassignment | `Unassigned from {username}: {reason}` |

System unassignment selects `{reason}` from this closed vocabulary:

| Reason | Used by |
|---|---|
| `user deactivated` | Deactivation (`user_service.deactivate_user()`) |
| `bot account` | A change of the bot marker to `true` (`user_service.update_user()`); assignee eligibility observation |
| `role removed` | Manual role-origin removal (`user_service.update_roles()`); assignee eligibility observation |
| `role removed by external sync` | Deferred external role synchronization (`user_service.sync_role_mapping()`) |
| `role removed after role mapping deletion` | Deferred role mapping deletion (`user_service.delete_role_mapping_roles()`) |
| `confidential ticket` | Assignee eligibility observation |
| `inactive assignee` | Assignee eligibility observation |

The assignee eligibility observation (`ticket-mutations.md`, Assignment
Eligibility Sanitization) serves both reconciliation sanitation and
`ticket_service.set_confidentiality()`. It names the first condition of
assignment eligibility (`docs/features/identity/rbac.md`, Business Rule 10)
that the current assignee fails, in this deterministic precedence:
`inactive assignee` (the User is inactive), then `bot account` (the User is a
bot account), then `role removed` (no current role origin grants
`triage_ticket`), then `confidential ticket` (the Ticket is confidential and
the User's effective scope is not `all`). The confidentiality transition
therefore uses `confidential ticket` when the assignee fails no other
condition. In the observation,
`role removed` and `bot account` describe the observed current state under
this closed vocabulary; they do not assert that audit history proves an
earlier role or marker change.

Identity-owned batches use the lifecycle reason of the change that they apply
for every Ticket that they clear: deactivation `user deactivated`, bot marking
`bot account`, and a role-origin removal `role removed`, or the more specific
external variant for an external workflow.

The username and source label are event-time snapshots. Audit reads never join
current operational data to reconstruct them.

### Canonical Mutation and No-Event Matrix

This matrix classifies the complete Ticket-related mutation boundary. The event
table above owns exact fields; the referenced domain service owns guards,
idempotency, lock order, and transaction composition. A row that says “none” is
an intentional no-event contract, not missing audit coverage.

| Domain outcome | Required Ticket event or explicit no-event contract | Semantic actor | Owner and serialization root |
|---|---|---|---|
| Ticket creation | `ticket_created` first, then optional `assignment`, optional `title_changed`, optional `description_changed`, optional `severity_changed`, optional `coordinated_release_changed`, optional `cve_associated`, and, for manual creation, optional system `priority_changed` | Direct creation events use the acting user; ingestion uses system | `ticket_service`; manual path locks User, then optional CVE before insert; system path locks optional CVE before insert |
| Direct assignment or reassignment | One `assignment`; optional system `New → Analysis`; optional final gate event | Acting user for assignment, system for derived status | `ticket_service`; target User then Ticket |
| Self-unassignment | One `assignment` with `new_value = NULL`; no status or other event | Acting user | `ticket_service`; Ticket |
| Auto-assignment during an effective mutation | One `assignment`; system `New → Analysis` when applicable | Acting user for assignment, system for promotion | Owning mutation service; stabilized acting User then optional CVE then Ticket |
| User deactivation, bot marking, role-origin removal that leaves the assignee ineligible, or assignment-eligibility sanitation | One `assignment` per effectively cleared non-NULL assignee | System | `user_service`: User `FOR NO KEY UPDATE` then ordered Ticket locks; reconciliation sanitation: existing Ticket lock plus a fresh unlocked User/role observation |
| Ignore, mark duplicate, reopen, or revert duplicate | Direct `status_change`, `duplicate_set`, or `duplicate_removed` as applicable; the ignore `status_change` carries the ignore reason in `detail`; a user's reopen records the direct `status_change` `Ignored → Analysis`, to the gate-zone floor, whether or not the assignee changes, and clears the reason without an event of its own; one `duplicate_target_changed` per repointed dependent; derived Product, sanitation, and final status events retain their normal contracts, and after a user's reopen the final status event records a gate result above the floor as a transition from `Analysis` | Acting user for the direct ignore, reopen, duplicate-set, or duplicate-remove decision; the gate result above `Analysis` after a reopen and all other derived consequences use system | `ticket_service`; Ticket, ordered multi-Ticket, or locked dependent roots as specified there |
| CVE association and rejection/revert | `cve_associated`; applicable derived severity/Product/status events; rejection uses one `status_change` carrying the reason `cve_rejected`. A rejected orphan records creation/association, then CVSS events, then `New -> Ignored`. The automatic reopen of a revert records only system events (Rules, event order), so the log distinguishes it from a user's reopen | Acting user for association; system for derived changes and rejection/revert status | manual `ticket_service`: User then CVE then Ticket; system `cve_service`: CVE then Ticket |
| CNA auto-ignore policy | One system `status_change` `New -> Ignored` carrying the reason `cna_policy`, after every other event of the same ingestion (Cross-Event Ordering; `docs/features/tickets/cna.md`, When the Policy Applies) | System | `cve_service`: CVE, then at most one CNA row, then Ticket |
| CNA row creation, short name, or metadata, and `CVE.cna_id` | None; an administrative change of `CNA.auto_ignore` records a `CNAAuditEvent` in its own trail (`docs/features/tickets/cna.md`, CNA Audit Log) | N/A | `cna_service` and `cve_service`; CNA row |
| Manual severity | One `severity_changed`, optional system `priority_changed`, plus ordinary assignment/status consequences | Acting user for severity; system for derived status | `ticket_mutations`; acting User then Ticket |
| Effective CVSS assessment mutation or ingestion batch | One `cvss_assessment_changed` per effective assessment; optional single `severity_changed`, Product-event sequence, optional system `priority_changed`, and final status per chain/batch | Direct SUSE event uses acting user; all derived events and external ingestion use system | `ticket_mutations`; manual path User then CVE then optional Ticket; system path CVE then optional Ticket |
| Default-version severity/eligibility chain | No assessment event; optional `severity_changed`, Product events, `priority_changed`, and final status | System | `ticket_mutations`; CVE then optional Ticket |
| Automatic priority refresh within any workflow listed in `ticket-priority.md` (Refresh Points) | One `priority_changed` when the effective priority changes; none when `priority_auto` changes behind an override or does not change | System | `ticket_mutations.refresh_priority_auto()` under the calling workflow's existing CVE-then-Ticket or Ticket roots |
| Priority override set, change, or clear | One `priority_changed` with `override_action`; ordinary assignment/final status events when applicable | Acting user for the override; system for derived status | `ticket_service`; acting User then Ticket |
| Ticketless CVE, CVSS, or enrichment mutation | None because no Ticket audit target exists | N/A | CVE-domain owner; CVE root where required |
| Other CVE-owned metadata or enrichment mutation | None by itself; resulting CVSS, automatic priority, or rejection effects retain the events above | N/A | `cve_service`; CVE root |
| Package-tree creation or completion | One invocation-level `package_added`; one `package_maintainer_added` per inserted association | Acting user for direct addition; system for automatic additions and maintainership | `package_service`; User then Ticket after external I/O for direct addition; Ticket only for system work |
| Track affectedness change | One `track_status_changed`; ordinary assignment/final status events when applicable | Acting user for direct change; system for release detection | `package_service`; User then Ticket for direct change, Ticket for system work |
| Product release confirmation | One `product_released`; optional final status | System | `package_service`; Ticket lock after external I/O |
| Product eligibility or override ownership change | One `product_eligibility_changed` per changed occurrence; optional final status | Acting user for direct override; system for automatic changes | direct override uses acting User then Ticket; system `package_service` uses Ticket; the narrow CVSS-chain exception uses User then CVE then Ticket for manual work or CVE then Ticket for system work |
| Direct package, track, or Product exclusion/restoration | Exactly one corresponding direct event; ordinary assignment/status events remain separate | Acting user | `package_service`; acting User then Ticket |
| Confidentiality toggle or manual access grant/revoke | One `confidentiality_changed`, `access_grant_added`, or `access_grant_removed`. Effective `true` to `false` deletes all grants atomically but produces only `confidentiality_changed`. Effective `false` to `true` that clears an ineligible assignee of a `New`, `Analysis`, or `Analyzed` Ticket adds one system `assignment` after `confidentiality_changed` | Acting user for the direct event; system for the assignment clear | `ticket_service`; target User then Ticket for grant/revoke, Ticket plus a fresh unlocked User/role observation for confidentiality |
| Coordinated Release Date set, change, or clear | One `coordinated_release_changed`; no assignment, reconciliation, or status event | Acting user | `ticket_service`; Ticket |
| Ticket title or description set, change, or clear | One `title_changed` and one `description_changed` for the fields that change, in that order; no assignment, reconciliation, priority, or status event | Acting user | `ticket_service`; Ticket |
| User deactivation or reactivation with retained Ticket grants | None for grants; ordinary identity and Ticket-unassignment events remain unchanged | N/A for grant state | `user_service`; User root and its documented side effects |
| Manual reference create/update/delete | One direct event, or one event per changed PATCH field | Acting user | `reference_service`; parent Ticket lock |
| Automatic reference upsert | None; fetcher execution and current rows are the evidence | N/A | `reference_service`; owning ingestion transaction |
| Effective or unchanged `delivery_status` processing | None; no assignment or Ticket reconciliation | N/A | `package_service`; Ticket lock |
| IBS request/action/correlation observation | None unless it delegates another audited domain mutation | N/A | IBS reconciliation; Ticket lock plus conditional evidence writes |
| `GitTrackPullRequest` create, update, or delete, and `TicketPackageTrack.fix_evidence_count` | None; an accompanying affectedness mutation retains `track_status_changed` | N/A | Git track release workflow, which writes both; Ticket lock |
| `TrackReleaseCheckpoint` create/advance/no-op | None; an accompanying affectedness mutation retains `track_status_changed` | N/A | Track release workflow; Ticket lock and expected-predecessor validation |
| EOL entry/exit or derived actionability change | None for the derived change; an actual Ticket status change retains `status_change` | System for resulting status | Product/lifecycle owner; Ticket lock only for reconciliation |
| Post-ingest package-resolution publication, empty/no-match/excluded/inactive outcome, partial or terminal failure, or task completion | None for the workflow outcome; each independently committed delegated package or maintainer mutation retains its normal events | N/A for workflow outcomes; system for delegated mutations | `package_service`; one Ticket-locked transaction per attempted package after external I/O |
| Ticket convergence registration, dispatch, execution, retry, partial/terminal failure, or operator rerun | None for the workflow outcome; effective delegated mutations retain their normal events | N/A | Ticket convergence owner; per-domain locks |
| CVE refetch preparation, publication, deduplication, retry, or terminal task outcome | None for dispatch workflow outcomes; effective fetched CVE/CVSS/Ticket mutations retain their existing contracts | N/A | `cve_service` preparation and `fetch_single_cve`; CVE then optional Ticket for preparation |
| Product catalog source mutation or workflow-only dispatch/checkpoint outcome | None; later per-Ticket delegated mutations retain their normal events | N/A | Owning catalog/workflow service |
| Aging of a Ticket by the example dataset loader (`docs/features/platform/example-dataset.md`, Aged Tickets) | None | N/A | Example dataset loader; Ticket lock |

For every row, a rejected, not-found, unchanged, stale/inapplicable,
concurrent-loser, or rolled-back outcome creates no event unless the owning
contract explicitly identifies another effective mutation in that outcome.
Audit history is never an input to current state, authorization, idempotency,
restoration, reactivation, provenance, or recovery.

### Cross-Event Ordering, Locking, and Rollback

Within one composed workflow, optional assignment and its system
`New -> Analysis` event precede direct mutation events. Derived severity,
Product, and automatic priority events follow the inputs that caused them, with
automatic `priority_changed` after the severity and Product events. Assignment-eligibility
sanitation then follows every gate-input mutation, and the final gate-derived
`status_change` is last. Ticket creation is the exception only in that
`ticket_created` remains the first event in the new Ticket's history. The
system `assignment` of a confidentiality transition follows its
`confidentiality_changed`. Within one
package-tree invocation, ascending-`User.id` `package_maintainer_added` events
precede the invocation-level `package_added` event.

The source-neutral ingestion sequence is creation events when needed, canonical
CVSS assessment events, at most one severity event, state-applicable Product
events, at most one automatic priority event, then the state-applicable final
gate event. An applicable rejection or CNA-policy ignore follows that batch; an
`Ignored` republication performs its deferred Product and final status events in
the subsequent manual-zone-exit sequence. Source-status and automatic-reference
writes create no Ticket event. Any reference, audit, flush, or other
pre-finalization failure rolls back all earlier ingestion events. A definitely
failed commit likewise publishes no post-commit effect; an ambiguous commit
terminates the owner without claiming rollback or publication. An exception
after successful commit leaves all committed events intact and follows its
post-commit owner contract.

Every action classification, `old_value`, `new_value`, canonical comment, and
subject snapshot comes from serialized pre/post state under the root and lock
order prescribed by the mutation owner. Applicable roots include Ticket, CVE
then Ticket, deterministically ordered multiple Tickets, and assignment-capable
User then optional CVE then ordered Tickets. A multi-User identity batch locks
every User by UUID before the union of Ticket candidates by UUID. A username
that the owning contract reads through a documented unlocked User observation
under the Ticket lock (assignment-eligibility sanitation, the assignee cleared
by `set_confidentiality()`, the previous assignee replaced by
`auto_assign_actor(force=True)` or by explicit `assign_ticket()`, or the
caller cleared by `unassign_ticket()`) is the event-time value of that
observation. The central audit contract does not
require every operation to route through `ticket_mutations` or acquire a
Ticket lock first.

Every required event is inserted and flushed with the mutation in the same
caller-owned transaction. Audit validation, insertion, or flush failure escapes
and rolls back the complete owning transaction. Explicit no-event boundaries
remain subject to the owning transaction's ordinary rollback contract.

### detail JSONB Schema Contract

The `detail` column carries structured context for event types where
`old_value`/`new_value` are insufficient to capture the full operational
context (e.g., which track/package/product is affected). Every event type that
populates `detail` MUST have its schema defined in the table below. Event
types not listed here MUST set `detail` to `NULL`.

| Event Type | Required Keys | Optional Keys | Example |
|---|---|---|---|
| `track_status_changed` | `track` (string), `package` (string) | — | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl"}` |
| `track_excluded` | `track` (string), `package` (string) | — | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl"}` |
| `track_restored` | `track` (string), `package` (string) | — | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl"}` |
| `product_released` | `track` (string), `package` (string), `product_name` (string), `product_cpe` (string), `evidence` (string) | `advisory_id` (string), `release_request_number` (integer), `ga_project` (string), `repository` (string); exactly one, conditionally required | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl", "product_name": "SLES 15 SP6", "product_cpe": "cpe:/o:suse:sles:15:sp6", "evidence": "advisory", "advisory_id": "SUSE-SU-2025:1234-1"}` |
| `product_eligibility_changed` | `track` (string), `package` (string), `product_name` (string), `product_cpe` (string), `reason` (string) | `override_action` (string; conditionally required) | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl", "product_name": "SLES 15 SP6", "product_cpe": "cpe:/o:suse:sles:15:sp6", "reason": "threshold"}` |
| `product_excluded` | `track` (string), `package` (string), `product_name` (string), `product_cpe` (string) | — | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl", "product_name": "SLES 15 SP6", "product_cpe": "cpe:/o:suse:sles:15:sp6"}` |
| `product_restored` | `track` (string), `package` (string), `product_name` (string), `product_cpe` (string) | — | `{"track": "SUSE:SLE-15-SP6:Update", "package": "openssl", "product_name": "SLES 15 SP6", "product_cpe": "cpe:/o:suse:sles:15:sp6"}` |
| `reference_type_changed` | `url` (string) | — | `{"url": "https://bugzilla.suse.com/show_bug.cgi?id=12345"}` |
| `reference_title_changed` | `url` (string) | — | `{"url": "https://bugzilla.suse.com/show_bug.cgi?id=12345"}` |
| `reference_description_changed` | `url` (string) | — | `{"url": "https://bugzilla.suse.com/show_bug.cgi?id=12345"}` |
| `duplicate_target_changed` | `triggered_by_ticket` (string) | — | `{"triggered_by_ticket": "SNTL-42"}` |
| `package_maintainer_added` | `package` (string) | — | `{"package": "fictional-package"}` |
| `priority_changed` | `override_action` (string; conditionally required) | — | `{"override_action": "set"}` |
| `status_change` | `ignore_reason` (string; conditionally required) | — | `{"ignore_reason": "not_shipped"}` |

**Notes**:

- `package_maintainer_added` is emitted once for each newly created immutable
  association, including when maintainer associations are the only database
  mutation. Its `new_value` snapshots the target username so the event remains
  readable after a later username change. The event is system-attributed even
  when acquisition was triggered by a user-facing package addition. A repeated
  acquisition that finds the association already present emits no event.
- `product_eligibility_changed`: `reason` values are `reactive_ltss`,
  `threshold`, `reactivation`, `cvss`, or `va_override`. Product-originated
  automatic recalculation (`reactive_ltss` or `threshold`), synchronous
  manual-zone-exit convergence (`reactivation`), and the atomic assessment or
  default-version chain (`cvss`) emit one event per changed
  `TicketPackageProduct`, with `user_id = NULL` and `comment = NULL`, in the
  same per-Ticket transaction as the eligibility update. Unchanged and
  manual-override records emit no event. When
  `reason = va_override`,
  `override_action` is required and equals `set` when automatic management
  becomes a manual override, `changed` when an existing override changes
  value, or `cleared` when the override is removed. For every other reason,
  `override_action` is absent. `TicketAuditLog.log_event()` MUST enforce this
  conditional requirement — reject an `override_action` key when
  `reason ≠ va_override`, and reject a missing `override_action` key when
  `reason = va_override` — rather than relying solely on caller correctness.
  `log_event()` MUST also reject a `reason` value outside the five listed
  values and an `override_action` value outside `set`, `changed`, or
  `cleared`. Every rejection under this rule raises `ValueError`, consistent
  with the base `log_event()` contract in
  `docs/features/platform/audit-trail-infrastructure.md` for other kwarg
  validation failures.
- `product_released`: `evidence` is the recorded `release_evidence` value,
  exactly `advisory`, `track_release`, `product_ga`, `codestream_ga`,
  `shipped_build`, or `shipped_changelog`. Its context key is required for that
  value and absent for the others: `advisory_id`, the validated advisory
  identifier, for `advisory`, and for `shipped_build`, where it names the
  advisory that published the build that a repository of the Product ships;
  `release_request_number`, the positive number of an IBS release request, for
  `track_release`, where it delivered the fix, and for `product_ga`, where it
  released the build that the Product's pool ships; `ga_project`, the IBS GA
  project whose source contains the fix, for `codestream_ga`; and `repository`,
  the exact `repo_name` of the Product repository whose shipped builds were
  read, for `shipped_changelog`. `new_value` is the recorded `released_at` for
  `advisory` and `track_release` and `NULL` for `product_ga`, `codestream_ga`,
  `shipped_build`, and `shipped_changelog`. `TicketAuditLog.log_event()` MUST
  reject an `evidence` value outside the six values, a missing context key, a
  context key of another evidence, a non-positive or non-integer
  `release_request_number`, an empty or non-string `repository`, and a
  `new_value` that is `NULL` for `advisory` or `track_release` or set for
  `product_ga`, `codestream_ga`, `shipped_build`, or `shipped_changelog`,
  raising `ValueError`. An event recorded before `evidence` existed keeps its
  `advisory_id` without `evidence`; it records advisory evidence.
- `priority_changed`: a direct override event (non-NULL `user_id`) requires
  `detail = {"override_action": ...}` with exactly `set` (no override to a
  value), `changed` (one override value to another), or `cleared` (a value to
  no override). An automatic event (`user_id = NULL`) requires `detail = NULL`.
  `TicketAuditLog.log_event()` MUST reject a missing or non-NULL `detail` in
  the respective case, any other key, and any other `override_action` value,
  raising `ValueError`.
- `status_change`: an event whose `new_value` is `Ignored` requires
  `detail = {"ignore_reason": ...}` with the reason that the transition wrote,
  exactly one of the TicketIgnoreReason values `not_shipped`, `cve_rejected`,
  `cna_policy`, and `other` (`docs/features/tickets/tickets.md`, Ignore
  Reason), whether the actor is a user or the system. Every other `status_change`, including the
  system `New → Analysis` of an auto-assignment that precedes an ignore and
  the exit from `Ignored`, requires `detail = NULL`. `TicketAuditLog.log_event()`
  MUST reject a missing or non-NULL `detail` in the respective case, any other
  key, and any other `ignore_reason` value, raising `ValueError`. The event
  records the reason for review; the reason that governs the Ticket is its
  `ignore_reason` column, never this event. An event recorded before the
  reason existed keeps `detail = NULL` (`docs/features/tickets/tickets.md`,
  Ignore Reason).
- Product event details intentionally omit both `TicketPackageProduct.id` and
  internal `Product.id`. Within the ticket-scoped audit log, the event-time
  `package`, `track`, and canonical `product_cpe` identify the occurrence, and
  `product_name` keeps the event directly readable and searchable by analysts.
  `detail.product_name` and the "Product display name" recorded in
  `old_value`/`new_value` (for `product_excluded`/`product_restored`) are the
  same value: `Product.display_name` at mutation time. Services MUST NOT
  populate either field from `Product.name` (the short SMELT identifier).
- `reference_type_changed`, `reference_title_changed`,
  `reference_description_changed`: `url` is the post-normalization URL of the
  reference being modified — used as the locator since a ticket can have
  multiple references. For `reference_url_changed`, both old and new URLs are
  carried in `old_value`/`new_value`, so `detail` is NULL.
- Validate the event-specific schema before measuring size. Serialize non-NULL
  `detail` solely for measurement as compact deterministic JSON with
  `ensure_ascii=False`, sorted keys, separators `,` and `:` without spaces, and
  no non-finite numbers. Encode the complete representation as UTF-8. A payload
  of at most 4096 bytes is accepted; more than 4096 bytes raises `ValueError`
  before insertion. An empty mapping is invalid; use `detail = NULL`.
- The service layer MUST validate that `detail` contains only keys defined in
  this contract for the given event type — undocumented keys are rejected.
- When a new `TicketAuditEventType` is added that uses the `detail` column,
  this table MUST be extended with the corresponding schema definition before
  the implementation proceeds.

## API

### List Ticket Events

```
GET /api/v1/tickets/{ticket_id}/audit-log
```

Returns a paginated list of events for a specific ticket, ordered by
`created_at DESC, id DESC` (newest first, with UUIDv7 as the deterministic
tie-breaker for equal transaction timestamps and stable pagination). Sorting
is fixed — client-controlled `sort_by` / `sort_order` parameters are not
supported (timeline display requires chronological ordering).

The parent `ticket_id` uses the SNTL-only Ticket identity. The event's own `id`
and a non-null actor's `id` retain their event and User UUID contracts.

**Path parameters**:

| Parameter   | Type | Description          |
|-------------|------|----------------------|
| `ticket_id` | string | Canonical Ticket identity (`SNTL-{n}`) |

**Query parameters**:

| Parameter    | Type   | Default | Description |
|--------------|--------|---------|-------------|
| `page`       | int    | 1       | Page number (1-indexed) |
| `per_page`   | int    | 20      | Items per page (max 100) |
| `event_type` | string (repeatable) | —       | Filter by event type. Multiple values use OR semantics (e.g., `?event_type=status_change&event_type=assignment`). See `docs/api-spec.md` (Enum Filter Validation) for handling of invalid values |
| `actor`      | string | —       | Filter by actor: user UUID, username, or `system` for automated events (where `user_id IS NULL`). If omitted, all actors are returned. |
| `search`     | string | —       | Case-insensitive substring search across `comment`, `old_value`, `new_value`, and `detail` (cast to text). Matches on any field are included (OR logic). Outer whitespace is trimmed once; an empty result means no text filter. `%`, `_`, and backslash are literal characters rather than SQL pattern syntax. |
| `from_date`  | string | —       | ISO 8601 date/datetime. Include events from this date onwards (inclusive) |
| `to_date`    | string | —       | ISO 8601 date/datetime. Include events up to this date (inclusive) |

**Response** (200 OK):

```json
{
  "data": [
    {
      "id": "uuid",
      "ticket_id": "SNTL-42",
      "event_type": "status_change",
      "old_value": "New",
      "new_value": "Analysis",
      "comment": null,
      "detail": null,
      "created_at": "2025-03-15T10:30:00Z",
      "actor": {
        "id": "uuid",
        "username": "fictional.analyst",
        "full_name": "Fictional Analyst",
        "active": true,
        "bot": false,
        "avatar_url": null
      }
    }
  ],
  "meta": {
    "total": 42,
    "page": 1,
    "per_page": 20
  }
}
```

**Notes**:

- `actor` is `null` for system-generated events (where `user_id IS NULL`).
- `actor` is the complete current User reference (`id`, `username`, nullable
  `full_name`, current `active`, current `bot`, and current `avatar_url`) for
  user-initiated events.
- The `search` filter applies its normalized literal case-insensitive substring
  to `comment`, `old_value`, `new_value`, and `detail::text` with OR semantics.
  This allows searching for product names, track names, statuses, or contextual
  data across all event fields without exposing SQL wildcard syntax.

**`Access: Authenticated`**

Confidentiality filtering is enforced centrally — see `docs/api-spec.md`
([Scoped Responses](../../api-spec.md#scoped-responses)).

The event page and `meta.total` are both constrained by the same accessible
parent Ticket in one database operation or equivalent single database view,
using the canonical predicate in `docs/features/identity/rbac.md` (Scope and
Confidential Ticket Visibility). Missing and inaccessible Tickets both return
`404 TICKET_NOT_FOUND`; an inaccessible Ticket never produces an empty event
page or a zero count. Ticket accessibility constrains the query before actor,
event-type, search, or date filters and before pagination. The count and page
therefore cannot be derived from different visibility decisions.

### List Ticket Actors

```
GET /api/v1/tickets/{ticket_id}/actors
```

Returns the users who acted on a Ticket: each User who is the actor of at least
one of its events, once. A client reads it, for example, to offer the values of
the `actor` filter of List Ticket Events without reading every page of the log.

**Path parameters**:

| Parameter   | Type | Description          |
|-------------|------|----------------------|
| `ticket_id` | string | Canonical Ticket identity (`SNTL-{n}`) |

The endpoint declares no query parameter.

**Response** (200 OK, unpaginated):

```json
{
  "data": [
    {
      "id": "uuid",
      "username": "fictional.analyst",
      "full_name": "Fictional Analyst",
      "active": true,
      "bot": false,
      "avatar_url": null
    }
  ]
}
```

**Notes**:

- `data` holds each User whose UUID is the `user_id` of at least one event of
  the Ticket exactly once, whatever the number, types, and times of its events,
  and no other User. A system event (`user_id IS NULL`) adds no entry, so a
  Ticket whose events are all system events returns an empty array.
- Each entry is the complete current User reference (`docs/api-spec.md`, User
  References in Responses): `id`, `username`, nullable `full_name`, current
  `active`, current `bot`, and current `avatar_url`. An inactive User and a
  bot account are listed like every other actor. A username that an event
  carries as content, such as the target of an `assignment` or
  `access_grant_added`, adds no entry.
- Entries are ordered by `username` in ascending Unicode code-point order,
  independent of database collation; usernames are unique, so the order is
  total. The order is fixed because the unpaginated list is bounded and has
  one canonical display order: `sort_by` and `sort_order` are not declared, so
  a supplied value is ignored (`docs/api-spec.md`, Undeclared Query
  Parameters).
- The endpoint is unpaginated because its size is bounded by the number of
  users who acted on one Ticket, typically a handful, and not by the length of
  the Ticket's history.
- Every caller who can see the Ticket receives the same actors, as from List
  Ticket Events (`docs/features/identity/rbac.md`, Actor Identities).
- The list is a presentational projection of the Ticket audit trail
  (`docs/features/platform/audit-trail-infrastructure.md`, Operational State
  Authority), not an audit trail retrieval endpoint: it returns users, not
  events. The `/audit-log` suffix (`docs/api-spec.md`, Audit Trail Endpoint
  Naming) and the date filters and pagination of audit trail endpoints
  (`docs/features/platform/audit-trail-infrastructure.md`, Date Filtering;
  Filtering) therefore do not apply to it.

**`Access: Authenticated`**

Confidentiality filtering is enforced centrally — see `docs/api-spec.md`
([Scoped Responses](../../api-spec.md#scoped-responses)). As for List Ticket
Events, the accessible parent Ticket and the actors derive from one database
operation or equivalent single database view, using the canonical predicate in
`docs/features/identity/rbac.md` (Scope and Confidential Ticket Visibility).
Missing and inaccessible Tickets both return `404 TICKET_NOT_FOUND`; an
inaccessible Ticket never produces an empty list.

### List My Ticket Events

```
GET /api/v1/users/me/tickets/audit-log
```

Returns a paginated list of the Ticket audit events whose actor is the
authenticated caller (`user_id = current_user.id`), across every Ticket that
the caller can see, ordered by `created_at DESC, id DESC` like List Ticket
Events. A user reads it to review their own past actions, such as the
affectedness of a track that they set, without knowing on which Ticket they
took them, also after that Ticket was resolved, ignored, or marked as a
duplicate. Sorting is fixed for the same reason as in List Ticket Events.

The actor is implicit, as the target of List My Identity Audit Events
(`docs/features/identity/identity-audit-log.md`) is: the endpoint declares no
`actor` parameter, so a supplied value is ignored (`docs/api-spec.md`,
Undeclared Query Parameters), and it never returns a system event
(`user_id IS NULL`) or the event of another user. It follows the self-service
pattern of `docs/features/platform/audit-trail-infrastructure.md` (Access
Level): it exposes no other user's activity.

**Query parameters**:

| Parameter    | Type   | Default | Description |
|--------------|--------|---------|-------------|
| `page`       | int    | 1       | Page number (1-indexed) |
| `per_page`   | int    | 20      | Items per page (max 100) |
| `event_type` | string (repeatable) | — | Filter by event type, with the values and semantics of List Ticket Events (`docs/api-spec.md`, Enum Filter Validation). A type that always records the system actor (Event Type Contract), such as `product_released`, matches no event of this list |
| `search`     | string | —       | As in List Ticket Events: case-insensitive literal substring of `comment`, `old_value`, `new_value`, or `detail` (cast to text) |
| `from_date`  | string | —       | ISO 8601 date/datetime. Include events from this date onwards (inclusive) |
| `to_date`    | string | —       | ISO 8601 date/datetime. Include events up to this date (inclusive) |

**Response** (200 OK):

```json
{
  "data": [
    {
      "id": "uuid",
      "ticket_id": "SNTL-42",
      "cve_id": "CVE-2026-1234",
      "is_confidential": false,
      "event_type": "track_status_changed",
      "old_value": "ANALYSIS",
      "new_value": "AFFECTED",
      "comment": null,
      "detail": {"track": "SUSE:SLE-15-SP6:Update", "package": "openssl"},
      "created_at": "2026-11-27T10:30:00Z",
      "actor": {
        "id": "uuid",
        "username": "fictional.analyst",
        "full_name": "Fictional Analyst",
        "active": true,
        "bot": false,
        "avatar_url": null
      }
    }
  ],
  "meta": {
    "total": 42,
    "page": 1,
    "per_page": 20
  }
}
```

**Notes**:

- Each item carries the fields of an event of List Ticket Events, with the
  same values, and two fields of its Ticket, so that a client recognizes the
  Ticket of each row without reading it:
  - `cve_id` (string or null): the identifier of the CVE that the Ticket is
    currently associated with, or `null` for a Ticket without a CVE;
  - `is_confidential` (boolean): whether the Ticket is currently confidential.
    Every item belongs to a Ticket that the caller can see, so the field
    discloses nothing (`docs/features/tickets/tickets.md`, Confidential
    Tickets).

  Both fields describe the current Ticket, not its state when the event was
  recorded. They are a current reference to the Ticket, like the Ticket
  fields of the maintainer workbench row
  (`docs/features/packages/maintainer.md`, Workbench Row and Privacy
  Contract), not event content, whose event-time values the event keeps
  (`docs/features/platform/audit-trail-infrastructure.md`, Human-Readable
  Subjects).
- `actor` is always the complete current User reference of the caller
  (`docs/api-spec.md`, User References in Responses), never `null`, so that an
  item has the same fields as in List Ticket Events
  (`docs/features/platform/audit-trail-infrastructure.md`, Actor Field).
- The list holds the events whose `user_id` is the caller, and therefore only
  the actions whose semantic actor the owning contract records as that user
  (Event Type Contract, Rules; Canonical Mutation and No-Event Matrix). It
  does not show:
  - the derived consequences of a user's action, which the owning contracts
    attribute to the system (Event Type Contract, Rules; the Semantic actor
    column of the matrix), such as the `New → Analysis` promotion after an
    assignment, CVSS-derived severity, and the final gate-derived
    `status_change`, including the gate result above `Analysis` that follows
    a reopen;
  - the actions that record no Ticket event, such as a CVE refetch, a rerun of
    Ticket convergence, the clearing of the ignore reason by a reopen, and the
    deletion of the access grants by a declassification;
  - the actions that other audit trails record, such as user, role, setting,
    fetcher, and CNA administration, including the system `assignment` events
    that an identity change creates on the Tickets that it clears; and
  - the events of a Ticket that the caller can no longer see (below).
- The list is an audit trail retrieval endpoint of the Ticket audit trail: its
  path ends with `/audit-log` (`docs/api-spec.md`, Audit Trail Endpoint
  Naming), and it applies the date filters and pagination of audit trail
  endpoints.

**`Access: Authenticated`**

Like List Ticket Events and every read of Ticket data, the endpoint requires
no capability (`docs/features/identity/rbac.md`, Access Levels): a caller
without a role lists the events that they recorded while they held one.

The candidate set is the caller's events of the Tickets that the caller can
see, under the canonical predicate in `docs/features/identity/rbac.md` (Scope
and Confidential Ticket Visibility). An event of a Ticket that the caller
cannot see is neither listed nor counted, so the endpoint discloses nothing
that the Ticket's own log would not; when the caller regains visibility, its
events reappear. Ticket visibility and the actor constrain the query before
the event-type, search, and date filters and before pagination, and the
items, their Ticket fields, and `meta.total` derive from one database
operation or equivalent single database view
(`docs/features/tickets/tickets.md`, Read Atomicity). The path identifies no
Ticket, so the endpoint has no not-found response: a caller without visible
events receives an empty page with `meta.total = 0`.

## Service Contract

Every event required by the owning domain contract is part of the same database
transaction as its mutation. If an audited mutation succeeds, its complete
event sequence is guaranteed to be recorded; if it fails, no orphan event is
created. An explicit no-event boundary in the canonical matrix is intentional
and is not a failure of atomicity.

Audit reads are model-aware service operations. API handlers delegate list and
count construction to `list_ticket_events()`, `list_ticket_actors()`, and
`list_own_ticket_events()` in the service layer rather than issuing business
ORM queries, and Core has no model imports. Audit history is historical
evidence only: no event, actor, payload, or inferred history may be an input
to Ticket accessibility or any current authorization or operational state
decision.

### `list_ticket_events()`

This Category B operation accepts `db: AsyncSession`, public
`ticket_id: str`, request-resolved authenticated caller information, repeatable
`event_type` supplied state plus valid values, optional `actor: str`, optional
`search: str`, optional normalized `from_date`/`to_date` bounds, positive `page`, and
`per_page` from 1 through 100. The result contains service-layer event
projections plus `total`, `page`, and `per_page`; it does not return or depend on
Pydantic schemas. It creates no event, acquires no mutation lock, and does not
commit or roll back. Database exceptions propagate unchanged.

Behavior:

1. Parse and resolve `ticket_id` using the SNTL-only Ticket Identifier
   Resolution contract and select the parent through the canonical visibility
   predicate. Malformed values, Ticket UUIDs, missing Tickets, and inaccessible
   Tickets raise `TicketNotFoundError` before any event filter is evaluated.
2. Apply repeatable `event_type` with OR semantics. The typed semantic input
   preserves omission versus supplied-but-empty state after invalid members are
   removed. The latter returns an empty page only after the accessible parent
   has been established.
3. Apply `actor` through `BaseAuditLog.filter_by_actor()`. Literal `system`
   matches `user_id IS NULL`; every other value uses the single user-domain
   matching policy that the method reuses (see
   `docs/features/platform/audit-trail-infrastructure.md`). An unknown optional
   actor yields an empty page rather than `UserNotFoundError`, but only for an
   accessible Ticket.
4. Normalize `search` by trimming outer whitespace once. Empty means absent;
   percent, underscore, and backslash remain literal. Match case-insensitive
   substrings across the four declared fields with OR semantics.
5. Apply inclusive date bounds through `BaseAuditLog.apply_date_filters()` and
   the shared UTC interpretation. Different supplied filter parameters compose
   with AND.
6. Order by `created_at DESC, id DESC`, compute `total` after all filters and
   before page slicing, and return the requested page. A page beyond the last is
   empty with the correct total.
7. Project each event's `ticket_id` as the parent `SNTL-{n}`. Project a non-null
   actor from the current User row as the complete reference (`id`, `username`,
   nullable `full_name`, current `active`, current `bot`, current
   `avatar_url`); system events use `actor = null`.

Parent accessibility, filtered events, actor projection, count, ordering, and
page derive from one coherent PostgreSQL observation. Concurrent changes may be
observed entirely before or after that view, never as a page/count or actor/event
mixture from incompatible views. Join fan-out cannot duplicate events or inflate
the total.

### `list_ticket_actors()`

This Category B operation accepts `db: AsyncSession`, public `ticket_id: str`,
and request-resolved authenticated caller information. The result contains the
service-layer actor projections in their documented order; it does not return
or depend on Pydantic schemas. It creates no event, acquires no mutation lock,
and does not commit or roll back.

Behavior:

1. Resolve `ticket_id` and select the parent exactly as step 1 of
   `list_ticket_events()` does. Malformed values, Ticket UUIDs, missing
   Tickets, and inaccessible Tickets raise `TicketNotFoundError`.
2. Select the distinct non-null `user_id` values of the parent's events. A
   system event contributes nothing, and several events of one actor
   contribute one entry.
3. Project each actor from the current User row as the complete reference
   (`id`, `username`, nullable `full_name`, current `active`, current `bot`,
   current `avatar_url`), ordered by `username` in ascending Unicode
   code-point order, independent of database collation. An accessible Ticket
   without a user-attributed event yields an empty result.

Parent accessibility, the actor set, and the actor projections derive from one
coherent PostgreSQL observation, with the same concurrency guarantee as
`list_ticket_events()`: a result never combines a successful access decision
with actors selected after visibility was lost. `TicketNotFoundError` and
database exceptions propagate unchanged.

### `list_own_ticket_events()`

This Category B operation accepts `db: AsyncSession`, request-resolved
authenticated caller information, repeatable `event_type` supplied state plus
valid values, optional `search: str`, optional normalized `from_date`/`to_date`
bounds, positive `page`, and `per_page` from 1 through 100. The valid values of
`event_type` are those of `list_ticket_events()`. The result contains
service-layer event projections plus `total`, `page`, and `per_page`; it does
not return or depend on Pydantic schemas. It creates no event, acquires no
mutation lock, and does not commit or roll back.

Behavior:

1. Select the candidate events: the events whose `user_id` is the caller's
   User ID and whose Ticket satisfies the canonical visibility predicate for
   the caller. The actor is this mandatory scope, not the `actor` filter of
   `BaseAuditLog.filter_by_actor()`, and no event with `user_id IS NULL` is a
   candidate.
2. Apply repeatable `event_type` with OR semantics, as step 2 of
   `list_ticket_events()`: a supplied filter whose values were all invalid
   matches no event.
3. Apply `search` as step 4 of `list_ticket_events()`, and the inclusive date
   bounds through `BaseAuditLog.apply_date_filters()` as its step 5. Different
   supplied filter parameters compose with AND.
4. Order by `created_at DESC, id DESC`, compute `total` after all filters and
   before page slicing, and return the requested page. A page beyond the last
   is empty with the correct total, and a caller without matching events
   receives an empty page with `total = 0`.
5. Project each event with the fields of step 7 of `list_ticket_events()`: its
   Ticket's `SNTL-{n}` as `ticket_id` and the caller's complete current User
   reference as `actor`. Add the Ticket's current `is_confidential` and the
   `cve_id` of its currently associated CVE, or `None` for a Ticket without a
   CVE.

The candidate set, the Ticket and actor projections, count, ordering, and page
derive from one coherent PostgreSQL observation, with the same concurrency
guarantee as `list_ticket_events()`: a result never lists or counts an event of
a Ticket selected after the caller lost visibility of it. Join fan-out cannot
duplicate events or inflate the total.

Raises `ValueError` before any query for `page < 1` or `per_page` outside
1–100, which the API rejects earlier with `422 VALIDATION_ERROR`. Database
exceptions propagate unchanged.

### Implementation Guidelines

1. **Same transaction**: the `TicketAuditEvent` insert MUST happen in the same
   database session/transaction as the ticket mutation. Do NOT create events
   in a separate transaction or after committing the main change.

2. **Service layer responsibility**: event creation belongs in the service
   layer (`app/services/`), not in the API layer or model layer. The service
   function that performs the mutation also creates the event.

3. **Event creation**: services MUST use `TicketAuditLog.log_event()` to
   create events, ensuring consistent field population and registration
   in the global audit trail registry.

4. **No undefined audit boundaries**: a Ticket-related mutation must match
   either its exact event contract or an explicit no-event row in the canonical
   matrix. Lacking both is a bug. Emitting an event for an explicit no-event
   boundary is also a bug.

5. **detail validation**: `TicketAuditLog` MUST override `log_event()` to
   validate that `detail` contains every required key and only keys defined in
   the JSONB Schema Contract for the given event type. Missing required and
   undocumented keys MUST be rejected. Where the contract makes a key's
   presence conditional on another field's value (e.g.,
   `product_eligibility_changed`'s `override_action`), `log_event()` MUST enforce
   that condition, not just flat key membership. The maximum `detail` payload is
   4096 UTF-8 bytes under the deterministic serialization contract above.

6. **comment validation**: `TicketAuditLog.log_event()` MUST validate `comment`
   against the exact canonical value or `NULL` allowed for the event type and
   context. Any other value raises `ValueError` before insertion.

7. **Concurrency correctness**: correctness depends on the mutation owner's
   documented root-lock order. Services derive event values and action
   classification only from state reloaded under those locks. This prevents a
   concurrent operation from producing stale values, duplicate events, or an
   event for a losing no-op.

## Testing Requirements

Tests for every Ticket-related mutation and operational boundary MUST verify its
required event sequence or explicit no-event outcome. For audited mutations:

1. A `TicketAuditEvent` record is created after the operation
2. The `event_type` matches the expected value
3. `old_value` and `new_value` are correctly populated
4. `user_id` matches the semantic actor, including system attribution for
   derived consequences inside a user-initiated workflow
5. `comment` is the exact canonical value or `NULL` as required
6. `detail` is correctly populated according to the JSONB Schema Contract
   (expected keys present, no extra keys, `NULL` when required)
7. The event is created in the same transaction (i.e., if the operation is
   rolled back, no event exists)
8. Product events preserve event-time `product_name` and `product_cpe`, remain
   searchable by both values, and do not expose an internal Product or
   TicketPackageProduct UUID as the subject. `product_name` equals
   `Product.display_name` at mutation time, never `Product.name`
9. `product_released.new_value` equals the actual persisted `released_at`
   timestamp, including retroactive advisory and track release times, and is
   `NULL` for Product GA, codestream GA, shipped build, and shipped changelog
   evidence; `detail.evidence` equals the persisted `release_evidence` with
   exactly its context key, and `log_event()` rejects each invalid combination
   listed in the `product_released` note
10. Authorized-user eligibility events distinguish `override_action` values `set`,
    `changed`, and `cleared`; automatic events omit that key
11. Maintainer acquisition creates one `package_maintainer_added` event per new
    association in ascending `User.id` order, with exact detail schema and
    system attribution; duplicate, inactive-user, and unmatched-email outcomes
    create none
12. Every explicit no-event matrix row has a zero-event assertion for its
    effective and no-op outcomes where applicable, including delivery, IBS
    evidence, checkpoints, derived actionability, automatic references,
    convergence outcomes, ticketless CVE/CVSS changes, automatic
    declassification deletion and CRD retention, and deactivation/reactivation
    grant retention
13. Each package, track, and Product exclusion/restore persists exactly one
    direct event with the authenticated acting user and exact payload; adding a
    marker beneath an excluded ancestor and restoring beneath an ancestor or
    EOL still emits that event
14. Repeated-call losers, path/operability rejection, EOL-only changes, and
    audit/reconciliation/flush rollback leave zero direct exclusion or restore
    events and zero other durable effects
15. CVSS assessment tests assert the exact canonical provider/version/vector/
    score old and new values, `detail = NULL`, manual-SUSE versus external
    actor semantics, and direct event presence in every Ticket status
16. Ticketless, unchanged, rejected, not-found, concurrent-loser, and rollback
    CVSS outcomes assert no Ticket event; independent-session races assert one
    event sequence for each effective serialized winner and no stale old value
17. CVSS-derived `severity_changed` always has `user_id = NULL`, including the
    association handover, while the preceding `cve_associated` retains the
    acting user; tests assert the documented event order
18. Manual-SUSE CVSS chains assert optional assignment and system
    `New → Analysis` precede direct CVSS records, changed automatic Product
    events follow severity in `TicketPackageProduct.id` order, optional
    assignment-eligibility sanitation follows all gate-input mutations, and any
    final gate status event is last. External and default-version system chains
    never auto-assign an actor, but may create the system sanitation event when
    their final result is `Analysis` or `Analyzed`. Sanitation covers each
    reason alone (inactive, bot account, no role granting `triage_ticket`,
    and scope `non_confidential` on a confidential Ticket) and the precedence
    of every combination
19. Identity-driven unassignment selects every assigned Ticket before status
    locking, without a status or confidentiality filter, clears only
    locked-current `New`, `Analysis`, or `Analyzed` assignments that the
    change makes ineligible, and preserves `Resolved`, `Ignored`, and
    `Duplicated`. Rejected, stale, already-cleared, still-eligible,
    inactive-status, repeated, concurrent-loser, and rolled-back outcomes
    create no event. Effective events use the stabilized username, exact
    closed reason, `new_value = NULL`, and `detail = NULL` in Ticket UUID
    order. The confidentiality transition creates its event after
    `confidentiality_changed` with the observed username and reason
    `confidential ticket` when the assignee fails no other condition
20. Automatic eligibility tests assert exact actor, reason, cardinality, and
    no-event behavior for unchanged, override-skipped, manual-zone-deferred or
    skipped, rejected, not-found, concurrent no-op, and rollback outcomes;
    `Resolved` chains assert immediate Product events when values change
21. Override set/change/clear tests assert that a marker-changing metadata-only
    mutation creates one event even when `old_value == new_value`, while a true
    marker-and-value no-op creates none
22. Multi-record tests assert Product, maintainer, duplicate-dependent, and
    reference-PATCH ordering exactly as specified; API tests assert stable
    `created_at DESC, id DESC` pagination when timestamps tie
23. Independent-session winner/loser tests prove that every event uses the true
    locked pre-state and that a loser that observes the target state creates no
    event
24. Whole-chain rollback tests inject settings, database, eligibility, audit,
    flush, and reconciliation failures and assert no durable assessment,
    severity, assignment, Product, Ticket-status, or audit effect
25. Tests and architecture review prove no mutation, authorization,
    idempotency, restoration, reactivation, provenance, or recovery path reads
    Ticket audit history as current operational state
26. Audit API tests cover scope `all`, explicit grant, included-package
    maintainership, loss of the final visibility path, and inaccessible/missing
    Tickets. They prove list rows and `meta.total` use the same accessible
    Ticket/database view, accessibility is applied before actor/search/date and
    other event filters, and an inaccessible Ticket returns `TICKET_NOT_FOUND`
    rather than an empty page or zero count
27. Republication ingestion tests combine `REJECTED -> PUBLISHED` with changed
    external assessments and prove direct CVSS events precede manual-zone-exit
    Product/final-status events whose values derive from the current payload's
    final assessment set, not stale pre-ingest state
28. `priority_changed` tests assert effective old/new values, system attribution
    and `detail = NULL` for automatic changes, the documented position before
    sanitation and the final gate event, no event for a masked or unchanged
    automatic value, and acting-user override events with exact
    `override_action` (`set`, `changed`, `cleared`), including equal old/new
    values; `log_event()` rejects mismatched `detail` for either actor case
29. `coordinated_release_changed` tests assert acting-user attribution, UTC ISO
    8601 old/new values with `NULL` for the absent side, `comment` and `detail`
    `NULL`, the creation-order position, no event for an unchanged instant or a
    rejected request, and no event when declassification retains the CRD
30. `status_change` tests assert `detail = {"ignore_reason": ...}` equal to the
    stored reason on every transition into `Ignored`, by a user with each
    reason (`comment = NULL`, also for `cve_rejected`) and by the system with
    `cve_rejected` (`comment = "CVE rejected"`) and with `cna_policy`
    (`comment = "CNA auto-ignore policy"`), and `detail = NULL` on every
    other `status_change`, including the `New → Analysis` of an auto-assignment
    before an ignore and each `status_change` of a reopen; `log_event()`
    rejects a missing, extra-key, or unknown-valued `detail` on a transition
    into `Ignored` and any non-NULL `detail` on another transition
31. List Ticket Actors tests assert one entry for an actor of several events of
    different types, no entry for system events or for a username carried only
    as event content, an empty list for a Ticket whose events are all system
    events, no actor of another Ticket's events, the current `username`,
    `full_name`, `active`, `bot`, and `avatar_url` of a renamed, inactive, and
    bot actor, and ascending code-point `username` order. They cover the
    visibility cases of requirement 26, a role-less caller, and loss of
    visibility after the preliminary boundary, each inaccessible case
    returning `TICKET_NOT_FOUND` rather than an empty list
32. List My Ticket Events tests assert that the list and `meta.total` hold
    exactly the caller's events of the Tickets that the caller can see: no
    event of another user, no system event, including one of a workflow that
    the caller initiated, and no event of an invisible Ticket. They cover
    callers with scope `all` and `non_confidential`, an explicit grant,
    included-package maintainership, a caller with several visibility paths
    to one Ticket (a grant and two included maintained packages), whose
    events are each listed and counted once, the loss of the last visibility
    path of a Ticket on which the caller acted and its regain, an
    independent-session race that removes visibility after the caller
    information is resolved and before the protected selection, a role-less
    caller with past events, and a caller without events (empty page,
    `total = 0`). They assert `cve_id` for a Ticket with and without a CVE,
    current `is_confidential`, `ticket_id`, and the caller's current `actor`;
    the event-type filter, including a supplied filter of only invalid
    values; the search filter with literal `%`, `_`, and backslash;
    the inclusive date bounds and `DATE_RANGE_INVERTED`; an ignored `actor`
    parameter; and `created_at DESC, id DESC` pagination when timestamps tie
33. Reopen tests assert the exact event sequence of a user's reopen by the
    current assignee, by an eligible user who is not the assignee, and by
    users who are not eligible to be the assignee (a `restricted_analyst` with
    a grant on a confidential Ticket, and a bot account), with the final
    results `Analysis`, `Analyzed`, and `Resolved`: the acting-user
    `assignment` only when the assignee changes, the acting-user
    `status_change` `Ignored → Analysis`, the system Product events, the
    optional sanitation `assignment`, and, for `Analyzed` and `Resolved`, the
    system `status_change` from `Analysis`, last. For the automatic reopen,
    with the same three results, they assert that every event is a system
    event and that one `status_change` from `Ignored` to the evaluated status
    is last. Every `status_change` of a reopen has `comment` and `detail`
    `NULL`
34. `title_changed` and `description_changed` tests assert acting-user
    attribution (the creating user at creation), the complete previous and
    new texts with `NULL` for the absent side, `comment` and `detail` `NULL`,
    the creation-order position after the optional `assignment` and before
    the optional `severity_changed`, the title before the description in one
    update, no event for an unchanged field or a no-op update, a rejected
    request, a CVE association, or an ingestion, and the events of a
    confidential Ticket only for a caller who can see it; `log_event()`
    rejects a non-NULL `comment` or `detail` for either type

`AGENTS.md` enforces these requirements through Quality and findings
(mandatory tests) and its audit routing rule, and its Reviewer Trigger Matrix
assigns every Ticket mutation change to `@ticket-integrity-reviewer`.

## Data Retention

Indefinite. TicketAuditEvent records are never automatically deleted.

## Cross-references

- `docs/features/platform/audit-trail-infrastructure.md` — BaseAuditLog,
  AuditEventMixin, naming conventions
- `docs/features/identity/identity-audit-log.md` — IdentityAuditEvent detail
  JSONB pattern (reference implementation for the detail column contract);
  List My Identity Audit Events, the precedent of List My Ticket Events
- `docs/conventions.md` — Audit Trail
- `docs/api-spec.md` — global API conventions (envelope format, error codes,
  pagination, shared 422 responses)
- `docs/features/identity/rbac.md` — canonical Ticket visibility predicate
- `docs/features/platform/testing-strategy.md` — shared Ticket accessibility
  matrix
- `docs/features/tickets/ticket-priority.md` — `priority_changed` triggers,
  refresh points, and override
- `docs/features/tickets/cna.md` — the CNA-policy `status_change` and the
  separate CNA audit trail
