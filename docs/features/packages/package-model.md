# Package Model

## Purpose

Track the affectedness of source packages across maintenance tracks and
SUSE products in the context of tickets. See
`docs/features/tickets/tickets.md` for the ticket specification
(identification, creation, lifecycle).

## Design Rationale

The package tracking model separates three orthogonal concepts into
independent dimensions:

1. **Affectedness** — is the source code vulnerable?
2. **Eligibility** — will this product receive the fix?
3. **Delivery** — has the fix been distributed?

Each dimension is independently computable — its value depends only on
its own inputs, never on the current state of another dimension.
Status propagation does not affect eligibility computation, eligibility
never changes the status label, and delivery tracking is fully
independent from both. The dimensions may be observed together only at
the following exhaustive boundaries:

- Ticket gate evaluation combines affectedness, eligibility,
  actionability, and Product `release_evidence` as defined in `tickets.md`;
  track `delivery_status` is not a gate input;
- presentation fields and views may project multiple persisted values,
  including `delivery_relevant`; the maintainer workbench may additionally use
  affectedness, persisted Product eligibility, actionability, and persisted
  delivery together only for its classification presentation gate in
  `maintainer.md`;
- the affectedness/delivery anomaly matrix classifies combinations for
  analyst attention without changing either value;
- the read-only SLA milestone projection in
  `docs/features/tickets/ticket-deadlines.md` may combine affectedness,
  delivery (track `delivery_status`, correlated release-request or codestream
  pull request state, and Product `release_evidence`), persisted Product
  eligibility, and actionability to report per-track milestone statuses, the
  Ticket current phase, the
  `overdue` and `current_phase` list filters, and the current-due-date sort,
  without writing or suppressing any dimension; and
- post-mutation Ticket reconciliation may observe the gate-relevant
  values after an owning mutation has completed.

No other computation may derive one dimension from another or use one
dimension to suppress an independently owned mutation. A caller may
persist multiple independently computed results atomically when one
workflow has established each result under its own contract; atomic
persistence does not make either result an input to the other.

The entity hierarchy (Ticket → Package → Track → Product) uses a
workflow-agnostic abstraction ("track") that covers both IBS and Git
codestreams, allowing the same business logic to operate
transparently across both workflows.

## Design Decisions

### 1. Explicit TicketPackage entity

A `TicketPackage` table anchors a source package within a ticket,
providing:

- A clear anchor for package-level maintainership provenance and future notes
- A single grouping point for tracks of both workflows
- Cleaner API design (`/tickets/{id}/packages/{id}/tracks`)

### 2. Workflow-agnostic "track" abstraction

The intermediate level is called "track" — a neutral term for "a
maintenance track for a package that serves one or more products." A
single `TicketPackageTrack` table with a `workflow_type` enum (`ibs` |
`git`) discriminates between IBS and Git codestreams. This was
chosen over separate tables because the differences are minimal at the
data level and all business logic (status propagation, eligibility,
gates) is identical.

A single `reference` VARCHAR field holds the codestream name that SMELT
returns: the IBS project, such as `SUSE:SLE-15-SP6:Update`, or the name of the
Git codestream, such as `SUSE:SLFO:1.2`. It is not a branch name. The
repository and branch of a Git codestream are not stored, and neither the
reference nor `package_name` is enough to derive them: Git track release
detection reads them from SMELT (`git-track-release-detection.md`, Codestream
Location).

The SMELT v2 maintained-package endpoint provides the codestream-level
maintenance process as `codestream.type`. Sentinel maps supported values
directly to `workflow_type` at ingestion time: `SLFO` maps to `git` and
`IBS` maps to `ibs`. Target-level Product-definition provenance is not
workflow authority and is not consumed. Both supported workflows can coexist
under the same package. See
[SMELT Query for Package Resolution](#smelt-query-for-package-resolution)
for the full resolution contract.

`workflow_type` is captured when a `TicketPackageTrack` is first created.
Subsequent resolution of the same track reference does not reconcile a later
SMELT maintenance-process reclassification; the existing track retains its
persisted `workflow_type`.

### 3. Eligibility as a separate dimension

Product eligibility (whether a product will receive the fix) is a
separate persisted boolean (`eligible`) on `TicketPackageProduct`, with
its own override mechanism (`is_eligible_override`). The track retains
its affectedness status regardless of whether any product is eligible.
Eligibility recalculation never changes affectedness or delivery and has
no rollup chain. After an owning workflow has completed all eligibility
changes, Ticket gate reconciliation may observe the new values at the
documented post-mutation boundary.

### 4. Delivery as a separate dimension

Delivery progress is tracked independently from affectedness:

- **Delivery status** (`delivery_status` on `TicketPackageTrack`):
  tracks the fix through the maintenance pipeline (PENDING →
  IN_PROGRESS → RELEASED), derived from authoritative IBS request-action and
  source-history evidence for an IBS track, and from package sources and pull
  requests for a Git track
- **Product release confirmation** (`release_evidence` and `released_at` on
  `TicketPackageProduct`): confirms that the fix reached the product, through
  an `updateinfo.xml` advisory, a track release that reached the product's
  repositories, a release build that the product's GA pool ships, the
  codestream's GA project, or, for a Git track, a build of the package or of
  one of its flavors that the product's repositories ship and that an advisory
  of the Products of the track, or of a track that covers it, published no
  earlier than the first advisory of the fix

The `delivery_status` is persisted as a column (not computed from request-action
joins at query time) because request reconciliation, presentation, and anomaly
detection require the accepted current fact without rebuilding it from joins.
It is not an input to the Ticket resolution gates.
Disalignment risk is mitigated by `package_service` and the authoritative
reconciliation of each workflow (see
[Delivery Reconciliation](#delivery-reconciliation)).

### 5. FIXED as a distinct affectedness state

`FIXED` distinguishes "was vulnerable, now remediated" from "was never
vulnerable" (`NOT_AFFECTED`). Both mean the code is not currently
vulnerable, but they carry different history and workload implications.

- `FIXED` is restricted — set by track release detection when the package
  sources of the track contain qualifying evidence for the Ticket CVE (see
  `docs/features/packages/ibs-track-release-detection.md` and
  `docs/features/packages/git-track-release-detection.md`), by
  `admin_ticket_ops` for any Ticket, or by `manage_packages` only when the
  locked-current Ticket has `cve_id IS NULL`
- A caller with `manage_packages` can change `FIXED` back to `AFFECTED` or
  `ANALYSIS`, or to any other non-`FIXED` affectedness state
- No `is_status_override` flag is needed on tracks — an authorized acting user
  with `manage_packages` has direct control over non-`FIXED` target statuses

### 6. Affectedness and delivery are independent axes

Neither axis resets nor constrains the other. "Anomalous" combinations
(e.g., `AFFECTED` + `RELEASED`) are valid system states that signal
situations requiring VA attention. See
[Anomaly Detection](#anomaly-detection-future-review-queue).

### 7. Manual exclusion and derived actionability

Spurious packages, tracks, or Products are excluded by an authorized acting
user through
hierarchical soft-deletion rather than an `IGNORED` status. Each `deleted_at`
marker records an explicit user decision at that exact scope; automated
workflows never set or clear these markers.

Whether a record currently participates in operational work is represented by
the derived `actionable` property. Actionability combines the hierarchical
manual
exclusion markers with the authoritative Product lifecycle phase. In
particular, EOL is derived from AIMAAS lifecycle dates and never copied into a
package-tree `deleted_at` field. See [Exclusion and Actionability](#exclusion-and-actionability).

### 8. Non-actionable records continue to receive factual updates

Manually excluded and lifecycle-non-actionable records are omitted from operational
views and gates, but they **continue to receive factual and independently
derived updates** within the scope of each owning process. Local eligibility
and lifecycle reconciliation continues while the Ticket is operable. External
delivery and release monitoring is limited to active Tickets and catches up
if an inactive Ticket returns to an active status. This preserves dimension
independence without imposing continuous external traffic for resolved
history.

---

## Domain Concepts

### IBS (Internal Build Service)

The internal OBS instance at build.suse.de used for all SUSE commercial
products. Packages are built and maintained here.

### Codestream

An IBS project where source packages live and are built. Each codestream
follows the naming pattern `SUSE:SLE-<version>:GA` (development phase) or
`SUSE:SLE-<version>:Update` (maintenance phase after GA freeze).

- **GA codestream**: receives packages during development of a Service
  Pack. Once the SP is finalized, this codestream is frozen.
- **Update codestream**: receives all maintenance updates after GA
  freeze. This is where security fixes land.

A source package may exist in multiple codestreams. If a newer SP inherits
a package from an older SP without changes, the newer codestream contains
an IBS link to the older codestream's package — updates to the source
codestream automatically propagate to the linked codestreams. Maintenance
requests for such a package name its origin codestream, and SMELT reports the
package there, so Sentinel tracks it in the origin codestream (see
[SMELT Query for Package Resolution](#smelt-query-for-package-resolution)).

### Git Track (SLFO)

A codestream whose sources are in Git on `src.suse.de` instead of IBS. It
serves the same role as an IBS codestream: it represents a maintained version
of a package, serving one or more Products. SMELT returns its name, for example
`SUSE:SLFO:1.2`, and its location, for example branch `slfo-1.2` of the
repository `products/SLFO`. That branch points to one commit of each package,
whose own repository is normally in `pool`. See
`docs/features/packages/git-track-release-detection.md` (How a Fix Reaches a
Codestream; Sources of a Track).

### Track (Generic)

A maintenance track for a package — the workflow-agnostic abstraction
that covers both IBS and Git codestreams. In Sentinel's data
model this is `TicketPackageTrack`. All business logic (status
propagation, eligibility, gates) operates on tracks regardless of
`workflow_type`.

### Product

A SUSE product with its own repositories from which end users receive
updates via the package manager. Each variant (base, LTSS, ESPOS, SAP)
is a separate product with its own CPE identifier. See
`docs/features/packages/product-catalog.md` for the full product
definition, lifecycle phases, and AIMAAS integration.

### Channel File

An XML file in the IBS project `SUSE:Channels` that defines which
packages from which codestreams are shipped to which products. There is
one channel file per product. Sentinel does not parse channel files
directly — it relies on SMELT to resolve these mappings.

### SMELT

An internal SUSE aggregator service (REST API at `smelt.suse.de/api`)
that provides:

1. **Product listing** (`v1/basic/products/` relative to the configured SMELT
   API prefix): paginated list of all SUSE products with name, version,
   CPE, and repository project names. See
   `docs/features/packages/product-catalog.md` (SMELT Integration) for the
   product sync specification.
2. **Per-package maintenance info**
   (package-scoped `experimental/v2/maintained/{package_name}` relative to the
   configured SMELT API prefix): returns the list of codestreams where the
   package is maintained and the Products it is shipped to, with direct CPE
   identification and the authoritative codestream maintenance process. See
   [SMELT Query for Package Resolution](#smelt-query-for-package-resolution)
   for the complete request contract.
3. **Per-package maintainership**
   (`experimental/v2/packages/{package_name}/maintainership` relative to the
   configured API prefix): returns direct users and groups with members.
   Sentinel extracts only individual emails and applies them package-wide; see
   `docs/features/packages/package-maintainership.md`.
4. **Maintained sweep** (paginated `experimental/v2/maintained/` relative to
   the configured API prefix): pages through every maintained package.
   Sentinel reads only the source package names, which it keeps as a local
   snapshot so that a caller can find the exact name to add; see
   `docs/features/packages/maintained-package-names.md`.

SMELT reads from IBS, Git Product catalogs, Product build SBOM snapshots,
and other sources internally.

### AIMAAS

See `docs/features/packages/product-catalog.md` (Domain Concepts:
AIMAAS) for the full description of the AIMAAS service and its
endpoints. AIMAAS provides product lifecycle data and CVSS thresholds
used by the eligibility rules in this spec.

---

## Data Model

See `docs/data-model.md` for the full schema. The tables defined by this
feature are:

### Product / ProductRepository

See `docs/features/packages/product-catalog.md` (Data Model) for the
Product and ProductRepository tables. These are owned by the product
catalog feature. `Product` is consumed here for CPE-based package
resolution (see [SMELT Query for Package Resolution](#smelt-query-for-package-resolution))
and eligibility evaluation. `ProductRepository` is not used by package
resolution — it remains scoped to catalog sync and release detection.

### TicketPackage

An explicit entity that anchors a source package within a ticket. Replaces
the implicit grouping by `package_name` across
`TicketPackageTrack` records.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | UUID | PK | Internal identifier |
| `ticket_id` | UUID | FK(ticket.id), NOT NULL | Related ticket |
| `package_name` | VARCHAR(255) | NOT NULL | Source package name |
| `deleted_at` | TIMESTAMPTZ | nullable | Direct manual-exclusion timestamp. NULL = not directly excluded |
| `created_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Record creation timestamp |
| `updated_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Record update timestamp |

**Unique constraint**: `(ticket_id, package_name)`

### TicketPackageMaintainer

Immutable, additive association between one `TicketPackage` occurrence and one
existing active User acquired from SMELT maintainership data. It has standard
UUIDv7 `id`, `ticket_package_id` and `user_id` foreign keys with `ON DELETE
RESTRICT`, and `created_at`; it has no `updated_at`. The pair
`(ticket_package_id, user_id)` is unique. See
`docs/features/packages/package-maintainership.md` for acquisition,
authorization, audit, and retention semantics.

### TicketPackageTrack

Records the affectedness and delivery status of a source package in a
specific maintenance track within the context of a ticket. Affectedness caller
authority and source-state rules are defined in
[Status Behavior](#status-behavior). Delivery status is maintained by the
system: from the authoritative IBS request-action and provenance rules in
`ibs-submission-tracking.md` for an IBS track, and from the derivation in
`git-track-release-detection.md` for a Git track.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | UUID | PK | Internal identifier |
| `ticket_package_id` | UUID | FK(ticket_package.id), NOT NULL | Parent package record |
| `workflow_type` | VARCHAR(20) | NOT NULL | `ibs` or `git` |
| `reference` | VARCHAR(255) | NOT NULL | Track identifier: the codestream name that SMELT returns, for both workflows |
| `status` | VARCHAR(20) | NOT NULL, DEFAULT ANALYSIS | Affectedness status |
| `delivery_status` | VARCHAR(20) | NOT NULL, DEFAULT PENDING | Delivery pipeline status |
| `fix_evidence_count` | INTEGER | nullable | Operational state of Git track release detection, which preserves the correction of an analyst (`git-track-release-detection.md`, Fix Evidence Count); always `NULL` for an IBS track |
| `deleted_at` | TIMESTAMPTZ | nullable | Direct manual-exclusion timestamp. NULL = not directly excluded |
| `created_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Record creation timestamp |
| `updated_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Record update timestamp |

**Unique constraint**: `(ticket_package_id, reference)`

The track is identified by `reference` (a string), not by a foreign key.
Tracks are not maintained as a separate table — they are discovered
per-package via the SMELT v2 maintained-package endpoint.

An IBS track may have one operational `TrackReleaseCheckpoint`, which stores
the expanded IBS source state last successfully examined for that exact track.
The checkpoint is not exposed in Ticket/package responses, does not create a
Ticket audit event, and does not update the track's `updated_at`. See
`ibs-track-release-detection.md` and `docs/data-model.md`.

A Git track may have `GitTrackPullRequest` rows: the pull requests that carry
the fix of the Ticket CVE. See `git-track-release-detection.md` (Data Model).

### TicketPackageProduct

Records the eligibility and release confirmation of a source package for
a specific product, within the context of a ticket and track.
Affectedness is determined exclusively at the track level (see
[Axis 1](#axis-1-affectedness-per-track)). Products track only
eligibility and delivery confirmation.

| Column | Type | Constraints | Description |
|--------|------|-------------|-------------|
| `id` | UUID | PK | Internal identifier |
| `ticket_package_track_id` | UUID | FK(ticket_package_track.id), NOT NULL | Parent track record |
| `product_id` | UUID | FK(product.id), NOT NULL | Related product |
| `eligible` | BOOLEAN | NOT NULL, DEFAULT true | Effective eligibility |
| `is_eligible_override` | BOOLEAN | NOT NULL, DEFAULT false | True if an authorized acting user manually set the eligibility |
| `eligibility_override_by_id` | UUID | FK(user.id) ON DELETE RESTRICT, nullable | User who set the current eligibility override; `NULL` exactly when `is_eligible_override` is false. See [Override Model](#override-model) |
| `eligibility_override_at` | TIMESTAMPTZ | nullable | When the current eligibility override was set; `NULL` exactly when `is_eligible_override` is false |
| `release_evidence` | VARCHAR(20) | nullable | ProductReleaseEvidence: `advisory`, `track_release`, `product_ga`, `codestream_ga`, `shipped_build`, or `shipped_changelog`; NULL until Product release detection establishes that the fix reached the Product. See [Product Release Confirmation](#product-release-confirmation) |
| `released_at` | TIMESTAMPTZ | nullable | UTC time of the release evidence: advisory issued time or release request acceptance time; NULL without evidence and for `product_ga`, `codestream_ga`, `shipped_build`, and `shipped_changelog` |
| `deleted_at` | TIMESTAMPTZ | nullable | Direct manual-exclusion timestamp. NULL = not directly excluded |
| `created_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Record creation timestamp |
| `updated_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Record update timestamp |

**Unique constraint**: `(ticket_package_track_id, product_id)`

### Enums

See `docs/data-model.md` for the full definitions of `PackageStatus`,
`DeliveryStatus`, and `WorkflowType` enums (values and descriptions).
The semantic meaning of each value in the context of package tracking is
described in [Three Orthogonal Dimensions](#three-orthogonal-dimensions)
below.

---

## Three Orthogonal Dimensions

The package tracking model separates three independent dimensions:

### Axis 1: Affectedness (per track)

Property of the source code relative to the tracked issue. Determined by a user
with `manage_packages` during analysis (including `FIXED` only for a
locked-current CVE-less Ticket), by an administrator with `admin_ticket_ops`
for `FIXED` on any Ticket, or automatically by track release detection within
the transition matrix below.
Affectedness depends only on whether the source code contains the
vulnerability — it is independent of CVSS thresholds, product
lifecycle phase, and delivery pipeline state.

| State | Meaning |
|-------|---------|
| `ANALYSIS` | Not yet determined |
| `AFFECTED` | Code is affected by the tracked security issue; a fix is needed |
| `NOT_AFFECTED` | Code was never affected by the tracked security issue |
| `FIXED` | Code was affected and the source fix has been applied |
| `WONT_FIX` | Code is affected; the decision is not to fix it |

**Status classification**: statuses are classified as either *final* or
*non-final*. A final status indicates that no further work is expected on
the track for this ticket. A non-final status indicates that the track
still requires attention (analysis pending or fix in progress).

- **Final statuses**: `NOT_AFFECTED`, `FIXED`, `WONT_FIX`
- **Non-final statuses**: `ANALYSIS`, `AFFECTED`

Other specifications that reference "final status" or "non-final status"
use this classification as defined here.

Affectedness is set at the **track level** under the caller-capability and
system-authority matrix below. Products do not have their own affectedness
status — they inherit the track's affectedness implicitly through the
hierarchy.

### Axis 2: Eligibility (per product only)

Property of the product relative to the CVE. Determined purely by CVSS
score vs. product threshold and product lifecycle phase. Eligibility
does not logically depend on whether the code is vulnerable — it
answers "does this product meet the criteria for receiving a fix?"
regardless of the current affectedness status.

| Eligible | Meaning |
|----------|---------|
| `true` | Product meets the CVSS threshold and lifecycle criteria for receiving the update |
| `false` | Product does not meet the criteria (CVSS below threshold or Reactive Support phase) |

Eligibility is evaluated for all products regardless of affectedness
status. It represents whether the product meets the CVSS threshold and
lifecycle criteria for receiving a fix.

The database default is `true` (conservative toward fix delivery — a
missing calculation results in a visible product rather than a silently
hidden one, consistent with the CVSS 10.0 fallback principle). If
eligibility calculation is skipped due to a bug, falsely-eligible
products block ticket resolution (the Resolved gate requires
`release_evidence IS NOT NULL` for all `eligible = true` products under
FIXED tracks). This is the intended safety net — blocked resolution is
visible and correctable; silent omission of eligible products is not.

**Eligibility rules** (evaluated in order for one Product occurrence):

1. **Preserve a manual override**: when `is_eligible_override = true`, retain
   the persisted `eligible` value. Automatic workflows skip the occurrence
   without changing either field or the override provenance
   ([Override Model](#override-model)) or creating an eligibility event.
2. **Apply the Reactive Support rule to automatic records**: when the Product
   is currently in the `reactive_support` lifecycle phase, set
   `eligible = false` regardless of CVSS score. A `NULL` lifecycle phase means
   that lifecycle is unavailable; it does not activate this rule and does not
   otherwise force either eligibility value.
3. **Resolve the threshold**: read `Product.cvss_threshold`, synchronized from
   AIMAAS. `NULL` means an implicit threshold of `0.0`.
4. **Resolve the eligibility score** through the Eligibility Score Resolution
   in `docs/features/tickets/cvss-scoring.md`. Only the canonical SUSE
   assessment of the system-wide default CVSS version is used:
   - when that assessment exists, use its score;
   - otherwise use **10.0**, including when the Ticket has no CVE.
5. **Compare**: set `eligible = false` when the score is below the threshold;
   otherwise set `eligible = true`.

The CVE-less fallback is a package eligibility input only. It does not make
CVSS assessments, CVSS synchronization, or CVSS API operations applicable to a
Ticket without a CVE.

The complete automatic evaluator takes only the current override marker,
lifecycle phase, Product threshold, and Eligibility Score Resolution as inputs.
Ticket status, affectedness, delivery, Product release state, EOL, and direct or
effective manual exclusion are not formula inputs. EOL and exclusion affect
derived actionability and meet eligibility only at Ticket gates. Every creation,
override-clear, threshold, lifecycle, convergence, CVSS, and default-version
workflow MUST use one shared pure service-layer implementation of these ordered
rules rather than copying the formula. Its concrete function name and module are
implementation choices; it performs no database access, mutation, audit, or
I/O and raises no domain exception for valid typed inputs.

**Important**: the CVSS version used for threshold comparison MUST always
be resolved from the system-wide default CVSS version configuration —
never hardcoded. See `docs/features/tickets/cvss-scoring.md` and
`docs/features/platform/system-settings.md`. The preview and all-CVE
recalculation operations that apply a proposed or changed version are defined in
`docs/features/platform/default-cvss-version-operations.md`.

**Override model**: an authorized acting user with `manage_packages` can
override eligibility on individual Products by setting
`is_eligible_override = true`. Rule 1 above is authoritative for every
automatic workflow.

**Read-only projection**: the default-CVSS impact preview in
`default-cvss-version-operations.md` applies this same ordered evaluator
read-only. It passes the proposed version to the Eligibility Score Resolution
instead of reading the setting a second time, evaluates every applicable
occurrence regardless of exclusion, EOL, or affectedness, and neither persists
a projected boolean nor changes `eligible` or `is_eligible_override`. Rule 1
remains authoritative: an overridden occurrence is preserved and reported as
an override skip, never as a projected mutation.

### Axis 3: Delivery and Release Observation

Factual observation of the fix's progress through the SUSE maintenance pipeline
(request-action/incident provenance, or package sources and pull requests, at
the track level; advisory, track-release, Product GA, and codestream GA
evidence at the product level). Delivery tracking records what Sentinel has
established from this evidence; it is independent of whether the code is
vulnerable (affectedness) or whether the product meets threshold criteria
(eligibility).

This axis has two distinct persisted facts: track `delivery_status` records
maintenance-pipeline progress, while Product `release_evidence` confirms that
the fix reached one Product occurrence. Neither fact derives the other, and
neither changes affectedness or eligibility. Product release detection reads
its evidence itself: IBS track sources, release requests, and Product
repositories for an IBS track, and the published Product repositories for a Git
track. It never reads persisted `delivery_status` or track affectedness. Only
Product `release_evidence`, not track `delivery_status`, participates in the
Resolved gate.

| State | Meaning |
|-------|---------|
| `PENDING` | Relevant current delivery progress has not been established. It is the initial state, and the result of a complete, non-stale observation that found no relevant current delivery progress. It does not prove that no submission or release exists, or that synchronization succeeded |
| `IN_PROGRESS` | Complete authoritative evidence establishes relevant current delivery progress of the fix to the track, but does not prove a release |
| `RELEASED` | Release of contents carrying the Ticket CVE to the track is proven. This state is irreversible |

The IBS evidence that establishes each value, including the release proof, is
defined in `ibs-submission-tracking.md` ([Delivery
Derivation](ibs-submission-tracking.md#delivery-derivation) and [Accepted RR
Provenance](ibs-submission-tracking.md#accepted-rr-provenance)). The delivery
status of an IBS track is updated only by the shared authoritative IBS request
reconciliation. IBS RabbitMQ events, package-add catch-up, Ticket-convergence
catch-up, and the daily `SyncIbsRequests` fetcher all invoke that same
reconciliation and cannot establish different results. The example dataset
loader applies fictional evidence through the same locked reconciliation steps
([Trusted Observation
Application](ibs-submission-tracking.md#trusted-observation-application)).

For a Git track, the evidence and its reconciliation are defined in
`git-track-release-detection.md`
([Derivation](git-track-release-detection.md#derivation)). The merge into the
codestream is the release to the track; the Products receive the fix later,
each on its own date, which `git-product-release-detection.md` observes.

The two axes are independent — see
[Affectedness-Delivery Independence](#affectedness-delivery-independence).

#### Delivery Relevance Indicator

The `delivery_status` column on `TicketPackageTrack` always contains the
real system value (`PENDING`, `IN_PROGRESS`, or `RELEASED`). However,
`PENDING` is the system default and carries no operational meaning when
the track's affectedness status does not imply that a fix is expected.
For example, a track with `NOT_AFFECTED + PENDING` simply means no relevant
delivery progress has been established; it does not prove whether an SR exists.
The `PENDING` value is noise in this affectedness context, not a delivery
signal.

To help API consumers distinguish meaningful delivery states from default
noise, API responses for tracks include a computed boolean field
`delivery_relevant`:

```python
delivery_relevant = (
    track.status in ("ANALYSIS", "AFFECTED")
    or track.delivery_status != "PENDING"
)
```

Rules:

- `delivery_relevant = true`: the delivery status has operational
  meaning. Either the track is still being analyzed / is affected (so
  delivery progress matters), or authoritative evidence has moved the delivery
  state beyond the default.
- `delivery_relevant = false`: the delivery status is the system default
  (`PENDING`) on a track with a final affectedness status
  (`NOT_AFFECTED`, `FIXED`, `WONT_FIX`). The delivery status is then noise:
  it carries no delivery signal, consumers SHOULD NOT base decisions on it,
  and `PENDING` does not prove the absence of delivery activity.

When `delivery_relevant = true` **and** the affectedness is
`NOT_AFFECTED` or `WONT_FIX`, the combination is anomalous: it signals
that delivery activity exists for a track that was assessed as not
requiring a fix. `FIXED` with delivery activity (`IN_PROGRESS` or
`RELEASED`) is not anomalous — it is the expected progression of a fix.
See [Anomaly Detection](#anomaly-detection-future-review-queue).

**Important**: `delivery_relevant` is a **computed API field only** — it
is not a database column. It is derived at read time from `status` and
`delivery_status` by the package-owned tree projection
(`package_service.get_ticket_packages()` in
`docs/features/packages/package-service.md`), and the Pydantic response
schema serializes the projected value. It is never persisted; the
database schema is not affected.

**OpenAPI documentation**: since external consumers will discover
`delivery_relevant` and `delivery_status` through the generated OpenAPI
documentation (not through internal specs), the Pydantic response schema
MUST include `Field(description=...)` on both fields that conveys the
consumer-facing guidance:

- `delivery_status`: explain that `PENDING` is the system default and
  does not imply a fix is expected, prove the absence of an SR, or establish
  synchronization success; reference `delivery_relevant` for operational
  significance
- `delivery_relevant`: explain that when `false`, `delivery_status` is the
  system default, carries no delivery signal, and consumers should not make
  decisions based on it

#### SUSE Maintenance Workflow Mapping

The delivery pipeline of an IBS track maps to the SUSE maintenance process as
follows. The Git process has the same phases with pull requests instead of
requests (`git-track-release-detection.md`, How a Fix Reaches a Codestream):

```
Authorized user sets track to AFFECTED
        |
        v
Maintainer prepares fix
        |
        v
Relevant SR/current incident proven      --> delivery: IN_PROGRESS
        |
        v
Incident (SUSE:Maintenance:XXXXX)
    - builds package
    - runs QA tests
    - specifies eligible products
        |
        v
RR (Release Request) created
        |
        v
RR accepted, release to the track proven --> delivery: RELEASED
        |
        v
Fix evidence appears in track source     --> affectedness: FIXED (automatic, via expanded source diff)
        |
        v
Fix lands in Product repositories           --> release_evidence set
```

The two axes are managed independently:
- `delivery_status` transitions to `RELEASED` only when IBS submission
  tracking proves the release to the track
  ([Accepted RR Provenance](ibs-submission-tracking.md#accepted-rr-provenance)),
  or when the codestream sources of a Git track contain the fix
  ([Derivation](git-track-release-detection.md#derivation))
- `status` transitions to `FIXED` when track release detection confirms the
  Ticket CVE in the expanded codestream source diff of an IBS track, or in the
  changelog of a Git track. For a Git track one observation can establish both
  results; each follows its own rule

The diagram shows the typical order of events. The evidence that establishes
each delivery value is defined in
[Delivery Derivation](ibs-submission-tracking.md#delivery-derivation);
delivery is derived independently from track affectedness detection and
Product publication detection.

#### Product Release Confirmation

Product-level release is confirmed independently by
`detect_ibs_product_releases`, which records one kind of evidence in
`release_evidence`. It evaluates advisories first, then one track decision
that records `track_release`, `product_ga`, or `codestream_ga`:

- `advisory`: a validated stable security advisory in one of the Product's
  repositories names the Ticket CVE and the occurrence's source package, and,
  when the Product has the package below several IBS tracks of the Ticket, a
  source RPM that the occurrence's codestream released; `released_at` is its
  issued time.
- `track_release`: a release of the occurrence's IBS track that carries the
  Ticket CVE reached one of the Product's repositories; `released_at` is the
  acceptance time of the delivering release request.
- `product_ga`: a pool repository of the Product, which holds its first
  customer shipment, ships the build of a release of the occurrence's IBS
  track that carries the Ticket CVE; `released_at` stays `NULL`.
- `codestream_ga`: the track's GA project already contains the Ticket CVE, and
  the Product has no pool build of the track; `released_at` stays `NULL`.

For a Product occurrence below a Git track, `detect_git_product_releases`
reads only the published Product repositories. It evaluates advisories first,
then shipped builds, then the changelogs of the builds that the repositories
ship:

- `advisory`: as above, without attribution to a codestream; `released_at` is
  its issued time, the time of the update's build, which precedes its
  publication.
- `shipped_build`: a repository of the Product ships a source RPM of the
  package, or of one of its flavors, that a stable advisory of the Products of
  the track, or of a track that covers it
  (`git-track-release-detection.md`, Tracks That Serve the Same Products),
  published no earlier than their first security advisory that names the
  Ticket CVE; `released_at` stays `NULL`. It covers the Products, such as
  container base images, that publish no advisory of their own, those that
  ship a package only through its flavors, and those below a track whose
  codestream SMELT lists although the fix reaches them from a covering one.
- `shipped_changelog`: the changelog of every build of the package, or, when
  the repository ships none, of its flavors, that the first `SUSE:Products:`
  repository of the Product to ship any of them ships names the Ticket CVE;
  `released_at` stays `NULL`. It covers the Products that shipped the fix at
  their first customer shipment, in builds that no advisory names.

Matching completes independently for each `TicketPackageProduct`; one
Product/package match never suppresses an unresolved sibling package. No
recorded time is Sentinel's observation time. `release_evidence IS NULL` does
not prove that the Product lacks the fix. Observation remains visible through
the package-tree row's `updated_at` and the `product_released` audit event's
`created_at`. Irreversibility is defined by `package-service.md`
(`record_product_release()`). See `ibs-product-release-detection.md` and
`git-product-release-detection.md` for the complete evidence, repository,
and concurrency rules of each workflow, and
`../integrations/product-repository-downloads.md` for the integrity and
resource-safety rules of the repository downloads.

The migration that adds `release_evidence` sets it to `advisory` on every
existing row whose `released_at` is set, before it adds the coherence CHECK
(`docs/data-model.md`, TicketPackageProduct): until then, Product release
detection, and the example dataset loader in its place, recorded only
advisory evidence. The migration creates no audit event, leaves earlier
`product_released` events unchanged, and reconciles no Ticket:
`release_evidence IS NOT NULL` holds exactly where `released_at IS NOT NULL`
held, so no gate result changes. The migration that adds `product_ga` only
replaces that CHECK: it changes no row, creates no audit event, and reconciles
no Ticket. Evidence recorded before `product_ga` existed keeps its value and is
never reclassified, because recorded evidence is irreversible. The migration
that adds `shipped_build` likewise only replaces that CHECK, and so does the
migration that adds `shipped_changelog`.

Codestream/track delivery tracking and product release confirmation are
independent and complementary mechanisms. Track delivery tracks the
maintenance process. Product confirmation verifies the end result.

#### Delivery Reconciliation

`SyncIbsRequests` runs the complete state-based reconciliation daily, on the
schedule in its [Properties](ibs-submission-tracking.md#properties), for every
IBS track (`workflow_type = 'ibs'`) belonging to an active Ticket, including
tracks in every affectedness, delivery, exclusion, and actionability state. It
is the permanent recovery owner for missed events, failed accelerators, request
reopens, supersession, first enablement, and long gaps while sufficient
upstream evidence remains discoverable.

Each track observation is classified as complete positive, complete no-match,
incomplete, or failed under `ibs-submission-tracking.md`. Only a complete
observation may change delivery: an incomplete, failed, or stale observation,
including a negative that fails the stale-negative guard, preserves the
persisted status (see
[Delivery status regression](#delivery-status-regression)). This
reconciliation applies only to IBS tracks.

For Git tracks, `detect_git_track_releases` is the permanent recovery owner. It
runs daily, on the schedule in its
[Properties](git-track-release-detection.md#properties), and reconciles pull
requests, delivery, and affectedness together.

---

## Affectedness-Delivery Independence

The affectedness status and the delivery status are tracked as
independent axes. Neither resets nor constrains the other. All
combinations are valid system states. The `delivery_relevant` field
indicates whether the delivery status carries operational meaning in the
context of the current affectedness — see
[Delivery Relevance Indicator](#delivery-relevance-indicator).

| Affectedness | Delivery | Relevant | Anomaly | Meaning |
|-------------|----------|----------|---------|---------|
| `ANALYSIS` | `PENDING` | Yes | | Not yet analyzed; relevant delivery progress is not established |
| `ANALYSIS` | `IN_PROGRESS` | Yes | | Relevant delivery progress is established before VA analysis |
| `ANALYSIS` | `RELEASED` | Yes | | Fix released before VA analyzed the track |
| `AFFECTED` | `PENDING` | Yes | | Affected, fix expected, relevant delivery progress not established |
| `AFFECTED` | `IN_PROGRESS` | Yes | | Fix in the pipeline |
| `AFFECTED` | `RELEASED` | Yes | Yes | Fix released but VA considers it insufficient — needs review |
| `NOT_AFFECTED` | `PENDING` | **No** | | Not affected; default delivery state is not meaningful and proves no negative |
| `NOT_AFFECTED` | `IN_PROGRESS` | Yes | Yes | SR in progress for unaffected code — possible confusion |
| `NOT_AFFECTED` | `RELEASED` | Yes | Yes | Fix released for unaffected code — possible confusion |
| `FIXED` | `PENDING` | **No** | | Fix confirmed automatically, by admin force, or by a CVE-less manual decision; delivery progress not established and not meaningful here |
| `FIXED` | `IN_PROGRESS` | Yes | | Fix confirmed, SR still in pipeline |
| `FIXED` | `RELEASED` | Yes | | Fix confirmed and delivered |
| `WONT_FIX` | `PENDING` | **No** | | Decided not to fix; delivery is the system default — not meaningful |
| `WONT_FIX` | `IN_PROGRESS` | Yes | Yes | SR in progress despite won't-fix decision — conflicting |
| `WONT_FIX` | `RELEASED` | Yes | Yes | Fix released despite won't-fix decision — conflicting |

### Anomaly Detection (future: Review Queue)

Anomalous combinations (marked in the table above) indicate situations
that require VA attention — a possible bug, a maintainer not following
the workflow, or an outdated VA assessment. Note that all anomalous
combinations have `delivery_relevant = true` by definition: if delivery
has moved beyond the default, it is always relevant regardless of
affectedness. Conversely, the three `delivery_relevant = false`
combinations (`NOT_AFFECTED + PENDING`, `FIXED + PENDING`,
`WONT_FIX + PENDING`) are never anomalous — they are simply the system
default without established relevant delivery progress.

These anomalous combinations are destined to be integrated into the
future **Review Queue** — a mechanism that will automatically tag
tickets presenting anomalies, making them visible to VAs for review.
The specification of the Review Queue and the tagging mechanism will be
defined in a dedicated specification.

---

## Status Behavior

All track status changes and product eligibility overrides described in
this section MUST go through the `package_service` module (see
`docs/features/packages/package-service.md`). An effective gate-relevant change
causes Ticket status re-evaluation; a true no-op does not.

### User-Attributed Status Change

For an effective authorized change:

1. Track status is set to the chosen value via `package_service`.
2. A `TicketAuditEvent` (`track_status_changed`) is created with the true
   locked old and new values.
3. Ticket status is re-evaluated via `reconcile_ticket_status()`.

If the locked track already has the requested status, the operation is a true
no-op: it does not assign the actor, create an audit event, reconcile the
Ticket, or register a post-commit effect.

There is **no codestream eligibility rollup** — the track retains its
affectedness status regardless of whether any product is eligible. The
question "is there work to do on this track?" is answered by checking
whether any actionable Product under it has `eligible = true`.

### Authorized-User Overrides Product Eligibility

1. Product `eligible` is set to the chosen value
2. `is_eligible_override` is set to `true`
3. The override provenance records the acting user and the time of the change
   ([Override Model](#override-model))
4. The track status is not affected

### Automatic Transitions

| From | To | Applies to | Trigger |
|------|----|------------|---------|
| `AFFECTED` or `ANALYSIS` | `FIXED` | TicketPackageTrack | Track release detection finds qualifying canonical Ticket-CVE evidence: in an expanded source diff for an IBS track, or in the package changelog for a Git track |

Track release detection requests only `FIXED`. The example dataset loader
requests the same transition for a fictional track in its place
(`package-service.md`, `set_track_status()`). `ANALYSIS` and `AFFECTED` are
the only automatic source states that can change. If external I/O began while
one of those states was present but the locked state is now `NOT_AFFECTED`,
`FIXED`, or `WONT_FIX`, the request is a protected no-op. Successful source
examination may still advance the IBS detector's checkpoint under
`ibs-track-release-detection.md`. A system request whose target is anything
other than `FIXED` is rejected, emits a sanitized warning, performs no
mutation, assignment, audit, reconciliation, or post-commit effect, and causes
the calling workflow's unit to fail. The caller consumes the `rejected` service
result and routes it through its documented per-item failure handling; the
service result itself does not prescribe an exception type.

**Delivery status transitions** (system-managed):

| From | To | Trigger |
|------|----|---------|
| `PENDING` | `IN_PROGRESS` | A complete observation establishes relevant current delivery progress |
| `IN_PROGRESS` | `RELEASED` | A complete observation proves the release to the track |
| `IN_PROGRESS` | `PENDING` | A complete observation establishes no relevant current delivery progress, and the negative observation passes the stale-negative guard ([Delivery status regression](#delivery-status-regression)) |

Each trigger uses the meanings in
[Axis 3](#axis-3-delivery-and-release-observation). The evidence for each is
defined in
[Delivery Derivation](ibs-submission-tracking.md#delivery-derivation) for IBS
tracks and in [Derivation](git-track-release-detection.md#derivation) for Git
tracks.

When a complete observation proves `RELEASED` while the persisted value is
`PENDING`, the same transaction applies `PENDING → IN_PROGRESS → RELEASED`.
No intermediate state is externally committed. An unchanged value is an
idempotent no-op.

#### Delivery status regression

`delivery_status` can regress from `IN_PROGRESS` to `PENDING` only when a
complete observation of the shared reconciliation exhausts every required
discovery root and artifact and establishes that no relevant current delivery
progress remains. A request-state change alone never proves the negative. An
incomplete or failed observation preserves `IN_PROGRESS`.

A complete negative also preserves `IN_PROGRESS` unless it passes the
stale-negative guard, which prevents a negative observation from overwriting
evidence or delivery committed while it ran.

For IBS tracks, `ibs-submission-tracking.md` defines the required roots
([Required Roots](ibs-submission-tracking.md#required-roots)), which request
states establish progress ([Action-Scoped CVE
Evidence](ibs-submission-tracking.md#action-scoped-cve-evidence) and [Effective
SR](ibs-submission-tracking.md#effective-sr)), what makes an observation
incomplete ([Observation
Outcomes](ibs-submission-tracking.md#observation-outcomes)), and the
stale-negative guard ([Algorithm](ibs-submission-tracking.md#algorithm), step
8). For Git tracks, `git-track-release-detection.md` defines a complete
observation ([Derivation](git-track-release-detection.md#derivation)); its
guard fails the track when another invocation gave it a different result in the
meantime ([Local Outcome](git-track-release-detection.md#local-outcome)).

#### RELEASED is irreversible

Once `delivery_status` reaches `RELEASED`, it cannot regress. The state records
a release proven at observation time; later disappearance or incomplete
evidence does not reverse that accepted factual observation.

These transitions are derived by the shared authoritative reconciliation of
each workflow: for IBS tracks, invoked by IBS RabbitMQ wake-ups and the
`SyncIbsRequests` scheduled or targeted catch-up paths
(`docs/features/packages/ibs-submission-tracking.md`); for Git tracks, invoked
by RabbitMQ pull request wake-ups and the scheduled or targeted catch-up paths
of `DetectGitTrackReleases`
(`docs/features/packages/git-track-release-detection.md`).

### Manual Transitions

Affectedness transition authority is exhaustive:

In this matrix, a user-attributed caller supplies a non-null `acting_user_id`;
a system caller supplies `None`.

| Caller authority | Requested target | Allowed source states | Outcome |
|---|---|---|---|
| User-attributed caller with `manage_packages` | `ANALYSIS`, `AFFECTED`, `NOT_AFFECTED`, or `WONT_FIX` | Any affectedness state | Effective change, or true no-op when unchanged |
| User-attributed caller with `manage_packages` but without `admin_ticket_ops` | `FIXED` | Any affectedness state | After Ticket accessibility and under the Ticket lock: effective change or true no-op only when `Ticket.cve_id IS NULL`; otherwise generic authorization rejection without exposing the CVE condition before accessibility |
| User-attributed caller with `admin_ticket_ops` | `FIXED` | Any affectedness state | Forced effective change, or true no-op when already `FIXED`; `manage_packages` is not additionally required |
| User-attributed caller with only `admin_ticket_ops` | Any non-`FIXED` target | Any | Authorization rejection before Ticket accessibility |
| System caller | `FIXED` | `ANALYSIS` or `AFFECTED` | Effective automatic change |
| System caller | `FIXED` | `NOT_AFFECTED`, `FIXED`, or `WONT_FIX` | Protected no-op |
| System caller | Any non-`FIXED` target | Any | Rejected workflow unit with warning and no effects |

For a `FIXED` request, the pre-access capability check accepts the union
`admin_ticket_ops OR manage_packages`; a caller lacking both receives the same
generic 403 before Ticket accessibility. After accessibility, the locked Ticket
decides whether the `manage_packages` alternative is sufficient. A user holding
both capabilities uses unrestricted `admin_ticket_ops`; a user holding only
`manage_packages` is rejected for a CVE-associated Ticket without revealing
that condition to callers who failed the pre-access check. Every non-`FIXED`
target requires `manage_packages` alone.
User-attributed callers cannot change `delivery_status`; it is system-managed.

---

## Exclusion and Actionability

### Manual Exclusion Markers

An authenticated user whose caller has verified `manage_packages` can
soft-delete packages, tracks, or Products to exclude them from the Ticket. A
non-null `deleted_at` is a durable record of that user's explicit decision at
that exact scope:

- `deleted_at IS NOT NULL` means directly excluded;
- `deleted_at IS NULL` means not directly excluded.

The acting user is recorded in the corresponding `TicketAuditEvent`, not on
the package-tree record. Automated workflows MUST NOT set or clear any package,
track, or Product `deleted_at` field.

Manual exclusion is hierarchical. Only the record targeted by the acting user
is modified:

- excluding a package sets only `TicketPackage.deleted_at`;
- excluding a track sets only `TicketPackageTrack.deleted_at`;
- excluding a Product sets only `TicketPackageProduct.deleted_at`.

A descendant is **effectively excluded** when its own marker or any ancestor
marker is non-null:

| Record type | Effectively excluded when |
|-------------|------------------------------|
| Package | `package.deleted_at IS NOT NULL` |
| Track | `package.deleted_at IS NOT NULL` or `track.deleted_at IS NOT NULL` |
| Product | `package.deleted_at IS NOT NULL`, `track.deleted_at IS NOT NULL`, or `product.deleted_at IS NOT NULL` |

There is no automatic orphan soft-deletion. A parent with no participating
descendants retains `deleted_at = NULL` unless an authorized user explicitly
excludes that parent.

The exclusion guard inspects only the selected record's direct marker. An
exclude succeeds whenever that marker is NULL, including when an ancestor is
already excluded, every descendant is excluded or EOL, or the target is
already non-actionable for another reason. It sets only the selected marker.
The operation therefore records an independent user intention even when the
target was already effectively excluded and its current effective exclusion
does not change. Descendant markers likewise do not prevent excluding a
package or track.

For one Product occurrence, all eight direct-marker combinations have the
following deterministic meaning before applying lifecycle:

| Package marker | Track marker | Product marker | Product effectively excluded | Product reason |
|---|---|---|---|---|
| clear | clear | clear | No | `NULL` |
| clear | clear | set | Yes | `product_excluded` |
| clear | set | clear | Yes | `track_excluded` |
| clear | set | set | Yes | `track_excluded` |
| set | clear | clear | Yes | `package_excluded` |
| set | clear | set | Yes | `package_excluded` |
| set | set | clear | Yes | `package_excluded` |
| set | set | set | Yes | `package_excluded` |

If the Product is EOL, each row keeps the same marker result and reason when a
manual marker applies; only the all-clear row changes to non-actionable with
reason `eol`. Thus reason precedence is package, then track, then Product, then
EOL. Track and package actionability are then derived from whether any child is
actionable; their `no_actionable_products` and `no_actionable_tracks` reasons
never create or clear a marker.

### Derived Actionability

`actionable` is a derived property, not a database column. It is evaluated
from current package-tree markers, Product lifecycle data, and one UTC
`evaluation_date` captured for the complete request or transaction:

```text
product.actionable =
    package.deleted_at IS NULL
    AND track.deleted_at IS NULL
    AND product.deleted_at IS NULL
    AND (
        lifecycle_phase(catalog_product, evaluation_date) IS NULL
        OR lifecycle_phase(catalog_product, evaluation_date) != eol
    )

track.actionable =
    package.deleted_at IS NULL
    AND track.deleted_at IS NULL
    AND EXISTS(product where product.actionable)

package.actionable =
    package.deleted_at IS NULL
    AND EXISTS(track where track.actionable)
```

A `NULL` lifecycle phase means lifecycle is unavailable and does not make a
Product non-actionable. Product lifecycle evaluation is defined in
`product-catalog.md` (Lifecycle Evaluator).

The service layer MUST expose reusable SQL/SQLAlchemy expressions implementing
these predicates for filters, aggregate counts, and Ticket gates. The pure
lifecycle evaluator and SQL lifecycle expression MUST produce identical
results for the same dates and `evaluation_date`. Implementations MUST NOT
persist `lifecycle_phase` or `actionable` as current-state columns.

Each package-tree response includes `actionable` and a nullable
`non_actionable_reason`. The reason uses the first applicable value in this
ordered list, which makes the result deterministic when multiple conditions
apply:

| Level | Ordered `non_actionable_reason` values |
|-------|----------------------------------------|
| Package | `package_excluded`, `no_actionable_tracks` |
| Track | `package_excluded`, `track_excluded`, `no_actionable_products` |
| Product | `package_excluded`, `track_excluded`, `product_excluded`, `eol` |

An actionable record has `non_actionable_reason = NULL`. Parent reasons
describe the absence of actionable descendants without changing any parent
row. Consumers MUST use these fields rather than infer current participation
from `deleted_at` alone.

A mutating request that changes package-tree participation or returns
package-tree actionability data resolves one UTC `evaluation_date` for its
complete workflow. The direct mutation, Ticket gate reconciliation,
locked-current result projection, and API response reuse that date; a response
serializer MUST NOT recapture the date after the mutation.
Read-only requests independently capture one date for their complete response.
A read-only response that also projects remediation milestones derives that
date from the one evaluation instant defined in
`docs/features/tickets/ticket-deadlines.md` (Evaluation Instant).
Consequently, crossing midnight UTC cannot make one mutation reconcile against
one date and return actionability computed against another.

### Gate Participation

Actionability is an observation-point combination of manual exclusion and
lifecycle; it does not modify affectedness, eligibility, or delivery.

- The Analyzed gate's minimum-presence condition requires at least one track
  that is not effectively manually excluded. This proves that package analysis data
  exists even when every Product is currently EOL.
- Only actionable tracks participate in the undecided-affectedness check and
  the Resolved gate.
- Only actionable Products participate in Product-level resolution
  conditions.
- Therefore a Ticket with at least one manually included track but no actionable
  tracks can be Resolved once the non-lifecycle Analyzed requirements are met.
  If a Product later leaves EOL, its track becomes actionable and normal gate
  reconciliation may regress the Ticket.

### Continued Updates

Directly or effectively manually excluded records and EOL Products continue to
receive locally derived eligibility and lifecycle reconciliation within each
owning workflow's Ticket-status scope. Exclusion and EOL never suppress a
permitted eligibility update. The CVSS state/caller matrix in
`ticket-mutations.md` maintains CVSS- and default-version-originated Product
updates immediately throughout the gate zone, including `Resolved`. It defers
them only in the `Ignored` and `Duplicated` manual zone; explicit manual-zone
exit converges current automatic eligibility before its final gate result.
External delivery updates and release observations remain limited to active
Tickets (`New`, `Analysis`, or `Analyzed`).

### Restore

Restore clears `deleted_at` only on the directly excluded record selected by
the acting user. It never modifies descendants and is permitted while an ancestor is
excluded or while the restored record remains non-actionable for another
reason. No child-existence or actionability precondition applies.

For example, restoring a Product while its track remains excluded clears the
Product's direct marker but leaves it effectively excluded through the
track. Restoring a track while all its Products are EOL clears the manual
marker but leaves the track non-actionable until at least one Product becomes
actionable. Each effective restore creates one acting-user-attributed audit event and
reconciles the Ticket once.

Entering or leaving EOL never sets or clears a direct marker, never invokes
restore, and never creates an exclusion or restoration event. A Product that
leaves EOL becomes actionable immediately when all three direct markers are
clear; its ancestors derive their current actionability from the resulting
descendant set.

### Interaction with add_package_to_ticket

Internal callers select one of two explicit modes. Ticket convergence sets
`allow_excluded_reresolution = true`: it queries SMELT and may create missing
`TicketPackageTrack`, `TicketPackageProduct`, and additive maintainership rows
beneath a soft-deleted `TicketPackage` without restoring any marker. Post-ingest
CVE package resolution sets `allow_excluded_reresolution = false`: after its
normal external resolution, a locked directly excluded package produces the
expected `PackageAlreadyExcludedError`, creates no descendant or maintainer
state, and the workflow continues with its next package. Product catalog
backfill also leaves this flag false and selects only included package markers.

New records are created with `deleted_at = NULL`. If the parent package or
track is manually excluded, these records are effectively excluded through the
hierarchy. If their Product is EOL, they are independently non-actionable.

The public `POST /api/v1/tickets/{ticket_id}/packages` call asks the package
service to apply the public excluded-package guard. The service owns the
state-dependent query and returns `409 PACKAGE_ALREADY_EXCLUDED` when the
existing package occurrence is directly excluded. Ticket convergence invokes
the documented internal re-resolution mode, which may complete descendants and
maintainership without restoring the package. Post-ingest resolution uses the
guarded mode and treats the same service exception as an internal skip rather
than an HTTP outcome. API handlers do not
query package-tree state or decide this business condition. Track release
detection never calls this function because it reconciles only tracks that
already exist.

### Ticket Events for Exclusion

A single acting-user-attributed `TicketAuditEvent` is created for each effective
exclusion or restore operation, only for the directly affected record. Child
records that become effectively excluded through the hierarchy do not
generate events. Derived EOL/actionability changes do not create exclusion or
restore events because they do not mutate package-tree records.

| Action | `event_type` | `user_id` | Details recorded |
|--------|-------------|-----------|------------------|
| Authorized user soft-deletes a package | `package_excluded` | Acting user | Package name in `old_value`; `detail = NULL` |
| Authorized user soft-deletes a track | `track_excluded` | Acting user | Track reference in `old_value`; `detail` keys `track`, `package` |
| Authorized user soft-deletes a product | `product_excluded` | Acting user | Product display name in `old_value`; event-time Product subject in `detail` (`track`, `package`, `product_name`, `product_cpe`) |
| Authorized user restores a package | `package_restored` | Acting user | Package name in `new_value`; `detail = NULL` |
| Authorized user restores a track | `track_restored` | Acting user | Track reference in `new_value`; `detail` keys `track`, `package` |
| Authorized user restores a product | `product_restored` | Acting user | Product display name in `new_value`; event-time Product subject in `detail` (`track`, `package`, `product_name`, `product_cpe`) |

The exact field contract, including `comment = NULL`, is owned by
`docs/features/tickets/ticket-audit-log.md` (Event Type Contract and detail
JSONB Schema Contract).

---

## Package Eligibility

Eligibility determines whether a product will receive a security update
for a given CVE. The eligibility computation rules, default value
rationale, and override model are defined in
[Axis 2: Eligibility](#axis-2-eligibility-per-product-only).

### Override Model

Product-level eligibility has an override mechanism:

| Column | Type | Default | Description |
|--------|------|---------|-------------|
| `eligible` | bool | calculated | Effective eligibility |
| `is_eligible_override` | bool | false | An authorized acting user has manually set the eligibility |
| `eligibility_override_by_id` | UUID | null | User who set the current override |
| `eligibility_override_at` | timestamptz | null | When the current override was set |

When `is_eligible_override = false`, the system maintains `eligible`
automatically via CVSS threshold + lifecycle phase calculation. When
`is_eligible_override = true`, automatic recalculation skips the
product.

`eligibility_override_by_id` and `eligibility_override_at` are the **override
provenance**: the user who set the current value of the override and the time
at which they set it. Only `set_product_eligibility()` writes them, in the same
write as `is_eligible_override` (`package-service.md`). Setting an override,
also over an equal automatic value, or changing its value records the acting
user and the transaction's `now()`, which is the `created_at` of that change's
`product_eligibility_changed` event; clearing the override clears both. An
unchanged request, the no-op, keeps them, also when another user sends it.
Both are `NULL` exactly when `is_eligible_override` is false
(`chk_ticket_package_product_eligibility_override_provenance`).

The override provenance is the current state of the override, not its
history: it names the change that set the current value, so that a reader of
the package tree knows whom to ask about the override and whether it was set
before the current inputs of the automatic eligibility, which an override masks
without an event ([Axis 2](#axis-2-eligibility-per-product-only), rule 1).
Earlier overrides of the occurrence remain only in its
`product_eligibility_changed` events. The provenance is never derived from
audit history. No automatic workflow, the atomic CVSS chain included, no
exclusion, restoration, or release, and no user lifecycle or profile
mutation, such as deactivation or a rename, changes it; a response shows the
setter's current profile. Every response that carries `is_eligible_override`
carries the provenance next to it, as `eligibility_override_by` and
`eligibility_override_at`, so that a client that updates its copy of a Product
from any of them never holds an override without its provenance.

No data backfill accompanies these columns. The provenance has no source
outside audit history, so the migration that adds it fails, and leaves the
database at its previous revision, when an occurrence holds an override.

Standalone overrides, record creation, Product-threshold/lifecycle
recalculation, and synchronous manual-zone-exit convergence go through
`package_service`. Product-originated automatic recalculation groups all
matching records by Ticket, locks and processes one Ticket transaction at a
time, and calls `reconcile_ticket_status()` once only when at least one value
changed.

The higher-level `ticket_service` owns each manual-zone exit workflow. While it
retains the Ticket lock, it invokes the package-owned synchronous convergence
boundary and then the `ticket_mutations` gate-reconciliation primitive. This
composition does not make either lower service import `ticket_service` and does
not transfer Product mutation ownership.

The sole ownership exception is the atomic CVSS chain in `ticket_mutations`.
That chain may update system-managed `TicketPackageProduct.eligible` inline for
an associated Ticket so assessment, unified severity, eligibility, audit, and
one final Ticket reconciliation commit or roll back together. It MUST use the
same pure evaluator defined above, MUST NOT import `package_service`, and MUST
NOT set or clear an override or perform any other package mutation.

Clearing an existing override always returns the Product occurrence to
automatic management, recalculates it from current inputs, and clears the
override provenance. The clear is an effective metadata mutation even when the
calculated boolean equals the persisted `eligible` value; its audit event then
truthfully has equal `old_value` and `new_value` and records
`override_action = cleared`. Subsequent automatic workflows may update the
occurrence normally.

---

## Adding Packages to a Ticket

### Centralized Function: `add_package_to_ticket`

All package additions — regardless of the trigger — MUST go through a
single centralized service function. This function is the only place where
SMELT is queried to resolve tracks/Products and package maintainership, and
where the corresponding package-tree and maintainer records are created.

**Signature** (conceptual):

```python
add_package_to_ticket(ticket_id, package_name) -> AddPackageResult
```

**Behavior**:

1. Query SMELT and resolve Products as specified in
   [SMELT Query for Package Resolution](#smelt-query-for-package-resolution):
   external I/O, envelope validation, catalog readiness check, CPE matching,
   unsupported and unclassified codestream filtering, and `workflow_type`
   determination from `codestream.type`.
   If no Product is resolved across the complete response, reject the
   operation without database writes.
2. After successful maintained-package target resolution and before acquiring
   the Ticket lock, query the SMELT maintainership endpoint on every invocation.
   A valid response supplies the globally deduplicated lowercase individual
   email set. Any maintainership-only error supplies an empty set, emits the
   specified PII-free warning, and does not block package-tree mutation. See
   `docs/features/packages/package-maintainership.md`.
3. Delegate to `package_service` under the Ticket lock. Create or find the
   `TicketPackage`, then create missing tracks and Products from the validated
   targets and missing `TicketPackageMaintainer` rows for exact matching
   currently active Users. Package-tree and maintainer audit events are atomic.
   Existing records and associations are never removed or rewritten.
   Association-only mutation neither auto-assigns nor reconciles the Ticket.
4. If at least one new `TicketPackageTrack` with `workflow_type = ibs` was
   created, register one best-effort post-commit invocation of the existing
   generic `run_catch_up("sync_ibs_requests", ticket_id)` mechanism. The
   catch-up uses the complete shared reconciliation for every IBS track now
   belonging to the Ticket. If at least one new track with
   `workflow_type = git` was created, register
   `run_catch_up("detect_git_track_releases", ticket_id)` in the same way.
   These effects run after commit. Creating only the package marker, only
   Products, or only maintainer associations registers none. The daily
   `sync_ibs_requests` and `detect_git_track_releases` fetchers remain the
   permanent recovery owners; package addition introduces no dedicated
   submission discovery or correlation task.
5. Return an `AddPackageResult` containing:
   - `tracks_created`, `tracks_skipped`, `products_created`,
     `products_skipped`: counts of records created vs. skipped.
   - The identities and persisted workflow types of newly created tracks, or
     an equivalent semantic signal sufficient for the workflow owner to know
     whether at least one IBS track and at least one Git track was created. The
     concrete in-memory
     representation is an implementation choice.

For the public endpoint, failures and outcomes have this strict precedence:

1. authentication and `manage_packages`;
2. preliminary Ticket accessibility using the canonical predicate from
   `docs/features/identity/rbac.md`;
3. maintained-package transport, JSON, JSend, HTTP-pairing, and applicable
   structural response validation;
4. Product catalog readiness;
5. package-not-found classification;
6. package-target resolution;
7. best-effort maintainership acquisition;
8. Ticket lock and authoritative locked-current accessibility using persisted
   state only;
9. Ticket operability;
10. the existing package occurrence's direct exclusion marker;
11. package-tree no-op, maintainer-only mutation, or effective package-tree
   mutation.

Accordingly, `PACKAGE_ALREADY_EXCLUDED` is decided only after every blocking
external package-target gate and the best-effort maintainership request. The
request may obtain valid maintainer emails, but the locked exclusion guard
rejects before any package-tree or maintainer association is persisted.
Newly fetched maintainer data cannot satisfy step 8 for the same request because
it is not yet persisted. If preliminary access succeeds and is lost while
external work runs, a blocking external failure retains its documented error.
If external work succeeds, the locked-current check returns `404
TICKET_NOT_FOUND` with no local write, assignment, audit, reconciliation, or
post-commit registration.

`package_service` handles idempotency (skipping existing records, including
soft-deleted), initial status determination, eligibility logic, and additive
maintainer association internally. A fully no-op package-tree invocation can
still add maintainers while all public creation counts remain zero. See
`docs/features/packages/package-service.md`.

New records are created with `deleted_at = NULL`. A new descendant under a
manually excluded parent is effectively excluded through the hierarchy, and a new
EOL Product is non-actionable without any mutation. See
[Exclusion and Actionability](#exclusion-and-actionability).

When a Product is added beneath an existing track, the track retains its
current affectedness and delivery statuses. The Product therefore inherits
the track's affectedness through the hierarchy. Its eligibility is calculated
independently at creation time, and its Product-level `release_evidence` and
`released_at` start as `NULL`.

**Idempotency**: the function is safe to call multiple times for the
same package. If SMELT adds new tracks or products for a package after
the initial addition, calling the function again will add only the new
records. Existing records (active or soft-deleted) are skipped. The SMELT and
current-catalog validation gates run before this no-op determination, so a
repeat call can still fail with `PACKAGE_NOT_FOUND_IN_SMELT`,
`PACKAGE_TARGETS_UNRESOLVED`, `PRODUCT_CATALOG_NOT_READY`, or
`SMELT_UNAVAILABLE`.

### Triggers

The following scenarios invoke `add_package_to_ticket`:

1. **Automatic (post-ingest CVE package resolution)**: successful CVE
   ingestion may produce the pure package-candidate handoff defined in
   `docs/features/tickets/cve-service.md` (PostIngestTasks). Candidates include
   NVD-selected CPEs, affected-entry CPEs, vendor/product pairs, and source-
   supplied package names; none is proof of an exact SUSE package. The owning
   `package-service.md` workflow validates and resolves every candidate before
   package mutation, then invokes `add_package_to_ticket` in deterministic order
   with active-Ticket-only and excluded-package-guard semantics. Each package
   has an independent transaction; successful earlier packages survive later
   failures. The `resolve_ticket_packages` task is a best-effort non-fetcher
   sub-operation with no task result, `FetcherRun`, progress state, or automatic
   task retry.
2. **Manual**: an authorized user adds a package by name through
   [Add Package to Ticket](#add-package-to-ticket). `add_package_to_ticket` is
   called with the requested name.
3. **Restore from soft-deletion**: restoring a package, track, or
   product clears its `deleted_at` only. New tracks/products that
   appeared on SMELT since the deletion are picked up by subsequent
   calls to `add_package_to_ticket` (for example the post-ingest CVE package
   workflow or Product catalog backfill) — no explicit call is needed at restore
   time.
4. **Product catalog backfill**: after a successful SMELT Product catalog
   sync makes at least one Product newly current, a system workflow calls
   `add_package_to_ticket` for each active-Ticket package whose package marker
   is not soft-deleted. Lifecycle actionability does not filter this recovery
   scan because a currently EOL Product can later become actionable without a
   new catalog association. See `product-catalog.md` (Product Catalog
   Backfill).
5. **Ticket convergence**: after a manual-zone exit (including one that
   evaluates immediately to `Resolved`) or an ordinary `Resolved` regression,
   the Ticket convergence workflow calls `add_package_to_ticket` once for
   every persisted `TicketPackage.package_name`, including package markers that
   are soft-deleted. Existing exclusion markers are preserved; missing tracks
   and Products are created but no record is restored. The complete package
   convergence contract is defined in
   [Ticket Convergence](#ticket-convergence).

### Package Management Constraints

An authorized user manages packages at the **package level only**:

- The user can **add** packages to a ticket.
- The user can **soft-delete** entire packages, individual tracks, or
  individual Products from a ticket (see
  [Exclusion and Actionability](#exclusion-and-actionability)).
- The user **cannot** add individual tracks or products — these are
  determined exclusively by SMELT when a package is added via
  `add_package_to_ticket`, or supplied by the example dataset loader in its
  place (`docs/features/platform/example-dataset.md`).
- The user **can** change the affectedness status of individual tracks
  ([Change Track Status](#change-track-status)) and override the eligibility
  of individual products
  ([Override Product Eligibility](#override-product-eligibility)).

### Removing a Package from a Ticket

When an authorized user removes a package from a ticket, Sentinel performs a
**soft-deletion** (see
[Exclusion and Actionability](#exclusion-and-actionability)): `deleted_at`
is set on the `TicketPackage` record only. Child `TicketPackageTrack`
and `TicketPackageProduct` records are not modified — they become
effectively excluded via the hierarchy.

### SMELT Query for Package Resolution

When `add_package_to_ticket` resolves a package, it calls the SMELT v2
maintained-package endpoint:

```
experimental/v2/maintained/{url_encode(name)}?include_reactive_ltss=true
```

The package name is URL-encoded before interpolation into the path segment.
This package-scoped operation is distinct from the paginated
`experimental/v2/maintained/` sweep operation. The response is a single
non-paginated JSend envelope.

**Envelope and error handling**:

- A successful response has HTTP status 200 and body
  `{"status": "success", "data": [...]}` where `data` is a non-empty array
  of codestream entries.
- A successful response with an empty `data` array (`{"status": "success",
  "data": []}`) is treated as package-not-found. This covers packages known
  to SMELT but currently maintained in zero codestreams, including a
  link-only IBS package (one whose only file is a `_link` to another
  package of the same project, such as the kernel flavor `kernel-default`,
  which returned an empty `data` array on 2026-12-09): SMELT attributes its
  binaries and Products to the source package that holds its sources
  (`kernel-source`) and does not resolve the alias at query time. A
  link-only name that SMELT does not know at all returns the HTTP 404
  response below.
- A package-not-found response arrives with HTTP status 404 and body
  `{"status": "error", "data": "Package X not found"}`.
- Both package-not-found cases map to `PackageNotFoundInSmeltError`.
- A connection failure, timeout, proxy error, or remote-protocol error after
  the shared transport retries are exhausted maps to `SmeltUnavailableError`.
  No HTTP response exists to inspect in these cases.
- Sentinel parses the body of an HTTP 200 or 404 response as JSON and checks
  the JSend `status` field before applying the catch-all rule below. A 404
  with a valid `status: "error"` body is a package-not-found, not an
  availability failure. The body of any other HTTP status is not read: the
  status alone maps it to `SmeltUnavailableError`.
- Sentinel recognizes only the JSend `status` values `success` and `error` in
  this endpoint's responses. Any other value — including JSend `fail`, which
  this experimental endpoint does not document a use for — is unrecognized.
- Any non-200 response other than the valid 404 package-not-found response,
  any body that cannot be parsed as JSON, any unrecognized `status` field, or
  any entry-validation failure maps to `SmeltUnavailableError`.
- Live verification confirmed that the package-name path segment is
  case-sensitive: canonical `kernel-source` returned results, while case
  variants returned the error envelope. Sentinel does not normalize
  package-name case before constructing the request.

**Entry validation**:

- The `include_reactive_ltss=true` parameter MUST always be included to
  ensure Products in Reactive LTSS are returned.
- Each entry in `data` must have a `codestream` object with a non-empty
  string `name` that fits the persisted track-reference column length and a
  non-null string `type`, the codestream maintenance process. Codestream names
  must be unique across the grouped response.
- `codestream.type` must be one of the declared SMELT `MaintenanceProcessType`
  values `SLFO`, `SLFO_IBS`, `IBS`, or `UNKNOWN`. A missing, null,
  non-string, or undeclared value, or a repeated codestream name, rejects the
  complete response and raises `SmeltUnavailableError`.
- A supported `SLFO` or `IBS` entry must have a non-empty `targets` array.
  Each target must have `product.cpe` as a non-empty string. An invalid
  supported entry or target rejects the complete response and raises
  `SmeltUnavailableError`; targets are never individually skipped for
  structural validation failures.
- Under External String Admissibility (`docs/conventions.md`), a
  `codestream.name` of any entry or a supported target's `product.cpe` that
  contains U+0000 is invalid and rejects the complete response with
  `SmeltUnavailableError`.
- `SLFO_IBS` is a known but unsupported maintenance process. Sentinel skips
  the complete codestream without validating or consuming its targets and
  emits one WARNING-level
  `package_codestream_maintenance_process_unsupported` event containing
  `package_name`, `codestream`, and `maintenance_process_type` (the
  `codestream.type` value). Processing continues with supported codestreams.
- `UNKNOWN` is a declared value with which SMELT reports that it could not
  classify the codestream. It is an upstream data condition, not a contract
  violation. Sentinel skips the complete codestream without validating or
  consuming its targets and emits one WARNING-level
  `package_codestream_maintenance_process_unknown` event containing
  `package_name` and `codestream`. Processing continues with supported
  codestreams. A later package resolution, after SMELT classifies the
  codestream, adds the missing track through the normal idempotent path; no
  dedicated retry is scheduled (see
  [Accepted package-tree discovery gap](#accepted-package-tree-discovery-gap)).
- `product.friendly_name` is used only for logging and warning messages.
  If absent or empty, the `product.cpe` value is used as a fallback in
  log messages. A missing `friendly_name` does not reject the response.

**Consumed fields** (minimal integration):

| Field | Purpose |
|-------|---------|
| `data[].codestream.name` | Track reference (`TicketPackageTrack.reference`). For an IBS codestream, the origin codestream that holds the package: a package that later codestreams inherit through a project link is reported in the codestream it is inherited from, which is the codestream its IBS maintenance requests name |
| `data[].codestream.type` | Authoritative track workflow: `SLFO` → `git`, `IBS` → `ibs`; `SLFO_IBS` (unsupported) and `UNKNOWN` (unclassified) entries are skipped |
| `data[].targets[].product.cpe` | Product match key against `Product.cpe` in the current catalog snapshot |
| `data[].targets[].product.friendly_name` | Logging and warning messages |

All other response fields (`codestream.url`, `product.id`,
`product.support_status`, `product_definition`, `binary_packages`,
`repository`, `support_status`) are not consumed by package resolution. Git
track release detection reads `codestream.url` with its own request
(`git-track-release-detection.md`, External Contract).

**Single authoritative representation**:

The v2 endpoint aggregates results from both IBS channel records and
Git/SLFO compose records. Selecting one authoritative representation for
each Product, including excluding channel records that only mirror a
Product delivered through compose, is SMELT's responsibility. Sentinel
applies no channel/compose deduplication and does not consume
Product-definition provenance; every validated supported record is processed
as returned.

**Processing**:

1. Retrieve the response. If transport fails after shared retries, or the
   response does not have a valid JSON/JSend envelope, expected HTTP/status
   pairing, and applicable structural shape, raise `SmeltUnavailableError`.
   For a non-empty successful response, this includes validating every
   codestream identity and maintenance-process value, skipping `SLFO_IBS`
   and `UNKNOWN` entries as specified above, and validating all targets of
   supported codestreams. No local Product lookup occurs yet.
2. Require a ready Product catalog as defined in `product-catalog.md`. If no
   complete Product snapshot has committed, raise
   `ProductCatalogNotReadyError` before interpreting the response content.
   Readiness failure takes precedence over both package-not-found and
   targets-unresolved outcomes.
3. If HTTP status is 404 with a valid `status = "error"` envelope, or status
   is 200 with `status = "success"` and an empty `data` array, raise
   `PackageNotFoundInSmeltError`. Every other combination of HTTP status and
   JSend `status` — including HTTP 200 with `status = "error"` — has already
   raised `SmeltUnavailableError` in step 1, before the readiness check.
4. Map each structurally validated supported codestream to one `workflow_type`:
   `SLFO` maps to `git`
   and `IBS` maps to `ibs`.
5. Collect all `(codestream.name, workflow_type, product.cpe)` records from
   supported entries.
6. For each record:
   a. Look up the Product by exact `Product.cpe` match among the Products of
      the current catalog snapshot (those whose `catalog_last_seen_at` equals
      the applied snapshot timestamp defined in `product-catalog.md`, Product
      Sync). A retained historical Product does not match.
      If no current Product matches, ignore this triple and continue.
   b. Create or find a `TicketPackageTrack` with `reference =
      codestream.name` and the determined `workflow_type` (if one does not
      already exist for this package + reference combination, including
      soft-deleted).
   c. Create a `TicketPackageProduct` linking the track to the matched
      Product (if one does not already exist).
7. If no Product was resolved across the entire response, including when all
   returned codestreams were skipped as unsupported or unclassified, fail with
   `PackageTargetsUnresolvedError`; no package-tree record is created.

When at least one Product CPE has no current Product match in an otherwise
successful resolution, log a WARNING-level `package_target_resolution_partial`
event with the package name and unmatched CPEs. This accepted partial result does not
change the API response shape.

For a package tree that is created partially, a newly introduced Product may
be omitted until the Product catalog sync makes the corresponding Product
current and invokes Product catalog backfill. A zero-resolution failure creates no
`TicketPackage` and therefore cannot be discovered by backfill; recovery
requires a later manual or automatic invocation. A CPE that remains absent
from the current Product catalog snapshot is intentionally ignored on every
invocation.
Sentinel never creates a Product from a CPE string or falls back to
name/version matching.

---

## Ticket Events for Package Changes

Every effective mutation represented in the table below produces its specified
`TicketAuditEvent`. Other factual and operational boundaries use the explicit
no-event contracts in `ticket-audit-log.md`; delivery status, checkpoints,
derived actionability, and Ticket convergence are not missing audit coverage.
The following event types are defined:

| Action | `event_type` | `user_id` | Details recorded |
|--------|-------------|-----------|------------------|
| Authorized user adds or completes package tree | `package_added` | Acting user | `new_value`: package name |
| Package auto-added or completed | `package_added` | `NULL` | `new_value`: package name; exact `comment` is `CVE package resolution`, `Product catalog backfill`, or `Ticket convergence` |
| Active User acquired as package maintainer | `package_maintainer_added` | `NULL` | `new_value`: target username; `detail`: `package` |
| Authorized user soft-deletes package | `package_excluded` | Acting user | `old_value`: package name |
| Authorized user soft-deletes track | `track_excluded` | Acting user | `old_value`: track name; `detail`: `track`, `package` |
| Authorized user soft-deletes product | `product_excluded` | Acting user | `old_value`: event-time Product display name; `detail`: `track`, `package`, `product_name`, `product_cpe` |
| Authorized user restores package | `package_restored` | Acting user | `new_value`: package name |
| Authorized user restores track | `track_restored` | Acting user | `new_value`: track name; `detail`: `track`, `package` |
| Authorized user restores product | `product_restored` | Acting user | `new_value`: event-time Product display name; `detail`: `track`, `package`, `product_name`, `product_cpe` |
| User-attributed or system change to track status | `track_status_changed` | Acting user for user-attributed changes; `NULL` for automatic release detection | `old_value`/`new_value`: old and new status; `detail`: `track`, `package` |
| Authorized user overrides or resets Product eligibility | `product_eligibility_changed` | Acting user | `old_value`/`new_value`: old and new eligibility; `detail`: `track`, `package`, `product_name`, `product_cpe`, `reason = va_override`, `override_action` |
| Ticket created | `ticket_created` | `NULL` for automatic creation; creating user for manual creation | `comment`: `Ticket created manually` or `CVE ingested from {source}` |
| Product release detected | `product_released` | `NULL` | `new_value`: UTC `released_at`, or `NULL` for `product_ga`, `codestream_ga`, `shipped_build`, and `shipped_changelog`; `detail`: `track`, `package`, `product_name`, `product_cpe`, `evidence`, and one of `advisory_id`, `release_request_number`, `ga_project`, or `repository` |
| Product eligibility recalculated | `product_eligibility_changed` | `NULL` | `old_value`/`new_value`: old and new eligibility; `detail`: `track`, `package`, `product_name`, `product_cpe`, `reason` |

- `user_id = NULL` indicates an automatic system action. For
  `package_added`, this distinguishes manual additions (acting user) from
  automatic ones. Manual additions use `comment = NULL`; automatic additions
  use only the three exact values listed in the table.
- Exactly one `package_added` event is created when an invocation creates at
  least one package, track, or Product record. A completely no-op invocation
  creates no `package_added` event. Product catalog backfill uses the fixed
  comment `Product catalog backfill`.
- Exactly one `package_maintainer_added` event is created per new association,
  including on a package-tree no-op. Multiple events from one invocation are
  emitted in ascending `User.id` order. These events are system-attributed and
  do not trigger Ticket reconciliation. Existing, unmatched, or inactive-user
  outcomes create no event.
- All events include an implicit `created_at` timestamp.
- Automatic recalculation creates one event only for each Product occurrence
  whose persisted boolean changes. The CVSS chain and synchronous manual-zone exit
  order multiple events by `TicketPackageProduct.id` ascending. CVSS assessment
  and default-version propagation use `reason = cvss`; manual-zone exit uses
  `reason = reactivation`. Override-skipped and unchanged automatic occurrences
  create no event.
- The "Details recorded" column lists the values stored in the event's
  `old_value`, `new_value`, `comment`, and structured `detail` fields. See
  `docs/features/tickets/ticket-audit-log.md` for the exact field mapping
  and `docs/data-model.md` for the schema.

---

## Release Tracking

Sentinel monitors two **independent** levels of release for each
affected package:

1. **Track level**: the fix has been added to the track's IBS project
   (e.g., `SUSE:SLE-15-SP6:Update`) or Git codestream (e.g., `SUSE:SLFO:1.2`).
   See `docs/features/packages/ibs-track-release-detection.md` for the
   full detection mechanism of IBS tracks (per-track expanded-source
   checkpoint, IBS diff analysis, current-state fallback, and concurrency
   rules), and `docs/features/packages/git-track-release-detection.md` for Git
   tracks.
2. **Product level**: the fix has been published to the product's update
   repository (e.g., the SLES 15 SP6 update repository consumed by
   `zypper`), or the product's GA shipped it. See
   `docs/features/packages/ibs-product-release-detection.md` for the
   full detection mechanism (deterministic repository traversal, validated
   updateinfo advisories, exact source-package matching, and track release,
   Product GA, and codestream GA evidence), and
   `docs/features/packages/git-product-release-detection.md` for the Products
   of Git tracks (advisories, shipped builds, and the changelogs of the
   builds of the published Product repositories).

The two levels are detected through different mechanisms and update
different data:

- The track level updates `TicketPackageTrack.status` to `FIXED`
  (automatic) when track release detection finds qualifying canonical evidence
  for the Ticket CVE in the codestream's expanded source diff, or in the
  package changelog of a Git codestream.
- The track level updates `TicketPackageTrack.delivery_status` to
  `RELEASED` when IBS submission tracking or Git track release detection
  proves the release to that codestream (see
  [Axis 3](#axis-3-delivery-and-release-observation)).
- The product level sets `TicketPackageProduct.release_evidence`, and
  `released_at` when the evidence has a time, when the fix reaches that
  specific product.

The track-level automatic transition applies only when the current
status is `AFFECTED` or `ANALYSIS` (see Automatic Transitions above).
The product-level release evidence is set regardless of affectedness
status — it records a factual observation of upstream evidence about the
product, never the persisted track status.

---

## Ticket Lifecycle Integration

Track status and ordinary Product eligibility changes go through
`package_service`, which reconciles Ticket status after each completed
gate-relevant mutation. The atomic CVSS-chain exception described in
[Override Model](#override-model) applies all of its automatic Product changes
before at most one final reconciliation. See `docs/features/tickets/tickets.md`
(Ticket Lifecycle) for the authoritative gate conditions and status transition
rules, and `docs/features/packages/package-service.md` for the ordinary module
contract, including:

- **Analysis → Analyzed**: requires at least one manually included track, all
  actionable tracks decided, severity set, and, for a Ticket with a CVE, at
  least one canonical SUSE assessment in any accepted CVSS version
- **Analyzed → Resolved**: requires every actionable track to be
  resolution-complete — either (a) `NOT_AFFECTED`/`WONT_FIX`, (b) `FIXED`
  with all actionable eligible Products released for a CVE-associated Ticket,
  or `FIXED` without release evidence for a CVE-less Ticket, or (c) `AFFECTED`
  with no actionable eligible Products remaining
- Reverse transitions when gate conditions are no longer met

---

## Workflow-Agnostic vs Workflow-Specific

The following concerns are identical regardless of `workflow_type`:

- `PackageStatus` enum and all valid transitions
- `DeliveryStatus` enum (the delivery concept exists for both workflows)
- Final-status protection (automatic `FIXED` requests against
  `NOT_AFFECTED`, `FIXED`, or `WONT_FIX` are protected no-ops)
- `package_service` module — operates on `TicketPackageTrack` and
  `TicketPackageProduct`
- Ticket status gates (Analysis → Analyzed → Resolved)
- Product eligibility (CVSS threshold, Reactive Support phase)
- Soft-deletion and restore
- Package tree shape — [List Ticket Packages](#list-ticket-packages) returns
  packages → tracks → products for both workflows; each track's
  `workflow_type` identifies its workflow, whose release observation differs
  (see below)
- Maintainership acquisition - one additive user association per
  `TicketPackage` occurrence, package-wide across all its tracks. The same
  SMELT endpoint serves IBS and Git/SLFO packages without a codestream join
- Maintainer workbench classification - both workflows use the same persisted
  affectedness, eligibility, actionability, and delivery presentation gate

The following concerns are workflow-specific (service layer only):

| Concern | IBS (`ibs`) | Git (`git`) |
|---------|-------------|-------------|
| Track + product resolution | SMELT v2 `maintained` (same endpoint) | SMELT v2 `maintained` (same endpoint) |
| Release detection (track) | IBS expanded source-state diff with a per-track checkpoint | Package changelog at the commit of the codestream branch |
| Release detection (product) | updateinfo.xml advisories, track releases, Product pool builds, and GA projects | Advisories, shipped builds, and build changelogs of the published Product repositories |
| Real-time events | IBS RabbitMQ | Pull request events of `src.suse.de` on the same bus, for pull requests, delivery, and track release; Product release has none |
| Submission tracking | SRs and RRs, IBS submission tracking | Package and codestream pull requests, in the same detector as track release |

On a Ticket with a CVE, a `FIXED` Git track satisfies clause (b) of the
Resolved gate (`docs/features/tickets/tickets.md`, Gate: Analyzed → Resolved)
once Git Product release detection has recorded evidence for each of its
actionable eligible Products. A Product without such evidence
(`git-product-release-detection.md`, Accepted Limitations) leaves `AEP(t)`
only through exclusion, an `eligible = false` override, automatic
ineligibility, or EOL, or the track becomes `NOT_AFFECTED` or `WONT_FIX`. On a
CVE-less Ticket, `FIXED` is resolution-complete without release evidence.

Maintainership is not represented as workflow-specific because it is
package-wide within a `TicketPackage`; its discovery and identity rules are in
`docs/features/packages/package-maintainership.md`.

The workbench reads only the persisted facts of both workflows
(`docs/features/packages/maintainer.md`, Ticket Status and Workflow
Boundaries).

## Workflow Applicability and Convergence

This section owns the shared boundary used by the package consumers of both
workflows. Consumer specifications define their own source-specific algorithms
and refer to this section for scope, acceleration, and recovery semantics. A
rule that names only one workflow applies only to that workflow.

### Strict workflow applicability

The persisted `TicketPackageTrack.workflow_type` is the sole workflow
discriminator after track creation. Every IBS REST source operation, source
checksum or diff operation, SR/RR operation, and mutation driven by an IBS
RabbitMQ event MUST operate only on tracks with `workflow_type = ibs`. A Git
track's `reference` MUST NOT be interpreted as an IBS project and a Git track
MUST NOT receive an IBS checksum, SR/RR correlation, mutation driven by an IBS
event, or IBS release mutation. Conversely, Git track release detection,
including its pull request events on the same RabbitMQ bus, MUST operate only
on tracks with `workflow_type = git`.

Product-level processing is scoped to a `TicketPackageProduct` occurrence
through its parent `TicketPackageTrack.workflow_type`. A catalog Product may
occur below both IBS and Git tracks; IBS release evidence updates only the
occurrences below IBS tracks, and Git Product release detection only those
below Git tracks. No workflow discriminator is added to the global `Product`
catalog.

Maintainership acquisition is package-occurrence data and is independent of
track workflow. Every successful package-target resolution queries SMELT
maintainership for both IBS and Git/SLFO results. It creates additive
`TicketPackageMaintainer` rows applying to every track under that occurrence;
it never sends a Git track to IBS and never interprets either endpoint's
codestream namespace as the other.

External release and delivery monitoring, by polling or by events, considers
active Tickets only (`New`, `Analysis`, `Analyzed`). `Resolved`, `Ignored`, and
`Duplicated` Tickets do not contribute monitored tracks or Product occurrences.
Within an active Ticket, manual exclusion, eligibility, lifecycle
actionability, and EOL do not narrow factual release or delivery observation. A
consumer may omit records that are already in a conclusive state of every
dimension that it reconciles, such as `release_evidence IS NOT NULL`, or track
affectedness statuses that automatic release detection cannot change. A
consumer that reconciles both delivery and affectedness therefore omits a track
only when both are conclusive.

### Acceleration and permanent recovery ownership

Package addition and RabbitMQ reduce latency; they are not durable recovery
mechanisms. The permanent ownership boundary is:

| Concern | Acceleration | Permanent recovery owner | Applicable records |
|---------|--------------|--------------------------|--------------------|
| Package tree | Explicit package addition; Product catalog backfill when a Product becomes newly current | Re-resolution by Ticket convergence; no periodic per-package SMELT scan | Every persisted package marker on the converging Ticket, including soft-deleted markers |
| Maintainership | Every successful package-target resolution, including a package-tree no-op | A later invocation of the same idempotent package-resolution operation; no periodic owner | Every TicketPackage occurrence, package-wide across IBS and Git/SLFO tracks |
| SR/RR discovery and correlation | New-IBS-track generic per-Ticket catch-up; IBS RabbitMQ request events | Complete daily `sync_ibs_requests` reconciliation | IBS tracks of active Tickets |
| Track release observation | IBS RabbitMQ `package.commit` | `detect_ibs_track_releases` | IBS tracks of active Tickets |
| Product release observation | None | `detect_ibs_product_releases` | Product occurrences below IBS tracks of active Tickets |
| Git pull requests, delivery, and track release | New-Git-track generic per-Ticket catch-up; RabbitMQ pull request events of `src.suse.de` | `detect_git_track_releases` | Git tracks of active Tickets |
| Git Product release observation | None | `detect_git_product_releases` | Product occurrences below Git tracks of active Tickets |

The first normal run after a feature is first enabled or re-enabled uses the
same owning fetcher's algorithm; enabling a fetcher has no separate hook. Each
owner MUST define first-run and long-gap behavior that converges current state
for its active scope. State-based owners that already scan unresolved current
records need no distinct first-run branch. Incremental windows, checksums, and
cursors are optimizations and MUST NOT be presented as full recovery when they
cannot rediscover skipped current state.

### Ticket Convergence

When a Ticket leaves the `Ignored` or `Duplicated` manual zone, convergence has
one synchronous PostgreSQL phase. Every successful manual-zone exit, including
one whose immediate result is `Resolved`, and every ordinary `Resolved`
regression then has two post-commit package-domain phases:

1. For a manual-zone exit, before the relevant final Ticket gate result,
   recalculate every existing
   system-managed `TicketPackageProduct` from the current persisted assessment
   set, current `default_cvss_version`, current Product threshold and lifecycle
   dates, and current override marker. Use one UTC `evaluation_date`, include
   directly or effectively excluded and EOL occurrences, skip overrides, and
   order changed-Product events by `TicketPackageProduct.id` with
   `reason = reactivation`. This phase never recalculates or writes
   `CVE.severity`, never acquires a CVE lock after the Ticket lock, performs no
   network, Redis, or Celery I/O, and participates in the manual-zone-exit
   `ticket_service` caller-owned transaction. That lifecycle owner performs at
   most one final Ticket reconciliation after all changes.
2. After that transaction commits, re-resolve every persisted package name
   through the normal SMELT package
   resolution, maintainership acquisition, and idempotent package mutation
   path. This includes soft-deleted package markers. Existing records and
   exclusion markers are preserved; only missing tracks, Product occurrences,
   and maintainer associations are created. Each package is an independent
   unit so one failure does not roll back successful siblings.
3. After every package has been attempted and successful package units have
   committed, attempt dispatch of **every** registered per-Ticket catch-up
   against the resulting tree, including IBS request, IBS track-release, IBS
   Product-release, Git track-release, Git Product-release, and lifecycle
   evaluation. A package-specific resolution failure or an earlier catch-up
   dispatch failure does not prevent later dispatch attempts.

No special synchronous eligibility pass precedes a `Resolved` regression:
ordinary local CVSS, default-version, threshold, and lifecycle workflows already
maintain eligibility in that gate-zone state. New Product occurrences created
in phase 2 calculate eligibility immediately
through the same canonical evaluator. The later lifecycle catch-up is a safety
net for current-state mismatches, not the mechanism that first establishes
eligibility for a final manual-zone-exit gate result.

The workflow recovers current authoritative facts needed to represent the
active Ticket; it does not reproduce every external transition that occurred
while the Ticket was inactive. For example, an already-published valid
advisory or track release records its original time, and an SR/RR catch-up
recovers current authoritative request actions and resulting delivery status
rather than every intermediate request state.

The ordering above is a behavioral contract. The root Ticket convergence
wrapper retries its complete workflow three times with 5, 10, and 20 second
backoff when an escaping failure defined in `package-service.md`
(`run_ticket_convergence()` workflow) makes the wrapper fail: enumeration, a
package unit's transaction-completion or other non-package-specific failure, a
non-operational per-package drain exception, or accumulated catch-up
publication failures. Each retry starts again at
package enumeration; successful package units and previously published
catch-ups may repeat safely. After the final attempt, the wrapper logs terminal
failure and requires a complete operator rerun through
`POST /api/v1/tickets/{ticket_id}/rerun-reactivation`.

Package-specific failures are logged and isolated rather than raised to the
wrapper. Catch-up dispatch failures are accumulated while all registered
dispatches are attempted, then surfaced together to the wrapper. Once
published, each catch-up owns its existing independent retry and terminal
failure behavior; its later failure cannot roll back or fail the completed root
wrapper. Structured logs distinguish completed, package-partial, retrying,
terminal-wrapper, and individual-catch-up-terminal outcomes using `ticket_id`,
phase or fetcher, item identity when applicable, sanitized cause, and the
current Celery task ID.

Concurrent automatic workflows and operator reruns are accepted. They may
duplicate package requests and catch-ups but converge through current
PostgreSQL state, Ticket-root locking, and existing uniqueness/idempotency
contracts. There is no exact deduplication, coalescing, Redis guard, durable
progress or resume position, `FetcherRun`, periodic full-tree SMELT scan, or
workflow-specific audit event. The generic single-fetcher trigger is not an
equivalent recovery operation because it omits package enumeration and the
ordered complete catch-up roster.

Initial publication of the root convergence task is a separate step from
executing the `run_ticket_convergence()` workflow. A publication call that
returns without raising means only that the submission call completed; it does
not assert that a worker started or that the workflow completed. An unconfirmed
broker acknowledgement may still have delivered the task, so duplicate workflow
execution is possible and remains safe because package resolution and every
catch-up are idempotent.

Initial publication by an automatically registered effect treats only the
broker operational error as best-effort. That error is logged after the
triggering mutation commits and does not replace that mutation's normal success
response with an infrastructure error. Other publication exceptions propagate
through the automatic owner's failure boundary without reclassifying committed
state. The explicit operator rerun remains the recovery path. Its own broker
operational error returns `503 CELERY_UNAVAILABLE` because dispatch is the
requested operation and no domain mutation precedes it.

### Checkpoint safety

A checksum, cursor, temporal boundary, or message acknowledgment may prevent
future processing only after every required local outcome for that unit has
completed or an independent permanent recovery owner can still discover the
missing outcome. Otherwise the checkpoint remains at the last completely
processed unit and the next run repeats idempotent work.

IBS track release state is per `TicketPackageTrack`. A new expanded `srcmd5`
becomes that track's checkpoint only in the same transaction that completes any
required affectedness mutation, service-owned audit event, and Ticket
reconciliation. A no-match or final-status outcome may advance the checkpoint
after successful examination. A failed sibling track retains its own previous
checkpoint. Periodic polling, catch-up, RabbitMQ processing, and retries must
serialize or conditionally update the expected predecessor so an older worker
cannot regress a newer checkpoint. The detailed algorithm and unavailable-
history fallback are in `ibs-track-release-detection.md`.

### Accepted package-tree discovery gap

Sentinel deliberately performs no periodic SMELT request for every package of
every active Ticket. This also means maintainership acquisition after a failed
request, a new User, or a new upstream assignment waits for another normal
package-resolution trigger. Product catalog backfill re-resolves existing active
package trees only when a Product becomes newly current. Consequently, a new
SMELT track composed entirely of Products already present in the catalog can
remain absent from a continuously active Ticket until another package
resolution trigger occurs, such as Ticket convergence, explicit addition, or
another owning workflow. This is a known and accepted load-versus-freshness
trade-off; no generic backfill framework, failed-resolution registry, or
periodic full-tree reconciler is introduced.

---

## External Data Sources

- **SMELT product sync** (periodic): see
  `docs/features/packages/product-catalog.md` (SMELT Integration)
- **SMELT package query** (on-demand): see
  [SMELT Query for Package Resolution](#smelt-query-for-package-resolution)
  above
- **SMELT maintainership query** (on-demand): see
  `docs/features/packages/package-maintainership.md`
- **SMELT maintained package name sync** (periodic): see
  `docs/features/packages/maintained-package-names.md`
- **AIMAAS lifecycle and threshold sync** (periodic): see
  `docs/features/packages/product-catalog.md` (AIMAAS Integration)

---

## API Endpoints

Every `{ticket_id}` path and every response field that identifies the parent
Ticket follows `docs/api-spec.md` (Ticket Identifier Resolution) and uses only
canonical `SNTL-{n}`. UUIDs for `TicketPackage`, `TicketPackageTrack`, and
`TicketPackageProduct` occurrences remain public nested-resource locators.

Every mutation endpoint below whose path contains package, track, or Product
occurrence identifiers treats the complete path as one semantic locator. The
package must belong to `{ticket_id}`, the track must belong to that package, and
the Product occurrence must belong to that track. An assignment-capable
user-attributed package mutation first stabilizes the acting User, then the
package service locks the declared Ticket; system and non-assignment paths begin
with the Ticket lock. It evaluates canonical locked-current accessibility for a
consumer caller and then revalidates the complete chain under that lock.
Operability, nested ownership, state guards, no-op decisions, writes,
assignment, audit, reconciliation, and post-commit registration all follow
accessibility. A
missing or inaccessible Ticket returns `404 TICKET_NOT_FOUND`; a missing ID
or any ownership mismatch at any level returns the endpoint's existing `404
RESOURCE_NOT_FOUND`; no endpoint reveals that a supplied child exists under a
different path. API handlers pass the identifiers to the service and perform no
business ORM lookup.

Internal system package operations do not apply HTTP caller scope. Their
existing Ticket-status selection and locked mutation contracts continue
unchanged. An authorized consumer mutation may itself remove the actor's last
visibility path, such as excluding the final qualifying maintained package. It
uses locked pre-mutation accessibility, returns the ordinary success response,
and affects only later requests' visibility.

### Add Package to Ticket

```
POST /api/v1/tickets/{ticket_id}/packages
```

Add a source package to a ticket. Sentinel queries SMELT to resolve all
maintained tracks and Products and to acquire package-wide maintainership,
creates package-tree and additive maintainer records via `package_service`,
and registers the documented post-commit generic catch-ups: `sync_ibs_requests`
when at least one new IBS track is created, and `detect_git_track_releases` when
at least one new Git track is created.
See [Adding Packages to a Ticket](#adding-packages-to-a-ticket) for the full
behavior.

**Request body**:

```json
{
  "package_name": "openssl-3"
}
```

| Field | Type | Required | Constraints | Description |
|-------|------|----------|-------------|-------------|
| `package_name` | string | Yes | Max 255 chars. Pattern: `^[a-zA-Z0-9][a-zA-Z0-9._+\-]{0,254}$` (min 1 char). Starts with an ASCII letter or digit; only alphanumeric, dots, underscores, hyphens, and plus signs allowed. | Source package name |

The pattern follows the character rule of the Open Build Service package
names: the first character is a letter or a digit, and no rule applies to the
last one. Sentinel bounds the length at 255. Some maintained source package
names end with a plus sign, such as `libxml++` (`docs/data-sources.md`,
SMELT).

The `package_name` value is URL-encoded before interpolation in the SMELT
package-scoped path
(`experimental/v2/maintained/{url_encode(name)}?include_reactive_ltss=true`).
This prevents injection of URL control characters regardless of validation.

The name is resolved exactly, with its letter case. A caller finds the exact
name of a maintained source package from part of it, without regard to case,
through Search Maintained Packages, `GET /api/v1/maintained-packages`
(`docs/features/packages/maintained-package-names.md`). That search reads a
local snapshot and decides nothing: this endpoint still resolves every name in
SMELT, and its outcomes do not depend on the snapshot.

**Response** (201 Created):

```json
{
  "data": {
    "package_name": "openssl-3",
    "tracks_created": 3,
    "tracks_skipped": 0,
    "products_created": 7,
    "products_skipped": 0
  }
}
```

The response reports how many records were created vs. skipped (already
existed). This supports idempotent re-calls — if the package was already
added, all counts will be zero in the `created` fields.

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 409 | `PACKAGE_ALREADY_EXCLUDED` | Package exists on this ticket but is soft-deleted — use the restore endpoint |
| 422 | `PACKAGE_NOT_FOUND_IN_SMELT` | SMELT returned no results for the given package name |
| 422 | `PACKAGE_TARGETS_UNRESOLVED` | SMELT returned tracks, but no target of a supported codestream resolved to a Product in Sentinel's current catalog snapshot, including when every codestream was skipped as unsupported or unclassified |
| 503 | `PRODUCT_CATALOG_NOT_READY` | No complete SMELT Product catalog snapshot has committed yet |
| 503 | `SMELT_UNAVAILABLE` | SMELT did not produce a valid successful response |

These rows are not ordered by HTTP status. The endpoint applies the strict
sequence in [Adding Packages to a Ticket](#adding-packages-to-a-ticket).

**Idempotency**: safe to call multiple times for the same **active**
package. If the package is already fully resolved, the response will
report zero created records. If the package is soft-deleted, the endpoint
returns 409 `PACKAGE_ALREADY_EXCLUDED` — the acting user must use the restore
endpoint to re-include it. The request still performs SMELT and current-catalog
validation and then the best-effort maintainership request before determining
locked package state, so documented blocking SMELT/catalog errors may be
returned on a repeat call. For an included package, missing maintainers may be
added while the public creation counts remain zero. For a directly excluded
package, the subsequent guard returns `PACKAGE_ALREADY_EXCLUDED` before any
fetched maintainer association or other database mutation is persisted.

---

### Soft-Delete Package from Ticket

```
POST /api/v1/tickets/{ticket_id}/packages/{package_id}/exclude
```

Soft-delete a package from the Ticket. Sets `deleted_at` on the package record
only; tracks and Products are not modified but become effectively excluded
through the hierarchy. Creates a single `TicketAuditEvent`.
See [Exclusion and Actionability](#exclusion-and-actionability) for the full
behavior.

After the soft-delete, the system reconciles ticket status via
`package_service`. This is necessary because excluding the package changes the
set of participating records considered by Ticket gates (Resolved gate and
Analyzed gate).

**Response** (200 OK):

```json
{
  "data": {
    "package_name": "openssl-3",
    "actionable": false,
    "non_actionable_reason": "package_excluded"
  }
}
```

The response is projected from locked-current state after the exclusion;
actionability uses the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)).
It contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `package_name` | string | Package name |
| `actionable` | boolean | Derived package actionability |
| `non_actionable_reason` | string \| null | First applicable package reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package not found on this ticket |
| 409 | `PACKAGE_ALREADY_EXCLUDED` | Package is already soft-deleted |

---

### Restore Package

```
POST /api/v1/tickets/{ticket_id}/packages/{package_id}/restore
```

Restore a directly excluded package. Clears `deleted_at` on the package
record only; child records are not modified. The package may remain
non-actionable because every track is excluded or has no actionable Product.
Creates a single `TicketAuditEvent`. See
[Exclusion and Actionability — Restore](#restore).

**Response** (200 OK):

```json
{
  "data": {
    "package_name": "openssl-3",
    "actionable": true,
    "non_actionable_reason": null
  }
}
```

If every track remains non-actionable after the restore, the same successful
response instead returns `actionable = false` and
`non_actionable_reason = "no_actionable_tracks"`.

The response is projected from locked-current state after the restore;
actionability uses the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)).
It contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `package_name` | string | Package name |
| `actionable` | boolean | Derived package actionability |
| `non_actionable_reason` | string \| null | First applicable package reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package not found on this ticket |
| 422 | `PACKAGE_NOT_EXCLUDED` | Package is not directly soft-deleted |

---

### Soft-Delete Track

```
POST /api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/exclude
```

Soft-delete a track from the ticket. Sets `deleted_at` on the track record
only; Products under it are not modified but become effectively excluded
through the hierarchy. Creates one acting-user-attributed `TicketAuditEvent`.

The operation is also valid beneath an already excluded package. In that case
it records the track's independent direct marker, while the response reason is
`package_excluded` because ancestor reasons take precedence over
`track_excluded`.

For example, the successful response beneath an excluded package contains the
new direct track marker but reports:

```json
{
  "data": {
    "reference": "SUSE:SLE-15-SP6:Update",
    "actionable": false,
    "non_actionable_reason": "package_excluded"
  }
}
```

After the soft-delete, the system
reconciles ticket status via `package_service`. This is necessary
because excluding a track changes the set of participating records considered
by ticket gates (Resolved gate and Analyzed gate).

**Response** (200 OK):

```json
{
  "data": {
    "reference": "SUSE:SLE-15-SP6:Update",
    "actionable": false,
    "non_actionable_reason": "track_excluded"
  }
}
```

The response is projected from locked-current state after the exclusion;
actionability uses the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)).
It contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `reference` | string | Track reference |
| `actionable` | boolean | Derived track actionability |
| `non_actionable_reason` | string \| null | First applicable track reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package or track not found on this ticket |
| 409 | `PACKAGE_ALREADY_EXCLUDED` | Track is already soft-deleted |

---

### Restore Track

```
POST /api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/restore
```

Restore a directly excluded track. Clears `deleted_at` on the track record
only; Product markers are not modified. The track may remain non-actionable
because every Product is individually excluded or EOL. Creates a single
`TicketAuditEvent`.

**Response** (200 OK):

```json
{
  "data": {
    "reference": "SUSE:SLE-15-SP6:Update",
    "actionable": true,
    "non_actionable_reason": null
  }
}
```

If every Product remains non-actionable after the restore, the same successful
response instead returns `actionable = false` and
`non_actionable_reason = "no_actionable_products"`.

The response is projected from locked-current state after the restore;
actionability uses the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)).
It contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `reference` | string | Track reference |
| `actionable` | boolean | Derived track actionability |
| `non_actionable_reason` | string \| null | First applicable track reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package or track not found on this ticket |
| 422 | `PACKAGE_NOT_EXCLUDED` | Track is not directly soft-deleted |

---

### Soft-Delete Product

```
POST /api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/products/{ticket_package_product_id}/exclude
```

Soft-delete a single Product from a track. Creates one acting-user-attributed
`TicketAuditEvent` for the excluded record. Parent markers are never changed
automatically.

The operation is valid beneath an excluded package or track and while the
Product is EOL. It records the Product's independent direct marker even though
effective participation is already false. The response reason remains
`package_excluded` or `track_excluded` when either applies; otherwise
`product_excluded` takes precedence over `eol`.

For example, excluding an EOL Product beneath an excluded track succeeds and
reports `non_actionable_reason = "track_excluded"`; after the track is
restored, the still-directly-excluded Product reports
`non_actionable_reason = "product_excluded"`, not `eol`.

After the soft-delete, the system
reconciles ticket status via `package_service`. This is necessary
because excluding a Product changes the set of actionable records considered
by ticket gates (Resolved gate and Analyzed gate).

**Response** (200 OK):

```json
{
  "data": {
    "id": "uuid",
    "product_cpe": "cpe:/o:suse:sles:15:sp6",
    "product_name": "SLES 15-SP6",
    "actionable": false,
    "non_actionable_reason": "product_excluded"
  }
}
```

The response is projected from locked-current state after the exclusion;
actionability uses the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)).
It contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | `TicketPackageProduct.id` occurrence locator |
| `product_cpe` | string | Related catalog Product CPE |
| `product_name` | string | Related catalog Product display name |
| `actionable` | boolean | Derived Product actionability |
| `non_actionable_reason` | string \| null | First applicable Product reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package, track, or product not found on this ticket |
| 409 | `PACKAGE_ALREADY_EXCLUDED` | Product is already soft-deleted |

---

### Restore Product

```
POST /api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/products/{ticket_package_product_id}/restore
```

Restore a directly excluded Product. Clears `deleted_at` on the Product
record. No child, ancestor, or lifecycle pre-check applies. Creates a single
`TicketAuditEvent`.

**Response** (200 OK):

```json
{
  "data": {
    "id": "uuid",
    "product_cpe": "cpe:/o:suse:sles_ltss:15:sp4",
    "product_name": "SLES-LTSS 15-SP4",
    "actionable": false,
    "non_actionable_reason": "eol"
  }
}
```

The example remains non-actionable because the restored Product is EOL. A
non-EOL Product under manually included ancestors returns `actionable = true`
and `non_actionable_reason = null`.

The response is projected from locked-current state after the restore;
actionability uses the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)).
It contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `id` | UUID | `TicketPackageProduct.id` occurrence locator |
| `product_cpe` | string | Related catalog Product CPE |
| `product_name` | string | Related catalog Product display name |
| `actionable` | boolean | Derived Product actionability |
| `non_actionable_reason` | string \| null | First applicable Product reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package, track, or product not found on this ticket |
| 422 | `PACKAGE_NOT_EXCLUDED` | Product is not directly soft-deleted |

---

### Change Track Status

```
PATCH /api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}
```

Change the affectedness status of a track. An effective change triggers
TicketAuditEvent creation and Ticket status re-evaluation via
`package_service`. If the locked status already equals the authorized target,
the endpoint returns the current track with `200 OK` and produces no
assignment, audit, reconciliation, or post-commit effect.

**Request body**:

```json
{
  "status": "affected"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `status` | string | Yes | New status value. Valid values: `analysis`, `affected`, `not_affected`, `fixed`†, `wont_fix` |

† Setting `status` to `FIXED` accepts either `admin_ticket_ops` or
`manage_packages` at the pre-access capability check. Under the Ticket lock,
`admin_ticket_ops` permits any Ticket; `manage_packages` alone permits only a
Ticket whose locked-current `cve_id` is `NULL`. Every non-`FIXED` target
requires `manage_packages`. A caller lacking either alternative receives the
generic 403 before Ticket accessibility; the CVE-less restriction is checked
only after accessibility and does not provide a probing oracle.

**Response** (200 OK):

```json
{
  "data": {
    "ticket_id": "SNTL-42",
    "package_name": "openssl-3",
    "reference": "SUSE:SLE-15-SP6:Update",
    "status": "affected",
    "delivery_status": "pending",
    "delivery_relevant": true,
    "actionable": true,
    "non_actionable_reason": null,
    "products": [
      {
        "id": "uuid",
        "product_cpe": "cpe:/o:suse:sles:15:sp6",
        "product_name": "SLES 15 SP6",
        "eligible": true,
        "is_eligible_override": false,
        "eligibility_override_by": null,
        "eligibility_override_at": null,
        "lifecycle_phase": "general_support",
        "actionable": true,
        "non_actionable_reason": null
      },
      {
        "id": "uuid",
        "product_cpe": "cpe:/o:suse:sles_ltss:15:sp4",
        "product_name": "SLES-LTSS 15-SP4",
        "eligible": false,
        "is_eligible_override": false,
        "eligibility_override_by": null,
        "eligibility_override_at": null,
        "lifecycle_phase": "eol",
        "actionable": false,
        "non_actionable_reason": "eol"
      }
    ]
  }
}
```

The response includes the updated track and all its child Products with their
current eligibility and actionability, so a client can update its copy of
the package tree without reading it again.

The same `200 OK` shape is returned for an effective change and for a true
no-op. Every value is projected from locked-current state; lifecycle and
actionability use the one UTC `evaluation_date` shared with Ticket
reconciliation (see [Derived Actionability](#derived-actionability)). The
response contains exactly these fields:

| Field | Type | Description |
|-------|------|-------------|
| `ticket_id` | string | Canonical parent Ticket identity (`SNTL-{n}`) |
| `package_name` | string | Parent package name |
| `reference` | string | Track reference |
| `status` | string | Current affectedness: `analysis`, `affected`, `not_affected`, `fixed`, or `wont_fix` |
| `delivery_status` | string | System-managed delivery status: `pending`, `in_progress`, or `released` |
| `delivery_relevant` | boolean | Computed delivery relevance (see [Delivery Relevance Indicator](#delivery-relevance-indicator)) |
| `actionable` | boolean | Derived track actionability |
| `non_actionable_reason` | string \| null | First applicable track reason from [Derived Actionability](#derived-actionability); `null` when actionable |
| `products` | array | Every Product occurrence of the track, including excluded and non-actionable ones, ordered by `product_cpe` in ascending Unicode code-point order with the occurrence `id` as tie-breaker |
| `products[].id` | UUID | `TicketPackageProduct.id` occurrence locator |
| `products[].product_cpe` | string | Related catalog Product CPE |
| `products[].product_name` | string | Related catalog Product display name |
| `products[].eligible` | boolean | Effective eligibility |
| `products[].is_eligible_override` | boolean | Whether eligibility is a manual override |
| `products[].eligibility_override_by` | UserSummary \| null | Current profile of the user who set the current override, as in [Override Product Eligibility](#override-product-eligibility); `null` when `is_eligible_override` is `false` |
| `products[].eligibility_override_at` | datetime \| null | When the current override was set (UTC), as in [Override Product Eligibility](#override-product-eligibility); `null` when `is_eligible_override` is `false` |
| `products[].lifecycle_phase` | string \| null | Lifecycle phase on the evaluation date: `pre_release`, `general_support`, `extended_support`, `reactive_support`, or `eol`; `null` when lifecycle data is unavailable |
| `products[].actionable` | boolean | Derived Product actionability |
| `products[].non_actionable_reason` | string \| null | First applicable Product reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: admin_ticket_ops OR manage_packages when status = fixed;
manage_packages for every other status`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package or track not found on this ticket |

---

### Override Product Eligibility

```
PATCH /api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/products/{ticket_package_product_id}
```

Override the eligibility of a specific product. Sets
`is_eligible_override = true`. An effective override or reset triggers
TicketAuditEvent creation and Ticket status re-evaluation via
`package_service`; a true no-op produces neither.

**Request body**:

```json
{
  "eligible": false
}
```

Reset eligibility override:

```json
{"eligible": null}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `eligible` | boolean \| null | Yes | Eligibility override value, or `null` to reset to automatic calculation |

#### Reset behavior

When `eligible` is sent as `null`, the override is removed and the value
reverts to automatic:

- **`eligible: null`** — sets `is_eligible_override = false`. Eligibility is
  immediately recalculated using the standard rules (CVSS threshold + lifecycle
  phase). The recalculation uses the Eligibility Score Resolution: only the
  SUSE assessment of the default CVSS version is considered. If not resolvable
  (including tickets without an associated CVE), the 10.0 fallback applies —
   making the Product eligible unless the Reactive Support override applies.

For an effective override or reset, both operations follow the same
post-modification flow:

1. A `TicketAuditEvent` (`product_eligibility_changed`) is created
2. A single ticket status re-evaluation is performed at the end of the
   transaction (via `package_service`)

This applies to all operations through this endpoint: setting an override,
changing an override value, and resetting an override.

If the locked Product occurrence already has the requested override state and
value, or is already automatically managed when reset is requested, the
endpoint returns the current Product with `200 OK` and performs no assignment,
audit, Ticket reconciliation, or post-commit effect.

Setting or changing the override records the acting user and the time of the
change as its provenance; resetting it clears both. A true no-op keeps them,
also when another user sends it ([Override Model](#override-model)).

**Response** (200 OK):

```json
{
  "data": {
    "ticket_id": "SNTL-42",
    "package_name": "openssl-3",
    "reference": "SUSE:SLE-15-SP6:Update",
    "id": "uuid",
    "product_cpe": "cpe:/o:suse:sles_ltss:15:sp4",
    "product_name": "SLES-LTSS 15-SP4",
    "eligible": false,
    "is_eligible_override": true,
    "eligibility_override_by": {
      "id": "uuid",
      "username": "asmith",
      "full_name": "Alice Smith",
      "active": true,
      "bot": false,
      "avatar_url": null
    },
    "eligibility_override_at": "2026-03-15T10:30:00Z",
    "lifecycle_phase": "reactive_support",
    "actionable": true,
    "non_actionable_reason": null
  }
}
```

The same `200 OK` shape is returned for an effective override, change, or
reset and for a true no-op. Every value is projected from locked-current state;
lifecycle and actionability use the one UTC `evaluation_date` shared with
eligibility recalculation and Ticket reconciliation (see
[Derived Actionability](#derived-actionability)). The response contains exactly
these fields:

| Field | Type | Description |
|-------|------|-------------|
| `ticket_id` | string | Canonical parent Ticket identity (`SNTL-{n}`) |
| `package_name` | string | Parent package name |
| `reference` | string | Parent track reference |
| `id` | UUID | `TicketPackageProduct.id` occurrence locator |
| `product_cpe` | string | Related catalog Product CPE |
| `product_name` | string | Related catalog Product display name |
| `eligible` | boolean | Effective eligibility |
| `is_eligible_override` | boolean | Whether eligibility is a manual override |
| `eligibility_override_by` | UserSummary \| null | Current profile of the user who set the current override (`docs/api-spec.md`, User References in Responses), including `active = false` when deactivated; `null` when `is_eligible_override` is `false` |
| `eligibility_override_at` | datetime \| null | When the current override was set (UTC): the time of the change that set its current value, equal to the `created_at` of that change's `product_eligibility_changed` event; `null` when `is_eligible_override` is `false` |
| `lifecycle_phase` | string \| null | Lifecycle phase on the evaluation date: `pre_release`, `general_support`, `extended_support`, `reactive_support`, or `eol`; `null` when lifecycle data is unavailable |
| `actionable` | boolean | Derived Product actionability |
| `non_actionable_reason` | string \| null | First applicable Product reason from [Derived Actionability](#derived-actionability); `null` when actionable |

**`Capability: manage_packages`**

**Error responses**:

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `RESOURCE_NOT_FOUND` | Package, track, or product not found on this ticket |

---

### List Ticket Packages

```
GET /api/v1/tickets/{ticket_id}/packages
```

Returns the complete package tree for a specific Ticket — all packages,
tracks, and Products including non-actionable records. Direct manual-exclusion
timestamps and current actionability are visible on each level. Identical data
to the `packages` field in
`TicketDetail` from `GET /api/v1/tickets/{ticket_id}`, but available as
a standalone endpoint for clients that only need package data.

| Aspect | Design |
|--------|--------|
| **`Access: Authenticated`** | Consistent with `GET /api/v1/tickets/{ticket_id}`; the authenticated caller's identity drives ticket accessibility |
| **Accessibility** | `package_service.get_ticket_packages()` selects the complete tree through a Ticket satisfying the canonical visibility predicate in the same database result/view. Missing and inaccessible both return `404 TICKET_NOT_FOUND`; a preliminary shared dependency cannot authorize an unconstrained follow-up query |
| **Pagination** | No — package count per ticket is bounded (typically 1-5, rarely >20) |
| **Envelope** | `{"data": [...]}` (unpaginated list) |
| **Excluded records** | All package/track/Product records are returned, including directly or effectively manually excluded and lifecycle-non-actionable records |
| **Actionability** | Every level includes derived `actionable` and `non_actionable_reason` values evaluated with one UTC date shared by the response |
| **Response schema** | `PackageDetail[]` — reuses the existing schema (full tree: package -> tracks -> products) |
| **Sorting** | Fixed ascending Unicode code-point order by `package_name`, independent of database collation; `TicketPackage.id` is the final tie-breaker. Tracks use `reference` then track UUID, and Products use `product_cpe` then occurrence UUID under the same ordering rule. Client-controlled sorting (`sort_by`/`sort_order`) is not supported because the dataset is bounded and has one canonical display order. |
| **Delegation** | Delegates to `package_service.get_ticket_packages()` |

**Response** (200 OK):

```json
{
  "data": [...]
}
```

The response body is a `PackageDetail[]` array — the same schema used in
`TicketDetail.packages`.

---

### Search Packages Across Tickets

```
GET /api/v1/packages
```

Search and list packages across all tickets. Each result represents a
single `TicketPackage` record — i.e., one `(package_name, ticket)` pair.
If the same source package is tracked in multiple tickets, it appears
once per ticket in the results.

| Aspect | Design |
|--------|--------|
| **`Access: Authenticated`** | Consistent with `GET /api/v1/tickets`; the authenticated caller's identity drives confidentiality filtering |
| **Confidentiality** | `package_service.search_packages()` receives caller context and constructs the canonical Ticket visibility predicate in the Service layer. The endpoint builds no ORM filter. Returned items, `meta.total`, pagination, and track aggregates derive from the same visible candidate set |
| **Non-actionable packages** | Always excluded. This includes directly excluded packages and packages with no actionable tracks |
| **Pagination** | Yes — `page` (default 1), `per_page` (default 20, max 100) |
| **Envelope** | `{"data": [...], "meta": {"total": N, "page": P, "per_page": PP}}` |
| **Delegation** | Delegates to `package_service.search_packages()` |

#### Query Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `search` | string | Case-insensitive substring match on `package_name`. Outer whitespace is trimmed once; an empty result means no search filter. `%`, `_`, and backslash are literal characters, not SQL pattern syntax. Max 500 chars |
| `name` | string | Exact match on `package_name`. Max 500 chars |
| `ticket_status` | string (repeatable) | Ticket statuses to include: `new`, `analysis`, `analyzed`, `resolved`, `ignored`, `duplicated`. Repeatable — multiple values are specified as separate query parameters (e.g., `?ticket_status=new&ticket_status=analysis`). Invalid values are silently ignored per `api-spec.md` (Enum Filter Validation). If all values are invalid, an empty result set is returned. Default: no filter (all statuses) |
| `sort_by` | string | `package_name` or `created_at` (default: `created_at`). Refers to `TicketPackage.created_at` (the date the package was added to the ticket), not `Ticket.created_at`. Deterministic tiebreaker per `docs/api-spec.md` (Deterministic Pagination Ordering) |
| `sort_order` | string | `asc` or `desc` (default: `desc`) |
| `page` | integer | Page number (default: 1, min: 1) |
| `per_page` | integer | Items per page (default: 20, min: 1, max: 100) |

`search` and `name` are mutually exclusive. If both are provided,
return 422 `VALIDATION_ERROR`.

The global 500-character limit applies to each raw query value first. Within
that bound, the Pydantic cross-field validator evaluates `search` presence using
the same outer-whitespace rule without replacing the value passed to the
service. A whitespace-only `search` is absent and may be combined with `name`;
a non-empty normalized `search` combined with `name` returns 422. The service
then performs the one effective trim before query construction.

Pagination constraints follow the standard rule in `docs/api-spec.md`
(Pagination).

**Naming note**: the parameter is named `ticket_status` (not `status`)
to disambiguate from package-level statuses visible in `track_summary`.
On `GET /api/v1/tickets`, `status` is unambiguous because the resource
itself is a ticket.

#### Response Schema: `PackageListItem`

```json
{
  "id": "uuid",
  "package_name": "openssl-3",
  "ticket": {
    "ticket_id": "SNTL-123",
    "status": "analysis",
    "severity": "high",
    "is_confidential": false,
    "cve_id": "CVE-2026-1234"
  },
  "track_summary": {
    "total": 5,
    "affected": 2,
    "fixed": 1,
    "not_affected": 1,
    "wont_fix": 0,
    "analysis": 1
  },
  "created_at": "2026-05-15T10:30:00Z",
  "updated_at": "2026-05-16T08:00:00Z"
}
```

**`ticket`** (`TicketPackageRef`) — lightweight ticket reference:

| Field | Type | Description |
|-------|------|-------------|
| `ticket_id` | string | Canonical Ticket identity (e.g., `SNTL-123`) |
| `status` | string | Current ticket status |
| `severity` | string \| null | Resolved Ticket severity per `docs/features/tickets/tickets.md` (Severity Resolution); same value set as `TicketSummary.severity`: `critical`, `high`, `medium`, `low`, `none`, or `null` when unresolved |
| `is_confidential` | boolean | Whether the Ticket is confidential. Every item belongs to a Ticket that the caller can see (Confidentiality above), so the field discloses nothing (`docs/features/tickets/tickets.md`, Confidential Tickets) |
| `cve_id` | string \| null | Identifier of the Ticket's associated CVE (e.g., `CVE-2026-1234`); `null` for a Ticket without a CVE |

**`track_summary`** (`TrackSummary`) — aggregated track status counts for the
package within this Ticket. Counts only actionable tracks, using the same UTC
`evaluation_date` as package filtering and pagination. The item, total, and
aggregate query paths all retain the same Ticket visibility constraint:

| Field | Type | Description |
|-------|------|-------------|
| `total` | integer | Total actionable tracks |
| `affected` | integer | Tracks with status `AFFECTED` |
| `fixed` | integer | Tracks with status `FIXED` |
| `not_affected` | integer | Tracks with status `NOT_AFFECTED` |
| `wont_fix` | integer | Tracks with status `WONT_FIX` |
| `analysis` | integer | Tracks with status `ANALYSIS` |

---

---

## Background Tasks

Product sync tasks (`sync_smelt_products`, `sync_aimaas_lifecycle`,
`sync_aimaas_thresholds`) are specified in
`docs/features/packages/product-catalog.md` (Background Tasks). The
maintained package name sync (`sync_smelt_packages`) is specified in
`docs/features/packages/maintained-package-names.md`.

- `sync_ibs_requests`: complete daily state-based fetcher (02:30 UTC) that
  reconciles current IBS request actions and track delivery for all IBS tracks
  belonging to active Tickets. It is the permanent recovery owner; package-add,
  convergence, and RabbitMQ paths invoke the same algorithm only to reduce
  latency. See `docs/features/packages/ibs-submission-tracking.md`.
- `detect_ibs_track_releases`: periodic task (every 24 hours at 02:00
  UTC via Celery Beat) that runs the `DetectIbsTrackReleases` fetcher and its
  shared reconciliation boundary. Serves as a catch-up mechanism for events missed by the
  real-time `IBSEventConsumer` (see
  `docs/features/integrations/ibs-rabbitmq-integration.md`). See
  `docs/features/packages/ibs-track-release-detection.md` for the
  full procedure. When a release is detected, sets
  `TicketPackageTrack.status = FIXED`.
- `detect_ibs_product_releases`: periodic task (daily at 04:00 UTC) that
  records release evidence for `TicketPackageProduct` occurrences without it,
  from validated `updateinfo.xml` stable security advisories, track releases,
  the builds that Product pools ship, and codestream GA projects. See
  `docs/features/packages/ibs-product-release-detection.md` for the
  full procedure. Scope is Product occurrences below IBS tracks of active
  Tickets.
- `detect_git_track_releases`: periodic task (daily at 03:30 UTC) that
  reconciles the pull requests, the delivery, and the fix of the Git tracks of
  active Tickets. It is the permanent recovery owner; package-add,
  convergence, and the pull request events of the `IBSEventConsumer` invoke
  the same reconciliation only to reduce latency. See
  `docs/features/packages/git-track-release-detection.md`.
- `detect_git_product_releases`: periodic task (daily at 04:30 UTC) that
  records release evidence for the Product occurrences below Git tracks of
  active Tickets, from validated advisories, shipped builds, and the
  changelogs of the builds of the published Product repositories. See
  `docs/features/packages/git-product-release-detection.md`.
- `evaluate_lifecycle_transitions`: periodic task (daily at 04:15 UTC) that
  reconciles lifecycle-derived eligibility and Ticket gate state from current
  Product dates. EOL changes derived actionability without mutating
  package-tree exclusion markers. Idempotent — operates on current state with
  no lifecycle cache. See
  `docs/features/packages/product-lifecycle-transitions.md` for the
  full specification.

---

## Security

- Adding/removing/excluding/restoring packages on a ticket requires the
  `manage_packages` capability
- Changing Product eligibility or changing a track to a non-`FIXED` status
  requires `manage_packages`
- Changing a track to `FIXED` requires `admin_ticket_ops` for an unrestricted
  change, or `manage_packages` when the locked-current Ticket is CVE-less
- Viewing affectedness data requires authentication, with no capability:
  - `GET /api/v1/tickets/{ticket_id}/packages` selects the returned tree through
    an accessible Ticket in the same database result/view
  - `GET /api/v1/packages` applies the canonical Ticket visibility predicate in
    the package service to items, totals, pages, and aggregates
- The package tree names the user who set an eligibility override by the User
  reference to every caller who can see the Ticket, whatever the caller's
  capabilities (`docs/features/identity/rbac.md`, Actor Identities)
- API handlers and dependencies do not construct model-aware visibility
  expressions or perform package business ORM queries

---

## Future Considerations

- **openSUSE / OBS public**: tracking packages in build.opensuse.org for
  openSUSE Tumbleweed and Leap will be addressed in a separate spec.
- **Channel file parsing**: direct parsing of channel files from
  `SUSE:Channels` may be added if SMELT data is insufficient.
- **Review Queue**: anomalous combinations of affectedness and delivery
  status will be integrated into a ticket review queue. See
  [Anomaly Detection](#anomaly-detection-future-review-queue).

---

## Open Items

- [x] Track-level release detection for the git workflow —
      `git-track-release-detection.md`
- [x] Product-level release detection for the git workflow —
      `git-product-release-detection.md`
- [x] Real-time event source for the git workflow — the pull request events
      of `src.suse.de` on the IBS RabbitMQ bus
      (`docs/features/integrations/ibs-rabbitmq-integration.md`, Pull Request
      Events; `git-track-release-detection.md`, RabbitMQ Pull Request
      Acceleration)
- [x] SMELT API evolution — the v2 `maintained` endpoint exposes
      `codestream.type` as the authoritative workflow discriminator
- [x] Workflow type mapping — `SLFO` maps to `git`, `IBS` maps to `ibs`,
      and unsupported `SLFO_IBS` and unclassified `UNKNOWN` codestreams are
      skipped
- [x] Submission tracking (SR/RR) equivalent for the git workflow — the pull
      requests of `git-track-release-detection.md`

---

## Cross-references

- `docs/api-spec.md` — global API conventions (envelope format, error
  codes, pagination, shared 422 responses, user references)
- `docs/features/packages/package-service.md` — package-centric
  mutations, orchestration, and query operations
- `docs/features/packages/product-catalog.md` — product catalog, SMELT
  product sync, AIMAAS lifecycle/threshold sync, `GET /api/v1/products`
- `docs/features/packages/maintained-package-names.md` — snapshot of the
  source package names that SMELT maintains, `GET
  /api/v1/maintained-packages`
- `docs/features/tickets/tickets.md` — ticket lifecycle, status gates, and
  confidentiality filtering
- `docs/features/identity/rbac.md` — canonical Ticket visibility predicate and
  authorization ordering
- `docs/features/tickets/ticket-mutations.md` — ticket-centric mutations,
  `reconcile_ticket_status()`, `auto_assign_actor()`
- `docs/features/tickets/cvss-scoring.md` — CVSS resolution cascade,
  eligibility threshold comparison
- `docs/features/tickets/ticket-audit-log.md` — TicketAuditEvent field mapping
- `docs/features/packages/ibs-track-release-detection.md` — IBS
  track-level release detection
- `docs/features/packages/ibs-product-release-detection.md` — IBS
  product-level release detection
- `docs/features/packages/ibs-submission-tracking.md` — SR/RR tracking,
  delivery pipeline, SyncIbsRequests
- `docs/features/packages/git-track-release-detection.md` — pull requests,
  delivery, and track-level release detection of Git tracks
- `docs/features/packages/git-product-release-detection.md` — Product-level
  release detection of Git tracks
- `docs/features/integrations/ibs-rabbitmq-integration.md` — real-time
  consumption of IBS events and of the pull request events of `src.suse.de`
- `docs/features/packages/product-lifecycle-transitions.md` — EOL and
  Reactive Support handling
- `docs/features/packages/package-maintainership.md` — package-wide maintainer
  acquisition, persistence, privacy, and authorization
- `docs/features/packages/maintainer.md` — workflow-agnostic maintainer
  workbench presentation gate
- `docs/features/platform/system-settings.md` — default CVSS version setting
  declaration, persistence, and mutation
- `docs/features/platform/default-cvss-version-operations.md` — impact preview
  and all-CVE recalculation operations
- `docs/data-model.md` — full database schema
