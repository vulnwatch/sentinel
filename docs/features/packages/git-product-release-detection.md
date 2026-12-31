# Git Product Release Detection

## Purpose

Detect when the fix of a Ticket's CVE has been published to a Product that a
Git track serves. The detector records which evidence established the release
in `TicketPackageProduct.release_evidence` and, when the evidence has a time,
that UTC time in `TicketPackageProduct.released_at`. It accepts two kinds of
evidence ([Release Evidence](#release-evidence)): a validated stable security
advisory in a repository of the Product, and a build of the package, or of one
of its flavors, that a repository of the Product ships and that an advisory of
the track's Products published no earlier than the first advisory of the fix.

A Git track becomes `RELEASED` when its codestream pull request merges
(`git-track-release-detection.md`). Each Product publishes the merged update on
its own date, days later, when an IBS release request copies a new increment
into the Product's repositories. This specification observes that publication
for each Product.

This is Product-level factual reconciliation, like
`ibs-product-release-detection.md` for IBS tracks. It does not discover CVEs,
Tickets, packages, tracks, or Products, and it does not infer affectedness or
eligibility. It reads only the published Product repositories: it never reads
`src.suse.de`, the IBS API, SMELT, track affectedness, or `delivery_status`.

## Scope

The reconciliation unit is one existing `TicketPackageProduct` occurrence. An
occurrence is selected when all of the following are true:

- `release_evidence IS NULL`;
- its parent `TicketPackageTrack.workflow_type` is `git`;
- its parent Ticket is active (`New`, `Analysis`, or `Analyzed`); and
- the Ticket has a CVE.

The restriction to active Tickets and the observation of excluded,
ineligible, EOL, and non-actionable records follow `package-model.md`
([Strict workflow
applicability](package-model.md#strict-workflow-applicability)). A catalog
Product below both an IBS and a Git track has one occurrence below each; this
detector selects only the occurrence below the Git track. Tickets without a CVE
cannot be matched and are not selected. No codestream or Product is named in
code or configuration.

Completion is per occurrence. A match for one occurrence never suppresses
processing of another unreleased occurrence, including a sibling package below
the same Product or the occurrence of the same Product below another Git track
of the package.

## Release Evidence

The detector records exactly one kind of evidence for an occurrence:

| Evidence | `release_evidence` | `released_at` | Audit context | Defined in |
|---|---|---|---|---|
| A validated stable security advisory in a repository of the Product names the Ticket CVE and the package | `advisory` | Earliest matching advisory issued time | Advisory ID | [Advisory Evidence](#advisory-evidence) |
| A repository of the Product ships a source RPM of the package, or of one of its flavors, that a stable advisory of the track's Products published no earlier than their first security advisory that names the Ticket CVE | `shipped_build` | `NULL` | ID of the advisory that published the shipped build | [Shipped Build Evidence](#shipped-build-evidence) |

The advisory evidence is evaluated first. An occurrence reaches the shipped
build evidence only after its advisory evidence completed without a match:
every current and historical repository of its Product produced a complete
outcome. An occurrence whose advisory evaluation is incomplete fails for the
invocation and receives no evaluation of the shipped build evidence, because
a later complete examination could record an advisory with its time.

`release_evidence IS NULL` means only that no evidence has been established.
It never proves that the Product lacks the fix
([Accepted Limitations](#accepted-limitations)).

## Product Repositories

The **Product repositories** of a Product are its current and retained
historical `ProductRepository` associations whose exact `repo_name` qualifies
under `ibs-product-release-detection.md`:

- a `SUSE:Updates:` name that qualifies as an update repository, with the
  root ending in `/update` (Repository qualification and URL construction
  there); or
- a `SUSE:Products:` name that qualifies as a pool repository, with the root
  ending in `/product` (Pool Repositories there).

The Products of Git tracks publish their updates in their `SUSE:Products:`
repositories, which hold both the `primary` and the `updateinfo` documents.
This detector therefore reads both data types from both kinds of repository.
An excluded or invalid name is not requested. Every request follows
`../integrations/product-repository-downloads.md` (Download Origin): the
validated `IBS_DOWNLOAD_BASE_URL`, anonymous requests, and the repository root
and artifact location rules.

A **tier** is the set of current associations (whose `catalog_last_seen_at`
belongs to the latest complete Product catalog snapshot) or the set of
retained historical associations. Within each tier, repositories are ordered
as in `ibs-product-release-detection.md` (Repository Traversal): names without
a recognized terminal architecture, then `x86_64`, then the other recognized
architectures, each in lexical order.

### Repository Examination

One examination reads one repository for one data type under
`../integrations/product-repository-downloads.md`, with the limits of that
data type and these consumer rules:

| Outcome of the shared rules | `updateinfo` | `primary` |
|---|---|---|
| Metadata not found (HTTP 404 for `repomd.xml`) | Complete, no advisory | Complete, ships nothing |
| No entry of the data type | Complete, no advisory | Failed, as an XML structure failure |
| Complete | The validated advisories | The set of source RPM file names of the binary packages, the **shipped files** |
| Failed | Failed, with its failure category | Failed, with its failure category |

The detector decides no outcome from the artifact location alone: it reads
every compression that the shared rules accept. Each repository is examined at
most once per data type and invocation, and the result, complete or failed, is
reused by every occurrence that needs it.

## Advisory Evidence

### Advisory Validation

The advisories considered are the `update` elements with exact
`type="security"` and `status="stable"`. The advisory contract of
`../integrations/product-repository-downloads.md` (Updateinfo Document)
applies to each of them; a malformed one is ignored and counted
(`git_product_release_advisories_ignored`). An advisory **matches** an
occurrence when, in a complete examination, it has a structurally valid
`reference` with exact `type="cve"` and an `id` equal to the Ticket CVE, and a
validated source entry whose `name` equals `TicketPackage.package_name` by
exact, case-sensitive comparison. These are conditions 1 to 6 of
`ibs-product-release-detection.md` (Source Authority), with the same exact
source-package match (Exact Source-Package Match there): binary entries,
titles, and name prefixes are never used.

An advisory is not attributed to a codestream. A Product whose package has
two Git tracks receives the fix of either, because both serve the Product
(`git-track-release-detection.md`, Tracks That Serve the Same Products), so a
matching advisory counts for the occurrence below each of them.

### Advisory Traversal

For each occurrence, examine the `updateinfo` of its Product repositories in
two tiers: every current association first, then the historical ones, only if
the occurrence remains without a match after every current one completed.

| Outcome | Occurrence behavior |
|---|---|
| Complete, without a matching advisory | Continue |
| Complete, with a matching advisory | Record `advisory` and stop the traversal of this occurrence |
| Failed | The occurrence fails for this invocation with the repository's failure category; neither a later repository nor the shipped build evidence may produce a mutation |

In the first repository that matches, the occurrence records the earliest
issued time among its matching advisories as `released_at`
(`../integrations/product-repository-downloads.md`, Issued time). When several
advisories have that time, the lexically smallest advisory ID is the audit
context.

When every current and historical repository completed without a match, the
advisory evidence is a complete no-match, and the occurrence continues with
[Shipped Build Evidence](#shipped-build-evidence). A Product without a Product
repository has a complete no-match.

A persistently failing repository defers its occurrences on every run until it
produces a complete outcome, as in `ibs-product-release-detection.md`
(Repository Traversal). The trade-off is accepted because recorded evidence is
irreversible.

## Shipped Build Evidence

Some Products of a Git codestream ship its builds but publish no advisory of
their own, for example SUSE Linux Enterprise Base Container Images, whose
repositories have no `updateinfo`. The same release request that publishes an
update to the other Products of the codestream publishes the build to them.
The build of a package from a codestream carries every fix that the codestream
contained when it was built, so a Product that ships a build published no
earlier than the first advisory of the fix holds the fix.

A package can also ship through its **flavors**: multibuild builds of the same
sources under another source package name, such as `kernel-default` and
`kernel-syms` of `kernel-source`, or `krb5-mini` of `krb5`. One update builds
the package and its flavors with one version and release, and the advisories
of that update have one issued time in every Product of the codestream. A
Product that ships only flavors of a package, such as SUSE Linux Enterprise
High Availability Extension or SUSE Linux Micro Extras for the kernel,
publishes advisories and builds under the source names of the flavors only,
sometimes only in its own advisories.

### Track Advisories

For one occurrence below track `T`, of package `L` and Ticket CVE `X`:

- The **sibling Products** are the Products of every `TicketPackageProduct`
  below `T`, including the occurrence's own Product, whatever their exclusion,
  eligibility, lifecycle, or release evidence.
- The **sibling advisories** are the advisories of the complete `updateinfo`
  examinations of the Product repositories of the sibling Products, current and
  historical alike, that have `status="stable"`, of any `type`, and pass the
  Updateinfo Document contract. A stable advisory of any `type` that fails the
  contract is ignored and counted (`git_product_release_advisories_ignored`),
  as in [Advisory Validation](#advisory-validation).
- The **track advisories** are the sibling advisories that have a validated
  source entry whose `name` equals `L`.
- The **fix time** is the earliest issued time of a track advisory with
  `type="security"` that has a structurally valid `reference` with exact
  `type="cve"` and an `id` equal to `X`.
- The **builds** of a track advisory `A` are the validated source entries, of
  any `name`, of `A` and of every other sibling advisory whose issued time
  equals that of `A`, whose `version` and `release` equal the `version` and
  `release` of a source entry of `A` named `L`. They include the entries named
  `L` of `A` and the entries of the flavors of the same build.
- The **qualifying builds** are the source RPM file names
  (`../integrations/product-repository-downloads.md`, Source package entries)
  of the builds of every track advisory whose issued time is no earlier than
  the fix time. A qualifying build names each sibling advisory whose source
  entry with that file name is among the builds of such a track advisory.

### Decision

The **examination order** of one occurrence is: the `updateinfo` of the
sibling Products, in ascending code-point order of Product CPE and, for each
Product, in the order of [Product Repositories](#product-repositories),
current associations first; then the `primary` of the occurrence's own
Product in the same repository order.

1. When no track advisory names `X`, so that no fix time exists, the occurrence
   completes without evidence if every `updateinfo` examination of the sibling
   Products completed. Otherwise it fails with the category of the first
   failed examination in the examination order.
2. Otherwise examine the `primary` of the occurrence's Product repositories in
   the examination order. At the first complete examination that yields a
   shipped file equal, by exact, case-sensitive comparison of the whole file
   name, to a qualifying build, the occurrence records `shipped_build` and
   stops. Its audit context is the ID of the earliest issued sibling advisory
   that a qualifying build that this examination ships names, and, when
   several have that time, the lexically smallest ID.
3. When no complete examination yields a qualifying build, the occurrence
   completes without evidence if every examination of steps 1 and 2 completed.
   Otherwise it fails with the category of the first failed examination in the
   examination order.

A match from complete examinations is evidence even when another examination
failed. A missing sibling advisory can only make the fix time later, or remove
a qualifying build; neither turns a found match into a false one. Without a
match, a failed examination makes the result incomplete, because the missing
document could hold a qualifying build or an earlier fix time.

File names are compared whole. The `version` and `release` of source entries
are compared only by exact, case-sensitive equality of their validated
attribute values, and issued times by equality of their validated seconds:
versions and releases are never parsed or ordered, and the changelog of a
package is never read. The `primary` of a Product is examined only when at
least one of its occurrences reaches step 2.

### Cost

One run examines the `updateinfo` of every repository of every Product with an
occurrence in scope and of their sibling Products, and up to every `primary` of
the repositories of each Product with an occurrence that reaches step 2. On
2026-12-29 an updateinfo artifact of these Products had at most 1.9 MB
compressed, and a primary at most 7.9 MB compressed and 292 MB open
(`../integrations/product-repository-downloads.md`, External Contract
Verification Status). The primary is parsed incrementally and only its shipped
files are kept. Of a sibling advisory without a source entry of a selected
package, only its ID, issued time, and source entries are kept: on 2026-12-30
about 13 MiB for the 83 Product repositories of the Git codestreams that have
an `updateinfo`, measured over the verification below. An
occurrence that records evidence leaves the scope; one that completes without
evidence is examined again on every run.

## Accepted Limitations

- **Build time.** The issued time of an advisory of these Products is the time
  of its build, minutes after the codestream pull request merged, and days
  before the release request that published it. `released_at` of `advisory`
  evidence is therefore earlier than the publication; the evidence itself is
  recorded only after the advisory is published. `shipped_build` has no time.
- **Fix before the Product's first shipment.** A Product built from a new
  codestream, such as SUSE Linux Enterprise Server 16.1 from `slfo-1.3`, ships
  every fix that the codestream contained at its first customer shipment
  without an advisory of its own, and with builds that no advisory of the
  codestream names. Such an occurrence has no evidence and keeps its Ticket
  below `Resolved` until an analyst excludes it, overrides its eligibility, or
  decides its track. Only a fix that a later update of the codestream carries
  is detected.
- **Products without an advisory of the fix.** A Product whose repositories
  have no matching advisory, and whose sibling Products have no track advisory
  that names the Ticket CVE, has no evidence. An example is SUSE Multi-Linux
  Manager Beta Client Tools for SLE 16, whose repositories have no
  `updateinfo` and whose tracks serve no other Product.
- **Advisories without references.** A stable advisory with an empty
  `references` fails the Updateinfo Document contract, so it is no track
  advisory and publishes no qualifying build. A build that only such an
  advisory published gives no `shipped_build` evidence
  ([External Contract Verification Status](#external-contract-verification-status),
  Shipped builds).
- **Updates of several packages.** An advisory names the CVEs of its complete
  update. A package of that update therefore receives `advisory` evidence for
  a CVE that only another package of the update fixes, and the same advisory
  can set the fix time of the track, so a sibling Product without an
  advisory of its own can receive `shipped_build` evidence. When every
  actionable eligible Product of the track has such evidence, its `qa`
  milestone, and through Monotonicity every earlier one, reads as completed
  (`docs/features/tickets/ticket-deadlines.md`). The track keeps the
  affectedness that its changelog shows (`git-track-release-detection.md`), so
  the Ticket does not reach `Resolved` through this evidence alone. When the
  package later receives its own fix for the CVE, the recorded evidence
  satisfies the gate as soon as the track is `FIXED`, before that fix is
  published to the Product.
- **Removed fix.** A build that a track advisory published no earlier than
  the fix time is taken to carry the fix. A later build that dropped the fix,
  for example by a reverted patch, still counts.
- **Package topology.** A track advisory in the repository of a sibling
  Product is taken to have been built from the track's codestream. A Product
  that receives a package from two Git codestreams, such as SUSE Linux Micro
  6.0, holds the advisories of both, and each counts for the occurrences below
  both tracks. A shipped file is identified by its file name alone, which the
  release number of a build makes distinct in practice.
- **Builds of one version and release.** A flavor is recognized by its version
  and release and the issued time of its advisory alone. A source entry of
  another package that the same update builds with the same version and
  release, or of an advisory of another update with the same issued time and
  the same version and release, also counts as a build of the track advisory.
  On 2026-12-30 this changed one outcome: `gstreamer-plugins-libav` on SUSE
  Linux Enterprise Base Container Images 16.0, whose update built the
  `gstreamer` packages with one version and release
  ([External Contract Verification Status](#external-contract-verification-status),
  Flavors).
- **False shipped build.** Under the three limitations above, `shipped_build`
  can be recorded for a Product that does not hold the fix, and recorded
  evidence is irreversible. It can resolve the Ticket automatically. An
  analyst who finds the fix missing returns the track to `AFFECTED`, which
  reopens the Ticket through its gates while the Product stays actionable and
  eligible. Because the evidence stays recorded, it satisfies the gate again
  once the track becomes `FIXED`, so the analyst keeps the track `AFFECTED`
  until the publication of the fix to that Product is confirmed. Excluding the
  Product or overriding its eligibility would instead remove it from the gate.
- **Retraction.** A retracted or otherwise non-stable advisory does not
  establish a new release, and recorded evidence is never cleared. No
  retraction was observed in the Git codestreams
  (`git-track-release-detection.md`, Known Limitations).
- **Kernel live patches.** A live patch is its own source package, such as
  `kernel-livepatch-MICRO-6-0_Update_29`, and an advisory that names only live
  patches does not match a `kernel-source` occurrence. The real-time kernel is
  the source package `kernel-source-rt` in SUSE Linux Micro 6.0 and 6.1, and
  the flavor `kernel-rt` of `kernel-source` in SUSE Linux Enterprise 16 and
  SUSE Linux Micro 6.2.
- **Flavors.** A build of a flavor counts only when a sibling advisory lists
  it with the version and release of the package's own entry in a track
  advisory of the same issued time. A Product that ships a flavor built with
  another release, such as `kernel-default-base`, or a flavor that no sibling
  advisory lists, has no evidence of it. A Product that ships only flavors
  receives `shipped_build`, without a time, even when its own advisory names
  the Ticket CVE under the names of the flavors: the advisory evidence matches
  the package's own name only.
- **Architectures.** One repository of the Product is enough: release is
  tracked per Product, not per architecture. An update published for one
  architecture only releases the Product.
- **Advisory precedence per observation.** An advisory that a run did not yet
  see, because its repository had not been published, does not prevent
  `shipped_build` in that run, and a later advisory never replaces recorded
  evidence.

## Reconciliation Boundary

Periodic execution and per-Ticket catch-up apply the same system-only,
idempotent reconciliation to a collection of existing occurrence IDs.
Duplicate IDs are processed once; an empty collection returns without HTTP or
mutation work. The boundary returns one terminal outcome per selected
occurrence:

| Outcome | Meaning |
|---|---|
| `updated` | This invocation recorded release evidence, changing `release_evidence` from NULL |
| `no_op` | The occurrence completed without mutation: the evidence completed without establishing the release, concurrent work had already recorded it, or the local transaction found the scope changed |
| `failed` | A repository examination that the decision required, or a pre-finalization local operation, did not complete. Commit exception or ambiguity is a whole-invocation failure, not this outcome |

The outcomes are not persisted or exposed by an API. Examinations are reused
within one invocation by exact repository identity and data type, with the
R1/R2 consistency fetches and one restart of the shared rules. No response
body, parsed document, cursor, or no-match result is retained across
invocations in PostgreSQL, Redis, or the local filesystem.

Selection retains the expected Ticket, package, track, and Product of each
occurrence, its Ticket CVE and package name, and the sibling Products of its
track. Together these values form the semantic locator passed to the package
mutation boundary after I/O.

Known repository and pre-finalization per-occurrence database failures are
converted to per-occurrence outcomes so that siblings continue.
`SoftTimeLimitExceeded`, `MemoryError`, cancellation, failure to enumerate a
trustworthy candidate set, and unexpected failures that prevent trustworthy
outcomes propagate to the workflow owner.

### Local Mutation and Concurrency

External I/O never runs while a Ticket lock is held. One invocation has two
stages:

1. **Advisory stage.** The `updateinfo` examinations and the advisory
   traversal of every selected occurrence complete before any Ticket lock.
   Each occurrence with a match is then an independent transaction.
2. **Build stage.** The occurrences whose advisory evidence completed without a
   match are evaluated one Product at a time, in ascending code-point order of
   Product CPE. The examinations of one Product, those of the `updateinfo` of
   its sibling Products and of its own `primary`, complete before the
   transactions of its occurrences that established evidence, and those
   transactions complete before the examinations of the next Product begin.

The outcomes of one Product therefore persist even when a later Product fails
or the run ends at its time limit. Each occurrence that established evidence
is an independent caller-owned transaction:

1. reload the occurrence and lock its parent Ticket;
2. verify that its Ticket, CVE, package, track, Product, and Git workflow
   still match the selection;
3. if `release_evidence` is already non-NULL, return a concurrent or
   idempotent no-op;
4. otherwise call `package_service.record_product_release()` with the complete
   semantic locator and the evidence: for `advisory`, the selected UTC issued
   time and advisory ID; for `shipped_build`, no time and the advisory ID of
   the context; and
5. flush the complete occurrence, commit once, and close the session.

`package_service` is the only owner of the mutation, Ticket reconciliation,
and the atomic `product_released` event. A pre-finalization database, audit,
or reconciliation failure rolls back the complete occurrence transaction. If
the Ticket moved to `Ignored` or `Duplicated`, or the occurrence identity
changed, the occurrence returns a successful stale no-op without mutation and
emits one `git_product_release_occurrence_stale` warning. An occurrence
selected while its Ticket was active may complete after the Ticket became
`Resolved`, consistent with the operable-Ticket factual-update contract.

Concurrent periodic, catch-up, or retry invocations serialize on the Ticket
lock. Only the first effective recording mutates or emits an event; later
invocations receive the package service's `no_op` result.

Periodic execution records the metrics of each occurrence when its terminal
outcome is final: a failure or a completion without evidence when the
evaluation decides it, and an update or a no-op of the local transaction
immediately after its commit, before any awaitable post-commit action.
Catch-up has no `FetcherRun` metric. The detector then closes the session and
attempts any Ticket convergence effect registered by
`record_product_release()` before the next occurrence, under the automatic
best-effort policy of `ticket-service.md` (Publication policies): a
`kombu.exceptions.OperationalError` is logged once and absorbed, and every
other publication exception propagates without rollback or reclassification.
A commit exception or ambiguous commit outcome publishes nothing, records no
terminal metric for that occurrence, and ends the invocation. When the commit
succeeded and the publication was lost, the explicit complete Ticket rerun
recovers it; a detector retry cannot republish an occurrence whose evidence is
already committed.

## Irreversibility, Audit, and Observability

The irreversibility of `release_evidence` and `released_at` is defined by
`package_service.record_product_release()`. The detector never attempts to
clear or replace a committed value.

An effective mutation emits exactly one system-attributed `product_released`
event through `package_service`, with the evidence, its time when it has one,
and the advisory ID as its context (`ticket-audit-log.md`). A no-match, a
malformed or retracted advisory, a repository failure, duplicate evidence, and
an idempotent or concurrent no-op create no Ticket audit event and no durable
state. Audit history is never used as current release state.

Operational logging is structured and bounded:

| Event | Level | Frequency and fields |
|---|---|---|
| `git_product_release_repository_failed` | WARNING | Once per failed examination per invocation; `repository`, `data_type`, `affected_occurrence_count` (the selected occurrences of the current stage, and in the build stage of the current Product, whose evaluation needs the examination when it fails), `reason_category`, optional `http_status` |
| `git_product_release_advisories_ignored` | WARNING | At most once per repository and reason category per invocation; `repository`, `reason_category`, `advisory_count` |
| `git_product_release_occurrence_failed` | WARNING | At most once per selected failed occurrence per invocation; `ticket_package_product_id`, `ticket_id`, `fetcher_name`, `repository` (a failed repository, or `null` for a local failure), `reason_category` |
| `git_product_release_occurrence_stale` | WARNING | At most once per selected occurrence per invocation whose local transaction found the Ticket non-operable or the selected scope changed; `ticket_package_product_id`, `ticket_id`, `reason_category` |
| `git_product_release_run_completed` | INFO | Once per periodic invocation, including an empty run, and once per catch-up invocation that selects at least one occurrence; selected, updated, no-match or no-op, and failed occurrence counts |

`reason_category` is a bounded internal value. It distinguishes at least every
failure category of a repository examination
(`../integrations/product-repository-downloads.md`, Examination Outcomes),
malformed advisory, scope changed, Ticket not operable, and database or audit
failure. Logs never include response bodies, XML text, advisory titles or
descriptions, unsafe source values, URLs containing configuration,
credentials, or personal identifiers. Advisory IDs are included only in the
service-owned audit event after full validation.

## Fetcher: `detect_git_product_releases`

| Property | Value |
|---|---|
| Fetcher name | `detect_git_product_releases` |
| Class name | `DetectGitProductReleases` |
| Base class | `BaseFetcher` |
| Description | Reconcile unreleased active-Ticket Product occurrences below Git tracks against validated advisories and shipped builds of the published Product repositories |
| Schedule | Daily at 04:30 UTC (`30 4 * * *`) |
| Source | Anonymous IBS Product download infrastructure (`IBS_DOWNLOAD_BASE_URL`) |
| Scope | Product occurrences without release evidence below Git tracks of active Tickets with a CVE; exclusion, eligibility, affectedness, delivery, EOL, and actionability do not narrow scope |
| Auth | None |
| `participates_in_catch_up` | `True` — custom per-Ticket catch-up |
| Custom settings | No |
| Cursor | None |
| HTTP read timeout | 120 seconds per repository request |
| `default_request_delay` | 0 s — no rate limit is documented for the download front door (`docs/data-sources.md`, Fetcher Registry) |

### Algorithm

`DetectGitProductReleases.execute()`:

1. Select and snapshot the occurrences in [Scope](#scope) with their semantic
   locators, sibling Products, and repository tiers.
2. Advisory stage: reconcile every occurrence under [Advisory
   Evidence](#advisory-evidence), and commit or roll back each matching
   occurrence independently.
3. Build stage: evaluate the occurrences whose advisory evidence completed
   without a match one Product at a time under [Shipped Build
   Evidence](#shipped-build-evidence) and [Local Mutation and
   Concurrency](#local-mutation-and-concurrency), and commit or roll back each
   occurrence that established evidence independently.
4. Continue after known per-occurrence failures; never mutate from a partial
   repository parse.
5. Return normally after mixed outcomes. A whole-run failure that prevents
   trustworthy candidate enumeration or outcomes escapes to `BaseFetcher`.

This state-based complete scan is also first-run, re-enable, and long-gap
recovery. Advisories and builds that predate the Ticket remain discoverable,
and an advisory keeps its original issued time. The detector has no backfill
mode, cursor, temporal window, or persistent cache.

A run that reaches its soft time limit is finalized as `failure` with the
sanitized timeout message of `docs/features/platform/fetcher-infrastructure.md`
(`SoftTimeLimitExceeded` handling convention) and keeps every outcome committed
before it. Every run repeats the complete advisory stage and the build stage
from its first Product. Repeated soft-time-limit failures are the signal for an
administrator to raise `FetcherConfig.run_timeout`
(`docs/features/platform/fetcher-operations.md`).

### Request Delay

The detector spaces every repository HTTP request under the generic
request-delay contract ([fetcher-infrastructure.md, Request
Delay](../platform/fetcher-infrastructure.md#request-delay)): each
`repomd.xml` request, each artifact request, its permitted redirect, and the
requests of a consistency restart. Catch-up applies the class
`default_request_delay`. A request starts only after the preceding
per-occurrence transaction has closed, so no wait occurs while a Ticket lock is
held.

### Catch-Up

`DetectGitProductReleases.catch_up(ticket_id, session)` is a custom non-CVE
catch-up under `fetcher-infrastructure.md` (Per-Ticket Catch-Up). The supplied
session is used only to verify the Ticket and enumerate its occurrences in
[Scope](#scope) after package-tree re-resolution. A missing Ticket, a Ticket
that is not active, a Ticket without a CVE, or no occurrence in scope returns
silently.

Ticket convergence, automatic or through
`POST /api/v1/tickets/{ticket_id}/rerun-reactivation`, dispatches this catch-up
with every registered catch-up (`package-model.md`, Ticket Convergence). A
package addition does not dispatch it: the nightly run observes a new
occurrence, because a fix that a new track carries reaches a Product only with
a later publication.

Catch-up applies the same tiers, validation, stages, per-invocation reuse, and
independent per-occurrence transactions as periodic execution, and records no
`FetcherRun` metric. Partial success returns normally. When every selected
occurrence fails, catch-up raises `FetcherError` with the sanitized message
`"All {failed} Git Product release occurrences failed"`. That exception is not
retryable under `run_catch_up`: repository failures have already been
classified per occurrence, and the daily fetcher retries every occurrence still
without release evidence. Commit exception or ambiguity and non-operational
post-commit publication failure instead end the invocation under [Local
Mutation and Concurrency](#local-mutation-and-concurrency).

### Error Handling

Shared transport retries apply before the detector classifies a request.

| Failure | Behavior |
|---|---|
| A repository examination fails | The examination is logged once with `git_product_release_repository_failed`; each selected occurrence whose decision requires it fails once, whatever the retries, stage, or number of failed repositories |
| A pre-finalization local failure | That occurrence fails and its transaction rolls back |
| Commit exception or ambiguity, cancellation, `SoftTimeLimitExceeded`, or `MemoryError` | The invocation ends; the current occurrence receives no terminal outcome |
| The candidates cannot be enumerated | `FetcherError("Failed to enumerate Git Product release candidates")` |

Unexpected escaping exceptions use the shared `BaseFetcher` sanitization. Raw
upstream data and internal URLs never enter the public
`FetcherRun.error_message`. A failed occurrence keeps its state, and the next
run evaluates it again; no retry, checkpoint, or failure record is added.

### Metrics and Run Status

The work unit is one distinct selected occurrence. Repository reuse does not
combine occurrences into one unit.

| Mapping | Exact behavior |
|---|---|
| Selected | Each distinct occurrence in [Scope](#scope), once |
| Succeeded | `record_succeeded()` once for every terminal `updated` or `no_op` outcome, including a complete evaluation without evidence, an already-released concurrent race, and a stale scope |
| Failed | `record_failed()` once for every terminal `failed` occurrence. Commit exception or ambiguity produces no terminal metric |
| Created | Never; the detector creates no domain record |
| Updated | `record_updated()` once for an occurrence whose release evidence this invocation recorded, whatever its kind |
| Excluded before selection | Occurrences with release evidence, occurrences below IBS tracks, occurrences below inactive Tickets, and occurrences whose Ticket has no CVE |

Fetcher status follows the shared `BaseFetcher` precedence: mixed outcomes
produce `partial`, all failed outcomes produce `failure`, and no failures
produce `success`, including an empty run.

## Testing Requirements

Implementation tests must cover the Testing Requirements of
`../integrations/product-repository-downloads.md` for both data types,
including zstd and `sha512`, and:

1. **Selection**: active Tickets with a CVE only; release evidence already
   recorded; excluded, EOL, ineligible, and final-track occurrences included;
   an occurrence below an IBS track excluded, also of a Product that has an
   occurrence below a Git track; and more selected Git tracks than the
   database driver binds as parameters of one statement, each enumerated
   with its sibling Products and repository tiers, periodically and for one
   Ticket.
2. **Product repositories**: `SUSE:Products:` and `SUSE:Updates:` names, the
   `/product` and `/update` roots, rejected names, current-first and
   historical-fallback order, architecture ordering, and a Product without a
   repository.
3. **Examinations**: HTTP 404 for `repomd.xml` for both data types, no
   `updateinfo` entry as no advisory, no `primary` entry as a failure, a zstd
   and a gzip artifact, and one examination per repository and data type per
   invocation, shared by several occurrences and Products.
4. **Advisory evidence**: exact CVE and source-package match; binary entries,
   non-security, retracted, and malformed advisories; the earliest issued time
   and the ID tiebreak in the first matching repository; a match in a
   historical repository; a failed repository before a match, failing the
   occurrence without a shipped build evaluation; the occurrences of one
   Product below two Git tracks, each recording the same advisory.
5. **Shipped build evidence**: a Product without `updateinfo` that ships the
   build of a track advisory issued after, at, and before the fix time; a
   Product whose own advisories name the package but not the CVE; a
   recommended advisory as the publisher of the build; the fix time from the
   earliest of several siblings; an excluded or released sibling; no track
   advisory naming the CVE, without a primary request; exact whole-name
   comparison; the first matching `primary` in the examination order deciding,
   with the context advisory of its shipped builds and its tiebreak; a failed
   sibling or primary examination beside a match recording the evidence, and
   without a match failing the occurrence with the first failed examination in
   the examination order; a match in one architecture only; flavors: a
   Product that ships only a flavor build listed in a track advisory with the
   version and release of its entry named after the package, and one listed
   only in another sibling advisory with the issued time of a track advisory,
   each with that advisory as context; a source entry with the version and
   release of the package but in an advisory with another issued time, one
   with the issued time but another version or release, and one of a track
   advisory issued before the fix time, none of which qualifies; a failed
   sibling examination that holds only the flavor advisory, failing the
   occurrence without a match.
6. **Evidence order**: no shipped build evaluation after an advisory match or
   an incomplete advisory evaluation.
7. **Transactions**: one transaction per occurrence, the stage and Product
   order, committed outcomes surviving a later failure or soft time limit, no
   request while a Ticket lock is held, mutation, audit, and reconciliation
   atomicity, rollback of a pre-finalization failure, a Ticket that became
   `Ignored`, `Duplicated`, or `Resolved`, a changed scope, and concurrent
   first-write idempotency for both kinds of evidence; commit exception or
   ambiguity as a whole-invocation failure; post-commit convergence
   publication with broker-operational absorption.
8. **Fetcher**: exact metrics and run statuses, the empty run, the soft time
   limit, a failed enumeration, the request delay before every repository
   request after the first in a run, including a redirect and the requests of
   a consistency restart, the class value in a catch-up, no wait for a zero
   delay, and no wait while a Ticket lock is held.
9. **Catch-up**: Ticket convergence dispatching it, no dispatch on package
   addition, silent return for a missing, inactive, or CVE-less Ticket and for
   no occurrence, partial success, and the all-failed `FetcherError`.
10. **Observability**: every structured log event and its frequency, bounded
    reason categories, sanitized public errors, exactly one service-owned
    audit event per recorded evidence, and none for every non-mutating
    outcome.

Contract tests use sanitized fixtures of the `repomd.xml`, `updateinfo`, and
`primary` documents of Product repositories of Git tracks, captured from a live
verification. Hostile documents and failure shapes that no live fixture
represents use synthetic fixtures.

## External Contract Verification Status

The repository, HTTP, compression, and document shapes of the Product
repositories of Git tracks, verified on 2026-12-29, are recorded in
`../integrations/product-repository-downloads.md` (External Contract
Verification Status). Sanitized read-only verification on 2026-12-28 and
2026-12-29, against SMELT, the Product catalog, the download front door, and
the IBS API, established the evidence:

- **Catalog.** The 27 Products that SMELT lists below Git codestreams and that
  were examined had only `SUSE:Products:` associations, 99 in total, one per
  architecture.
- **Advisories.** Every one of 6,702 advisories of SUSE Linux Enterprise Server
  16.0 and 16.1 and SUSE Linux Micro 6.0, 6.1, and 6.2 for x86_64 matched an
  update of the Git codestreams by its incident number, and named the same CVEs
  in all but two. Advisory IDs are a Product prefix and an incident number,
  such as `SUSE-SLES-16.0-379`. The 21 kernel advisories of SUSE Linux
  Enterprise Server 16.0 have a `kernel-source` source entry; real-time kernel
  advisories of SUSE Linux Micro 6.0 and 6.1 name `kernel-source-rt`.
- **Times.** The latest advisory of SUSE Linux Enterprise Server 16.0, issued
  on 2026-12-20, was published by a release request accepted on 2026-12-24.
  The IBS API records each accepted release request into a Product project,
  but not which one first published a given advisory.
- **Shipped builds.** Of the 28,079 pairs of a package and a CVE that a stable
  security advisory of SUSE Linux Enterprise Server 16.0 fixes and whose
  package SUSE Linux Enterprise Base Container Images 16.0 ships, 28,050 had a
  shipped build that a stable advisory of the Server published no earlier than
  the first advisory of the fix; the build of that first advisory itself was
  shipped for 4,185. The other 29 pairs belonged to two packages. Under the
  Updateinfo Document contract, which these track advisories must pass, 27,955
  pairs have the evidence: 146 `recommended` and 6 `optional` advisories of the
  Server have an empty `references` and are invalid, and they were the only
  publishers of a shipped build for 95 pairs of 18 packages, which therefore
  stay without evidence. A sanitized capture of the 2026-12-29 Container Images
  repository (`repomd.xml` without `updateinfo`, and its `primary`) and of the
  Server advisories of one package whose build a `recommended` advisory
  published are retained as contract fixtures.
- **First shipment.** SUSE Linux Enterprise Server 16.1 shared one source RPM
  file name with 16.0. Of the pairs that an advisory of 16.0 fixes and whose
  package 16.1 ships, 30,620 had no advisory of 16.1.

A further sanitized read-only verification on 2026-12-30 covered the flavors,
over the SMELT sweep of the 11 Git codestreams whose packages carry CVE fixes,
the `updateinfo` of the 127 `SUSE:Products:` repositories of their Products,
and one `primary` per Product. A pair is one track and one CVE that a stable
security track advisory names, per Product:

- **Flavors.** The advisories of SUSE Linux Enterprise High Availability
  Extension 16.0 and 16.1 and SUSE Linux Micro Extras 6.0, 6.1, and 6.2 name
  the kernel only through `kernel-default`, `kernel-64kb`, `kernel-syms`,
  `kernel-obs-build`, or `kernel-rt`, with the version and release of the
  `kernel-source` entry of the advisories of the same update in SUSE Linux
  Enterprise Server and SUSE Linux Micro, and with the same issued time. The
  flavors that SUSE Linux Micro Extras 6.1 ships appear only in the advisories
  of Extras itself, with the issued time of the SUSE Linux Micro advisory of
  the same update. The same shape was found for
  `kernel-source-rt` (`kernel-rt`), `krb5` (`krb5-mini`), `velociraptor`
  (`velociraptor-client`), `dpkg` (`update-alternatives`), `u-boot`
  (`u-boot-rpiarm64`), and `pgvector` (`postgresqlNN-pgvector`).
- **Effect.** The flavor builds gave `shipped_build` evidence to 62,801 of the
  62,961 pairs without evidence of the Products above, SUSE Linux Enterprise
  Server for NVIDIA 16.1, SUSE Linux Micro 6.0 and 6.2, and SUSE Linux
  Enterprise Base Container Images 16.0, through a flavor of the package in
  every pair but one (Builds of one version and release). For the remaining
  pairs, the Product ships no flavor build of the package. Restricting the
  builds to the entries of the track advisory itself left SUSE Linux Micro
  Extras 6.1 and `krb5` without evidence; counting every source entry of a
  track advisory gave evidence to at least 62 more pairs through builds of
  other packages of the same updates; and comparing the version and release
  across issued times matched different kernel builds that share a release.
- **Fixtures.** Sanitized captures of the advisories of two kernel updates in
  SUSE Linux Micro 6.1 and its Extras, of one in SUSE Linux Enterprise Server
  16.0 and High Availability Extension 16.0, and of the flavor builds that the
  `primary` of Extras 6.1 and of High Availability Extension 16.0 ship, are
  retained as contract fixtures.

An end-to-end run on 2026-12-30, against a throwaway database with the real
Product catalog and read-only toward every external source, covered at least
one released CVE in each of the 11 Git codestreams whose packages carry CVE
fixes; the other 10 hold only release packages, and none of their sampled
changelogs names a CVE. Every Product occurrence below a fixed track received
`advisory` or `shipped_build` evidence, except the cases of the Accepted
Limitations Fix before the Product's first shipment and Products without an
advisory of the fix, and the Products that ship the kernel only through its
flavors, whose builds that run did not yet count. One more Product had not yet
published the fix. An update of several packages recorded `advisory` evidence
for a package whose own changelog does not name the CVE (Updates of several
packages). A second run recorded nothing.

A repeated end-to-end run of the kernel case on 2026-12-30, with the flavor
builds, recorded `shipped_build` for SUSE Linux Enterprise High Availability
Extension 16.0 and 16.1 and SUSE Linux Micro Extras 6.0, 6.1, and 6.2 below
each of their tracks, and the Ticket reached `Resolved` without an exclusion or
override of a Product. A second run selected no occurrence.

No hostile document was observed. A change to a consumer of these responses
freshly verifies representative live responses and retains sanitized fixtures
as required by `docs/conventions.md` (External Integration Contract
Verification). A live response that contradicts a consumed field is a
specification gap, resolved in this specification or, for a repository
document, in `../integrations/product-repository-downloads.md`, before the
consumer changes.

## Cross-references

- `docs/features/packages/package-model.md` — release dimension, workflow
  applicability, and Ticket convergence
- `docs/features/packages/git-track-release-detection.md` — track release of
  Git tracks and the tracks that serve the same Products
- `docs/features/packages/ibs-product-release-detection.md` — the IBS
  equivalent, repository qualification, and traversal order
- `docs/features/integrations/product-repository-downloads.md` — download
  origin, HTTP, redirect, integrity, compression, resource, and XML rules, and
  the `updateinfo` and `primary` documents
- `docs/features/packages/product-catalog.md` — ProductRepository current and
  historical associations
- `docs/features/packages/package-service.md` — `record_product_release()`,
  the sole release mutation and audit owner
- `docs/features/tickets/ticket-audit-log.md` — `product_released` event
  payload
- `docs/features/tickets/ticket-deadlines.md` — the `qa` milestone
- `docs/features/platform/fetcher-infrastructure.md` — BaseFetcher lifecycle,
  metrics, status, request delay, and catch-up
- `docs/data-model.md` — `TicketPackageProduct.release_evidence` and
  `released_at`
- `docs/data-sources.md` — the download front door and the Fetcher Registry
- `docs/configuration.md` — `IBS_DOWNLOAD_BASE_URL`
