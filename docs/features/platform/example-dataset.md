# Example Dataset

## Purpose

Provide a documented, repeatable way to load a Sentinel backend with a
fictional dataset, so that Sentinel and the web UI developed in the separate
`sentinel-aura` repository (`docs/architecture.md`, System Boundary) can be
developed, tested end to end, and shown in screenshots without real data and
without access to any external data source.

The `sentinel example-data load` command loads the dataset. It is part of the
published image, so a backend started from any release that provides it can be
loaded with the dataset of that release (`docs/deployment.md`, Loading the
Example Dataset). The command runs Sentinel's own service operations: every
state, derived value, and audit event of the dataset arises as it would in
real use and follows the rules of the release that loads it.

The dataset is for local development and test environments only. It MUST NOT
be loaded into a staging or production database (Security Considerations).

## Scope

This specification defines the command, the rules of a load, the service that
performs it, and the content of the dataset.

Out of scope:

- historical timestamps: every persisted creation, update, and audit time is a
  time of the load, except the creation times of the aged Tickets and the
  times of the earlier fetcher runs (Time Base);
- API keys, sessions, external users, and IBS track release checkpoints;
- loading into a database that holds data, and resetting or removing the
  dataset: a dataset backend is recreated from a new database;
- an API operation (No API Operation).

## Related Specifications

| Spec | Relationship |
|---|---|
| `docs/conventions.md` (CLI Conventions; Example Data in Documentation) | Output contract of the command; fictional-data rule that the dataset follows |
| `docs/features/platform/cli-infrastructure.md` | Shared CLI mechanism. Steps and Transactions below is an explicit exception to its one-transaction rule for mutating workflows |
| `docs/features/identity/user-service.md` | `create_user()` and `deactivate_user()` |
| `docs/features/platform/system-settings.md` | `update_default_cvss_version()` |
| `docs/features/platform/fetcher-infrastructure.md` (FetcherConfig; Data Model, FetcherRun) and `docs/features/platform/fetcher-operations.md` (`update_fetcher_config`) | Fetcher configuration bootstrap and disabling; the run records of Fetcher Runs |
| `docs/features/packages/product-catalog.md` (Catalog Publication Boundaries) | Product, lifecycle, and threshold publication |
| `docs/features/packages/maintained-package-names.md` (Publication Boundary) | Package name publication |
| `docs/features/tickets/cve-service.md` and `docs/features/tickets/ticket-references.md` | CVE ingestion, CVE source records (`record_source_status()`), and automatic and manual references |
| `docs/features/platform/cve-record-parser.md`, `docs/features/tickets/cve-sync-ghsa.md`, and `docs/features/tickets/cve-sync-osv.md` | The fields that each affected-version scope carries (Affected Versions) |
| `docs/features/tickets/cna.md` | CNA metadata (`update_cna_metadata()`) and the auto-ignore policy (`set_cna_auto_ignore()`) |
| `docs/features/tickets/ticket-deadlines.md` | The due dates and current phases of the Aged Tickets and the Embargoes |
| `docs/features/tickets/ticket-service.md`, `docs/features/tickets/ticket-mutations.md`, and `docs/features/tickets/ticket-priority.md` | Ticket creation, assignment, ignore, duplicate, confidentiality, coordinated release date, access grants, SUSE assessments, automatic priority and its basis, and priority override |
| `docs/features/packages/package-service.md` | Package records, track status, exclusions and restorations, eligibility override, and Product release |
| `docs/features/packages/ibs-submission-tracking.md` (Trusted Observation Application) | IBS request evidence and delivery status |
| `docs/features/packages/git-track-release-detection.md` (Trusted Observation Application) | Pull requests, delivery status, and fixes of Git tracks |
| `docs/features/packages/git-product-release-detection.md` (Release Evidence) | The shipped build and shipped changelog evidence of Products of Git tracks |
| `docs/features/platform/testing-strategy.md` (Mandatory Test Scenarios → Example Dataset) | Load and coverage tests that keep the dataset aligned with Sentinel |
| `docs/deployment.md` (Loading the Example Dataset) | Operator procedure for the published image and a local checkout |

## Command

### `sentinel example-data load`

Loads the example dataset into a newly created database.

```
sentinel example-data load
```

**Parameters**: none.

**Prerequisites**: the database is newly created and migrated to the head
revision (`alembic upgrade head`), and no other Sentinel process has run
against it. PostgreSQL is reachable and the application settings are valid
(`docs/configuration.md`). The command uses no Redis, Celery broker, or
network access.

**Behavior**:

1. Delegates to `example_dataset.load_example_dataset()` (Service), which first
   applies the Empty-Database Guard. If the database is not empty, prints to
   stderr `Error: The database is not empty. The example dataset loads only
   into a newly created database.` and exits with code 1. Nothing is written.
2. Loads the dataset in the seven steps of Steps and Transactions and reports
   each step on stdout with the fail-fast step report of `docs/conventions.md`
   (Multi-Step Reporting): `✓ {step}` after a step completes.
3. If a step fails, prints `✗ {step}: {reason}` for it and
   `— {step} not attempted (aborted due to previous error)` for each later
   step. `{reason}` is the message of a service exception, and otherwise the
   exception class name. When at least one operation was committed before the
   failure, it then prints to stderr `Warning: The database holds part of the
   example dataset. Recreate the database before loading it again.` The
   exception then reaches the shared exception mapper
   (`docs/features/platform/cli-infrastructure.md`, Error Handling & Exit Code
   Mapping), which prints `Error: {message}` and exits with code 1 for a
   service exception and with code 2 otherwise.
4. After the last step, prints `Loaded the example dataset.` to stdout and
   exits with code 0.

Example output of a successful load:

```
✓ Users
✓ System settings
✓ Fetchers
✓ Product catalog
✓ Package names
✓ CVEs and tickets
✓ Ticket work
Loaded the example dataset.
```

**Idempotency**: Not idempotent (by design). A load changes an empty database
into a dataset backend; a repeated invocation fails the Empty-Database Guard
with exit code 1 and changes nothing. Recognizing a complete earlier load as an
already reached state would require persisted load state, which the dataset
does not need: a dataset backend is recreated, not reloaded.

**Exit codes**: 0 on success; 1 when the database is not empty or a service
exception fails a step; 2 when the database is unreachable, the settings are
invalid, or another exception fails a step; 130 and 143 on `SIGINT` and
`SIGTERM` (`docs/features/platform/cli-infrastructure.md`, Signal Handling).
An interrupted load leaves the operations committed before the interruption in
place, as a failed step does.

**Output channels**: the step report and the final confirmation on stdout;
the partial-dataset `Warning:` and every `Error:` message on stderr.

### No API Operation

The load has no API operation. It requires an empty database, in which no
user exists who could authenticate to call an endpoint: every mutation
endpoint other than sign-in requires an authenticated user, and sign-in
requires an existing user. Like the creation of the first
administrator (`docs/features/identity/user-management.md`, CLI Commands), it
is a bootstrap operation that requires shell access to the image. Every
operation that the dataset performs exists for consumers through its own API
operation or system process; the load adds no consumer capability.

## Loading Rules

### Empty-Database Guard

Before any write, the service reads whether any `User`, `Ticket`, `CVE`, or
`Product` row exists. The database is empty when none exists. Other tables are
not checked: the system-setting rows that the migrations seed and the fetcher
configuration rows that a process startup creates hold no domain data.

The guard protects a database that holds data from receiving the dataset and
its known credentials. It does not prove that the database is newly created:
the Ticket identifiers of the dataset (Tickets) are guaranteed only for a
newly created database, as Prerequisites requires.

### Steps and Transactions

A load runs these steps in this order:

| Step | Content |
|---|---|
| `Users` | Users |
| `System settings` | System Settings |
| `Fetchers` | Fetchers, with the earlier runs of Fetcher Runs and CVE Source Records |
| `Product catalog` | Product Catalog |
| `Package names` | Maintained Package Names |
| `CVEs and tickets` | CVEs, the last run of `sync_nvd_cves` and the CVE source records of Fetcher Runs and CVE Source Records, the metadata and policy of CNAs, and the creation of every Ticket (Tickets) |
| `Ticket work` | The Ticket work of Tickets, Packages, Tracks, and Maintainers, IBS Requests, Git Pull Requests, and References, then the aging and the coordinated release date of Aged Tickets |

Each operation of a step — one call of a service function named in Dataset
Content; one write of the load named in Fetcher Runs and CVE Source Records or
in Aged Tickets, together with the service call that the same operation names
there; or for an ingestion its `upsert_cve()` call together with its
`upsert_references()` call (CVEs) — runs in its own session and transaction,
which the load commits before the next operation begins. The load writes the
run records and the creation times of the aged Tickets itself, because no
service operation records a run without executing its fetcher or changes the
creation time of a Ticket; these writes stand for the time that a real
installation spends before the state of the dataset, and change nothing else.
The three catalog publications commit their own transactions
(`docs/features/packages/product-catalog.md`, Catalog Publication
Boundaries), and so does the package name publication
(`docs/features/packages/maintained-package-names.md`, Publication
Boundary). One transaction per operation is the granularity of the API
request or fetcher work unit that each operation stands for: each transaction
follows the ordinary lock order of its operation, and the operations receive
distinct, increasing timestamps. This is an explicit exception to the rule
that a mutating CLI workflow owns one transaction
(`docs/features/platform/cli-infrastructure.md`, Database Session
Management).

A failed or interrupted operation rolls back its own transaction. The
operations committed before it remain: once one has been committed, the
database holds part of the dataset and the Empty-Database Guard refuses
another load. Recovery is to recreate the database; the load provides no
resume or cleanup.

Concurrent loads into the same database are not supported. The first
operation of the `Users` step creates the same user in every load, so when two
loads pass the guard together, at most one proceeds past that operation; the
other fails at it with `UserConflictError` and has committed nothing.

### Attribution

The load performs no authentication and no capability check. It calls each
service in the way that the actor named in Dataset Content reaches it in real
use:

- A user-attributed operation passes the named dataset user as the acting
  user, with that user's consumer caller context: its identity and its
  effective scope (`docs/features/identity/rbac.md`). The user stands for the
  authenticated caller of the corresponding API operation and holds the
  capability that the operation requires (Predefined Roles). The services
  apply their own guards, including locked-current Ticket accessibility under
  that scope.
- A system operation passes no acting user and uses the service's system
  caller context. It stands for the system process that performs it in real
  use: CVE ingestion by the fetcher of the source that the data represents,
  a single-CVE fetch of a CVE source, CNA metadata synchronization, Product
  catalog synchronization, maintained package name synchronization, IBS
  request reconciliation, IBS track and Product release detection, and Git
  track and Product release detection.
- A run record of Fetcher Runs and CVE Source Records stands for the record
  that a scheduled run of its fetcher writes
  (`docs/features/platform/fetcher-infrastructure.md`, BaseFetcher Base
  Class); it names no user.
- The first administrator is created without an acting user, as the
  bootstrap command `sentinel manage-user create` creates it.

Every audit event therefore names the dataset user or the system actor of its
operation. Recording a dataset user as the actor of an operation that a CLI
process performs is the explicit exception to the actor rule of
`docs/features/platform/audit-trail-infrastructure.md` (Actor Field) for the
example dataset load.

The loader also stands in for the external sources and system processes of a
real installation. Where a specification names a source or process as the
origin of a fact or event — SMELT for package trees, maintainers, and the names
of maintained packages, an advisory in `updateinfo.xml`, an IBS track release,
a release build that a Product's pool ships, a codestream GA project, a
build that a Product's repositories ship, or the changelogs of those builds
for a Product release, a fetcher for
an external identifier, the CVE Program CNA list for the name, types, and scope
of a CNA, IBS for request evidence, or `src.suse.de` for pull requests — a
dataset backend holds the same fact or event with fictional data from the
loader.

### Isolation

A load performs no network I/O, uses no Redis or Celery broker, and runs no
post-commit effect:

- Every operation is a database operation of its service. Before committing an
  operation whose transaction it owns — every operation except the
  publications of Steps and Transactions that commit their own transactions,
  which register none — the load verifies that the transaction registered no
  post-commit effect (`docs/conventions.md`, Caller-Owned Service
  Transactions), including no Ticket convergence effect
  (`docs/features/tickets/ticket-mutations.md`, Transaction-Local Ticket
  Convergence Registration). A registered effect is a defect of the dataset:
  the operation rolls back, discarding the effect, and the load raises
  `ExampleDatasetEffectError`, which fails the step.
- The dataset is built so that no operation registers one. Every fetcher
  except `sync_nvd_cves` is disabled before the first CVE or Ticket exists,
  and `sync_nvd_cves` after its last run and before the first manual Ticket
  creation (Fetchers), so a manual creation with a CVE finds no eligible
  source for its freshness refresh (`docs/features/tickets/ticket-service.md`,
  create_ticket, step 13); an ingestion prepares no freshness refresh. No
  operation regresses a `Resolved` Ticket or exits the manual zone. Package
  records are created through `add_package_records()`, which registers no
  catch-up.
- The post-commit steps of the fetchers that own the catalog publications —
  Product catalog backfill and threshold eligibility recalculation — are not
  performed: no Ticket exists when the catalog is published.
- The RedBeat propagation that `update_fetcher_config()` returns is not
  applied. Celery Beat, started after the load, builds its schedule from
  PostgreSQL, where every fetcher is disabled
  (`docs/features/platform/fetcher-infrastructure.md`, Startup
  Reconciliation).
- No ingestion builds the post-ingest package-candidate handoff that a
  fetcher passes to `commit_and_dispatch()`
  (`docs/features/tickets/cve-service.md`, Post-Commit Package-Candidate
  Handoff): the package records of the dataset come from Packages, Tracks, and
  Maintainers, so its affected versions resolve no package.
- The session-cache purge that follows `deactivate_user()`
  (`docs/features/identity/user-service.md`, `deactivate_user()`) is not
  performed: the deactivated dataset user has never signed in, so the
  deactivation invalidates no session and returns no session to purge.

The `Fetchers` step first creates the configuration of every fetcher in the
production fetcher registry, the registry that the API populates, through
`bootstrap_fetcher_configs()`. A fetcher that a later Sentinel version
registers is created enabled when the processes of that version start; each
version is therefore loaded into a new database.

### Time Base

The load captures its load instant `T`, in UTC, once before the guard, and its
load date `D`, the UTC calendar date of `T`. Every relative date and time in
Dataset Content is computed from them: `T − 3d` is three days before the load
instant, and `D + 365` is 365 days after the load date.

The persisted creation, update, and audit timestamps, and the time at which
each priority override was set (Priorities), are the database times of the
operations, shortly after `T`. The load backdates only two kinds of value,
so that a dataset backend shows past due dates and a run history:

- the creation time of each aged Ticket, which the `Ticket work` step sets to
  `T − a` days for its age `a` (Aged Tickets); and
- the times of the earlier fetcher runs, which lie before `T` (Fetcher Runs
  and CVE Source Records).

The audit events of an aged Ticket keep the times of the load, because audit
history is never rewritten
(`docs/features/platform/audit-trail-infrastructure.md`, Immutability): the
history of an aged Ticket begins after its creation time. Remediation
deadlines, which derive from the Ticket creation time, advance with the age of
the dataset (`docs/features/tickets/ticket-deadlines.md`); the deadlines of
`SNTL-18` and `SNTL-29`, which are not aged, and of the aged `SNTL-27` also
derive from their coordinated release dates `T + 14d`, `T + 21d`, and `T − 2d`
(Embargoes). After a load the due date of the current phase of each aged
Ticket is already past, and further due dates pass as the dataset ages. The
lifecycle dates of Product Catalog keep every listed lifecycle phase during
the first 180 days from `D`.

## Service

### `load_example_dataset()`

Module: `backend/app/services/example_dataset.py`. The dataset is static data
of this module, fixed for each release.

```python
async def load_example_dataset(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    progress: ExampleDatasetProgress | None = None,
) -> None:
```

The function is a service-owned orchestration boundary
(`docs/conventions.md`, Caller-Owned Service Transactions): it receives the
session factory, not a session, and opens one session for the guard and one
for each operation. `progress` receives the start and the completion of each
step, which the command turns into its step report; its concrete form is an
implementation choice.

**Q2 (guards)**: the Empty-Database Guard, before any write. A non-empty
database raises `ExampleDatasetNotEmptyError`.

**Q3 (behavior)**: captures `T` and `D`, applies the guard, imports the
production fetcher registry, then performs the steps of Steps and Transactions
with the operations, attribution, and values of Dataset Content, under
Isolation. A failure stops the load at the failing operation.

**Q4 (audit events)**: none of its own. The delegated services create the
events that Audit Trails summarizes.

**Q5 (re-invocation)**: not idempotent; after a load that committed at least
one operation, a repeated invocation raises `ExampleDatasetNotEmptyError` and
writes nothing.

**Q6 (exceptions)**: `ExampleDatasetNotEmptyError` and
`ExampleDatasetEffectError`; every exception of a delegated service and every
database exception propagate unchanged.

### Service Exceptions

`ExampleDatasetServiceError` inherits from `ServiceError`, and every
module-owned exception inherits from it. No exception of this module reaches
an API handler.

| Exception | Raised when | Handling |
|---|---|---|
| `ExampleDatasetNotEmptyError` | The database is not empty (Empty-Database Guard) | The command prints its guard error and exits with code 1 |
| `ExampleDatasetEffectError` | An operation of the load registered a post-commit effect | The operation has rolled back; the command reports the failed step, prints `Error: An operation of the example dataset registered a post-commit effect.`, and exits with code 1 |

## Dataset Content

Every personal, CVE, product, package, track, request, incident, advisory, and
reference identifier of the dataset is fictional
(`docs/conventions.md`, Example Data in Documentation), within the formats
that Sentinel enforces. Email addresses and URLs use the `example.com` domain,
which RFC 2606 reserves. An optional input or payload field that this section
does not give a value is omitted, so the service applies its default.

### Credentials

Every dataset user has the local password `example-dataset-password`. The
password is fixed, public, and the same in every release, so that a developer
and an automated test can sign in through local authentication
(`docs/features/identity/local-authentication.md`). SSO is not available on a
dataset backend: it matches only external users
(`docs/features/identity/sso-authentication.md`, Identity Mapping), and every
dataset user is a local user.

### Users

| Username | Full name | Email | Roles | Active | Bot |
|---|---|---|---|---|---|
| `jdoe` | John Doe | `john.doe@example.com` | `admin` | Yes | No |
| `asmith` | Alice Smith | `alice.smith@example.com` | `vulnerability_analyst` | Yes | No |
| `bwilson` | Bob Wilson | `bob.wilson@example.com` | `vulnerability_analyst` | Yes | No |
| `cwhite` | Carol White | `carol.white@example.com` | `restricted_analyst` | Yes | No |
| `dbrown` | Dave Brown | `dave.brown@example.com` | none | Yes | No |
| `eblack` | Eve Black | `eve.black@example.com` | `vulnerability_analyst` | No | No |
| `security-scanner` | Security Scanner | `security-scanner@example.com` | `restricted_analyst` | Yes | Yes |
| `ghill` | Grace Hill | `grace.hill@example.com` | none | Yes | No |
| `hgray` | Hannah Gray | `hannah.gray@example.com` | none | Yes | No |

Operations of the `Users` step, in this order:

1. `create_user()` for `jdoe`, without an acting user.
2. `create_user()` for `asmith`, `bwilson`, `cwhite`, `dbrown`, `eblack`,
   `security-scanner`, `ghill`, and `hgray`, in this order, by `jdoe`. Every
   role has the `_manual` origin, and `security-scanner` is created with
   `bot = true`.

The Ticket work deactivates `eblack` after `eblack` takes `SNTL-9` and ignores
`SNTL-17` (Tickets).
`dbrown` and `ghill` hold no role: users without roles who maintain packages
(Packages, Tracks, and Maintainers). `hgray` is the reader of the dataset, the
read-only profile of `docs/features/identity/rbac.md` (Authenticated): a user
without roles who maintains no package, holds no access grant, and has no
Ticket work, so `hgray` sees the 29 Tickets that are not confidential, no
confidential Ticket, and empty maintainer workbenches. `security-scanner` is a
bot account (`docs/features/identity/user-management.md`, Bot Accounts) whose
Ticket work lets a client show an automated action in a Ticket audit log. No
dataset user has a picture URL (`avatar_url` is `null`,
`docs/features/identity/user-avatars.md`): a fictional URL on Slack's image
host would load no picture, which a client treats like `null`, and the load is
not one of the writers of the field.

### System Settings

Operations of the `System settings` step: `update_default_cvss_version()` by
`jdoe`, first from `3.1` to `4.0`, then from `4.0` back to `3.1`. The dataset
therefore uses the default version `3.1` and records two setting changes. No
CVE exists yet, so the changes need no recalculation.

### Fetchers

Operations of the `Fetchers` step:

1. `bootstrap_fetcher_configs()` (Isolation).
2. One write of the earlier runs of Fetcher Runs and CVE Source Records.
3. `update_fetcher_config()` with `enabled = false` by `jdoe`, for every
   registered fetcher except `sync_nvd_cves`, in ascending order of fetcher
   name.

The `CVEs and tickets` step disables `sync_nvd_cves` the same way after its
last run (CVEs). Every fetcher is disabled after the load.

### Product Catalog

| CPE | Name | Version | Display name | Repository | Lifecycle dates | Phase | CVSS threshold |
|---|---|---|---|---|---|---|---|
| `cpe:/o:example:fles:16.0` | `FLES` | `16.0` | Fictional Linux Enterprise Server 16.0 | `SUSE:Updates:FLES:16.0:x86_64`, `SUSE:Products:FLES:16.0:x86_64` | FCS `D − 365`, GS end `D + 1825` | `general_support` | none |
| `cpe:/o:example:fles:15:sp7` | `FLES` | `15-SP7` | Fictional Linux Enterprise Server 15 SP7 | `SUSE:Updates:FLES:15-SP7:x86_64` | FCS `D − 730`, GS end `D + 365` | `general_support` | none |
| `cpe:/o:example:fles-ltss:15:sp5` | `FLES-LTSS` | `15-SP5` | Fictional Linux Enterprise Server LTSS 15 SP5 | `SUSE:Updates:FLES-LTSS:15-SP5:x86_64` | FCS `D − 1460`, GS end `D − 365`, ES end `D + 730` | `extended_support` | `7.0` |
| `cpe:/o:example:fles-ltss:15:sp4` | `FLES-LTSS` | `15-SP4` | Fictional Linux Enterprise Server LTSS 15 SP4 | `SUSE:Updates:FLES-LTSS:15-SP4:x86_64` | FCS `D − 1825`, GS end `D − 730`, ES end `D − 30`, RS end `D + 365` | `reactive_support` | none |
| `cpe:/o:example:fles:15:sp3` | `FLES` | `15-SP3` | Fictional Linux Enterprise Server 15 SP3 | `SUSE:Updates:FLES:15-SP3:x86_64` | FCS `D − 2555`, GS end `D − 1460`, ES end `D − 365` | `eol` | none |
| `cpe:/o:example:fles:17.0` | `FLES` | `17.0` | Fictional Linux Enterprise Server 17.0 | `SUSE:Updates:FLES:17.0:x86_64`, `SUSE:Products:FLES:17.0:x86_64` | FCS `D + 180`, GS end `D + 2000` | `pre_release` | none |
| `cpe:/o:example:fles-micro:6.2` | `FLES-Micro` | `6.2` | Fictional Linux Enterprise Micro 6.2 | `SUSE:Updates:FLES-Micro:6.2:x86_64` | none | unavailable | none |

FCS is the first customer shipment, GS the General Support, ES the Extended
Support, and RS the Reactive Support of
`docs/features/packages/product-catalog.md` (Product Lifecycle Phases).

Operations of the `Product catalog` step, each a system operation that stands
for its synchronization fetcher:

1. Product publication of the seven Products, each with the repositories above,
   as one snapshot at `T`. `SUSE:Products:FLES:17.0:x86_64` is the pool
   repository of `Server 17.0`, which holds its upcoming first customer
   shipment (`docs/features/packages/ibs-product-release-detection.md`, Product
   GA Evidence and its Pool contents limitation), and
   `SUSE:Products:FLES:16.0:x86_64` the Product repository of `Server 16.0`
   whose builds Git Product release detection reads
   (`docs/features/packages/git-product-release-detection.md`, Changelog
   Builds).
2. Lifecycle publication of the dates above for the six Products that have
   them.
3. Threshold publication of the one threshold above.

The rest of this document names each Product by its display name without the
`Fictional Linux Enterprise` prefix, for example `Server 15 SP7`.

### Maintained Package Names

The operation of the `Package names` step is one system operation that stands
for `sync_smelt_packages`: the package name publication
(`docs/features/packages/maintained-package-names.md`, Publication Boundary)
of these 30 names as one snapshot:

- the name of every package of Packages, Tracks, and Maintainers, the 27
  names from `fictional-bind` to `fictional-zlib`; and
- three names that no Ticket holds: `fictional-openssl-3`,
  `libfictional-openssl`, and `Fictional-ImageTool`.

A client can therefore exercise the search of maintained packages on a
dataset backend: the term `fictional-openssl` returns `fictional-openssl` and
`fictional-openssl-3`, which start with it, before `libfictional-openssl`,
which only contains it; the term `imagetool` returns `Fictional-ImageTool`,
whose letter case differs from the term; and `fictional-openssl-3` is a
maintained name that no Ticket holds. Adding any of these names to a Ticket
still queries SMELT and fails on a dataset backend (Operating a Dataset
Backend).

### CVEs

Every CVE is first ingested from the source in the "First" column, which
creates its Ticket (`docs/features/tickets/tickets.md`, Automatic: CVE
Ingestion), except the five CVEs created by a manual Ticket creation
(Tickets). An NVD ingestion supplies the description `Fictional vulnerability
{CVE ID} of the Sentinel example dataset.`, the state `PUBLISHED`, the
published date `T − n` days, where `n` is the number that ends the CVE ID
(`7` for `CVE-2099-0007`), or the published date that Aged Tickets gives for
the CVE of an aged Ticket, the modified date `T − 1d`, the CVSS vector of the
table with provider `NVD`, and the CWE of the table with source `NVD`. A MITRE ingestion supplies the same description and
published date, the title `Fictional flaw {CVE ID}`, the state `PUBLISHED`
unless the table states otherwise, the CNA that owns the record (CNAs), and the
further data of the table. A KEV, EPSS, GHSA, or OSV ingestion supplies only the
data of the table.

| CVE | First | NVD CVSS vector | Severity | CWE | Further ingestions |
|---|---|---|---|---|---|
| `CVE-2099-0001` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | critical | `CWE-787` | KEV: added `D − 2`. EPSS: score `0.94`, percentile `0.99`, assessed `D − 1` |
| `CVE-2099-0002` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | high | `CWE-79` | EPSS: score `0.12`, percentile `0.85`, assessed `D − 1` |
| `CVE-2099-0003` | NVD | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | medium | `CWE-200` | — |
| `CVE-2099-0004` | NVD | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | low | — | — |
| `CVE-2099-0005` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` | none | — | — |
| `CVE-2099-0006` | MITRE | — | unresolved | — | — (no source supplies CVSS data) |
| `CVE-2099-0007` | NVD | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | critical | — | EPSS: score `0.45`, percentile `0.97`, assessed `D − 1` |
| `CVE-2099-0008` | MITRE | — | unresolved | — | The first ingestion supplies the state `REJECTED`, rejected at `T − 2d` |
| `CVE-2099-0009` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | high | `CWE-22` | MITRE: title, and the `cna` and `adp:CISA-ADP` affected-version scopes (Affected Versions). GHSA: external identifier `GHSA-8m3w-4xq7-pf2c`, and the `ghsa` scope. OSV: the `osv` scope |
| `CVE-2099-0010` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | medium | — | MITRE: title, and SSVC exploitation `poc`, automatable `no`, technical impact `partial`, version `2.0.3`, assessed `T − 3d`. GHSA: external identifier `GHSA-2c4f-7h9j-mqrv`. EPSS: score `0.38`, percentile `0.96`, assessed `D − 1` |
| `CVE-2099-0011` | NVD | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | high | `CWE-416` | — |
| `CVE-2099-0012` | NVD | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | high | — | — |
| `CVE-2099-0013` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | high | `CWE-400` | MITRE: title, SSVC exploitation `active`, automatable `yes`, technical impact `partial`, version `2.0.3`, assessed `T − 4d`, and the generated `cna` scope of 500 entries (Affected Versions) |
| `CVE-2099-0014` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | high | `CWE-787` | — |
| `CVE-2099-0015` | NVD | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | medium | — | — |
| `CVE-2099-0016` | NVD | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | medium, from its SUSE assessment | `CWE-125` | — |
| `CVE-2099-0017` | NVD | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` | medium | — | — |
| `CVE-2099-0018` | Manual Ticket creation | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | critical | `CWE-287` | NVD after the Ticket creation. EPSS: score `0.31`, percentile `0.92`, assessed `D − 1` |
| `CVE-2099-0019` | Manual Ticket creation | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | high | — | NVD after the Ticket creation |
| `CVE-2099-0020` | Manual Ticket creation | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | medium | — | NVD after the Ticket creation |
| `CVE-2099-0021` | NVD | `CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` | low | — | — |
| `CVE-2099-0022` | NVD | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | high | — | — |
| `CVE-2099-0023` | NVD | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | medium | — | — |
| `CVE-2099-0024` | NVD | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | high | — | — |
| `CVE-2099-0025` | Manual Ticket creation | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | high | — | NVD after the Ticket creation |
| `CVE-2099-0026` | MITRE | — | unresolved | — | — (its CNA is under the auto-ignore policy when it is first ingested) |
| `CVE-2099-0027` | Manual Ticket creation | — | unresolved | — | MITRE after the Ticket creation, with the state `REJECTED`, rejected at `T − 2d` |

The Severity column is the resolved Ticket severity after the load
(`docs/features/tickets/cvss-scoring.md`, Severity Resolution Cascade).

Every ingestion is one system call of `upsert_cve()` with the source member of
its column (`CVESourceType.NVD`, `MITRE`, `KEV`, `EPSS`, `GHSA`, or `OSV`),
followed in the same transaction by `upsert_references()` when the CVE has
automatic references (References). The `CVEs and tickets` step runs:

1. the first ingestion of `CVE-2099-0001` to `CVE-2099-0017`, in order;
2. the last run of `sync_nvd_cves` and the NVD source record of
   `CVE-2099-0008` (Fetcher Runs and CVE Source Records);
3. `update_fetcher_config()` with `enabled = false` by `jdoe` for
   `sync_nvd_cves`;
4. the manual Ticket creations of `SNTL-18` to `SNTL-22` (Tickets), in order;
5. the first ingestion of `CVE-2099-0021` to `CVE-2099-0024`, in order;
6. the manual Ticket creation of `SNTL-27`;
7. the further ingestions: NVD for `CVE-2099-0018` to `CVE-2099-0020` and
   `CVE-2099-0025`, then MITRE, except that of `CVE-2099-0027` (step 11), KEV,
   EPSS, GHSA, and OSV, each in ascending CVE order;
8. the metadata and the policy of the CNAs (CNAs);
9. the first ingestion of `CVE-2099-0026`;
10. the manual Ticket creations of `SNTL-29` to `SNTL-32`, in order; and
11. the MITRE ingestion of `CVE-2099-0027`, which rejects the CVE of the
    `Analysis` Ticket `SNTL-31` and keeps its status
    (`docs/features/tickets/cve-tracking.md`, Rejection handling).

The automatic references of References are applied with no source reference.

#### Affected Versions

Every affected-version scope is one `replace` operation of its ingestion
(`docs/features/tickets/cve-service.md`, Affected-Version Snapshot
Operations), and each entry carries only the fields that the mapping of its
source produces: `docs/features/platform/cve-record-parser.md` for the `cna`
and `adp:CISA-ADP` scopes of a MITRE ingestion,
`docs/features/tickets/cve-sync-ghsa.md` for `ghsa`, and
`docs/features/tickets/cve-sync-osv.md` for `osv`. A field that a row does not
name is absent. The four scopes of `CVE-2099-0009` together give every field of
`CVEAffectedVersionEntry` (`docs/features/tickets/cve-tracking.md`, Get CVE
Affected Versions) a value and hold the statuses `affected`, `unaffected`, and
`unknown`:

| Scope | Entries |
|---|---|
| `cna` | Two entries of one `affected[]` element with vendor `Example`, product `fictional-tar`, collection URL `https://packages.example.com`, package name `fictional-tar`, repository `https://git.example.com/fictional-tar`, program files `src/extract.c` and `src/names.c`, CPE `cpe:2.3:a:example:fictional-tar:*:*:*:*:*:*:*:*`, and default status `unaffected`: versions from `1.0` up to but excluding `1.5`, of type `semver`, `affected`; and version `1.5`, of type `semver`, `unaffected` |
| `adp:CISA-ADP` | Two entries of one `affected[]` element with vendor `example`, product `fictional_tar`, CPE `cpe:2.3:a:example:fictional_tar:*:*:*:*:*:*:*:*`, and default status `unknown`: versions from `1.0` up to and including `1.4.2`, of type `custom`, `affected`; and version `2.0.0-rc1`, of type `custom`, `unknown` |
| `ghsa` | One entry with product and package name `fictional-tar`, ecosystem `npm`, repository `https://git.example.com/fictional-tar`, and versions from `1.0.0` up to but excluding `1.5.0` |
| `osv` | Two entries: a Git commit range of the repository `https://git.example.com/fictional-tar`, of type `git`, from `1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d` up to but excluding `9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c`; and an ecosystem range with product and package name `fictional-tar`, ecosystem `npm`, Package URL `pkg:npm/fictional-tar`, and versions from `1.0.0` up to but excluding `1.5.0` |

The `cna` scope of `CVE-2099-0013` is generated: one entry with vendor
`Example`, product `fictional-httpd`, the version `2.{m}.{p}` of type `semver`,
and the status `affected` for each `m` from `0` to `4` and each `p` from `0`
to `99`, 500 entries, so that a client shows a CVE with many entries.

### CNAs

Every MITRE ingestion supplies, as the owner of its record, one of these
fictional CNAs: its `org_id` and, when the table gives one, its short name with
the observation date `T − 1d` (`docs/features/tickets/cna.md`, Ingestion
Writers). The first MITRE ingestion of a CVE of a CNA creates the CNA:

| `org_id` | Short name | Organization name | Types | Scope | Auto-ignore | CVEs |
|---|---|---|---|---|---|---|
| `00000000-0000-4000-8000-0000000000a1` | `example` | Example Corporation | `Vendor` | `Example Corporation products only.` | No, after being enabled and disabled by `jdoe` | `CVE-2099-0008`, `CVE-2099-0009`, `CVE-2099-0010`, `CVE-2099-0027` |
| `00000000-0000-4000-8000-0000000000a2` | `fictional-plugins` | Fictional Plugin Foundation | `Open Source`, `Researcher` | The two lines `Plugins of the fictional plugin directory.` and `Plugin list: https://plugins.example.com` | Yes, set by `jdoe` | `CVE-2099-0006`, `CVE-2099-0026` |
| `00000000-0000-4000-8000-0000000000a3` | — | — | — | — | No | `CVE-2099-0013` |

The third CNA has no short name, so it has no metadata and its display name is
`null`, which shows how a client receives an unnamed CNA.

Step 8 of `CVEs and tickets` runs one system operation of
`update_cna_metadata()` for `example` and for `fictional-plugins`, in this
order, with the organization name, types, and scope of the table, standing for
`sync_mitre_cnas`. It then runs `set_cna_auto_ignore()` by `jdoe` three times:
`true` and then `false` for `example`, and `true` for `fictional-plugins`,
which create one `auto_ignore_enabled`, one `auto_ignore_disabled`, and one
`auto_ignore_enabled` event. The CNA of `CVE-2099-0009`, `CVE-2099-0010`, and
`CVE-2099-0013` is recorded by their further MITRE ingestion in step 7, after
their Tickets exist and while no CNA is under the policy, so the Tickets keep
their status. `SNTL-6`, the Ticket of `CVE-2099-0006`, stays `New`: enabling
the policy changes no existing Ticket. The first ingestion of `CVE-2099-0026`
in step 9 then creates `SNTL-28` and ignores it with the reason `cna_policy`
(`docs/features/tickets/cna.md`, When the Policy Applies). The MITRE ingestion
of `CVE-2099-0027` in step 11 records `example`, which is no longer under the
policy, for a Ticket in `Analysis`.

The SUSE assessments are part of the Ticket work:

| CVE | SUSE vector | By |
|---|---|---|
| `CVE-2099-0013` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | `asmith` |
| `CVE-2099-0014` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | `asmith` |
| `CVE-2099-0015` | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | `bwilson` |
| `CVE-2099-0016` | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | `asmith` |
| `CVE-2099-0012` | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | `asmith` |
| `CVE-2099-0024` | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` | `bwilson` |
| `CVE-2099-0025` | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | `asmith` |

Each is one `upsert_cvss_assessment()` with the `MANUAL_SUSE` caller.

### Fetcher Runs and CVE Source Records

The load writes these `FetcherRun` records
(`docs/features/platform/fetcher-infrastructure.md`, Data Model, FetcherRun).
Every run is a scheduled run (`triggered_by = schedule`, no user), with
`hard_time_limit_seconds = 3600` and no cursor, because both fetchers derive
their starting point from `started_at`:

| Fetcher | `created_at` and `started_at` | `finished_at` | Status | Succeeded | Created | Updated | Failed |
|---|---|---|---|---|---|---|---|
| `sync_nvd_cves` | `T − 2d` | 30 seconds later | `success` | 0 | 0 | 0 | 0 |
| `sync_nvd_cves` | `T − 1d` | 12 seconds later | `failure` | 0 | 0 | 0 | 0 |
| `sync_ghsa_advisories` | `T − 6h` | 20 seconds later | `success` | 0 | 0 | 0 | 0 |
| `sync_nvd_cves` | Before the first ingestion of the `CVEs and tickets` step | After its CVE source record | `partial` | 15 | 15 | 0 | 1 |

`duration_seconds` is `finished_at − started_at`. The failed run carries the
error that `sync_nvd_cves` records for an HTTP 503 page response
(`docs/features/tickets/cve-sync-nvd.md`, Sanitized error messages;
`docs/features/platform/fetcher-infrastructure.md`, Error Message
Sanitization):

- `error_message`: `NVD API returned HTTP 503`;
- `error_detail`, the chained `httpx.HTTPStatusError` with a fictional URL:
  `Server error '503 Service Unavailable' for url
  'https://nvd.example.com/rest/json/cves/2.0'`; and
- `error_traceback`: the three lines `Traceback (most recent call last):`,
  `  File "fictional_nvd_fetcher.py", line 1, in execute`, and
  `FetcherError: NVD API returned HTTP 503`, each ending with a line feed.

The first three runs, which lie before `T`, are one write of the `Fetchers`
step, before any fetcher is disabled. The last run stands for the NVD run that
ingested the first CVEs:

- its `created_at` and `started_at` are the database time that the load reads
  before the first ingestion of the `CVEs and tickets` step, so the run covers
  the NVD ingestions of `CVE-2099-0001` to `CVE-2099-0017`, its 15 successful
  items, each of which created its CVE;
- in its own operation after those ingestions, `record_source_status()`
  records `failure` for the NVD source of `CVE-2099-0006`, its failed item,
  and the load then writes the run record with that database time and, as
  `finished_at`, the database wall-clock time that it reads after
  `record_source_status()`. The failure therefore lies within the run, and
  the failure drill-down of the run
  (`docs/features/platform/fetcher-operations.md`, Get Fetcher Run Detail)
  lists it.

Next, one system operation of `record_source_status()` records `missing` for
the NVD source of `CVE-2099-0008`, as a single-CVE fetch of the NVD source
that does not find the CVE records it. `sync_nvd_cves` is then disabled
(CVEs). Every other CVE source record is the `success` record of an
ingestion; the other ingestions stand for fetcher work that left no run
record.

### Tickets

On a newly created database the Tickets receive the identifiers `SNTL-1` to
`SNTL-32` in this order. Every Ticket with a CVE is created by the first
ingestion of its CVE, except `SNTL-18` to `SNTL-20`, `SNTL-27`, and `SNTL-31`;
every Ticket without a CVE is created manually. The table states the final
state after the load.

The dataset holds more than one page of Tickets at the default page size of
20 (`docs/api-spec.md`) for every caller: 29 Tickets are not confidential and
are visible to every authenticated user.

| Ticket | CVE | Created by | Status | Assignee | Confidential | Severity |
|---|---|---|---|---|---|---|
| `SNTL-1` to `SNTL-7` | `CVE-2099-0001` to `CVE-2099-0007` | Ingestion | `New` | — | No | As CVEs |
| `SNTL-8` | `CVE-2099-0008` | Ingestion | `Ignored` with the reason `cve_rejected`, because its CVE is rejected | — | No | unresolved |
| `SNTL-9` | `CVE-2099-0009` | Ingestion | `Analysis` | — | No | high |
| `SNTL-10` | `CVE-2099-0010` | Ingestion | `New` | — | No | medium |
| `SNTL-11` | `CVE-2099-0011` | Ingestion | `Analysis` | `bwilson` | No | high |
| `SNTL-12` | `CVE-2099-0012` | Ingestion | `Analyzed` | `asmith` | No | high |
| `SNTL-13` | `CVE-2099-0013` | Ingestion | `Analyzed` | `asmith` | No | high |
| `SNTL-14` | `CVE-2099-0014` | Ingestion | `Resolved` | `asmith` | No | high |
| `SNTL-15` | `CVE-2099-0015` | Ingestion | `Resolved` | `bwilson` | No | medium |
| `SNTL-16` | `CVE-2099-0016` | Ingestion | `Resolved` | `asmith` | No | medium |
| `SNTL-17` | `CVE-2099-0017` | Ingestion | `Ignored` with the reason `not_shipped` | `eblack`, inactive | No | medium |
| `SNTL-18` | `CVE-2099-0018` | `asmith` | `Analysis` | `asmith` | Yes, with a coordinated release date `T + 14d` and an access grant to `cwhite` | critical |
| `SNTL-19` | `CVE-2099-0019` | `bwilson` | `Analysis` | `bwilson` | Yes, without access grant | high |
| `SNTL-20` | `CVE-2099-0020` | `cwhite` | `Analysis` | `cwhite` | No | medium |
| `SNTL-21` | — | `asmith`, with the manual severity high | `Analysis` | `asmith` | No | high |
| `SNTL-22` | — | `bwilson` | `Duplicated`, a duplicate of `SNTL-21` | `bwilson` | No | unresolved |
| `SNTL-23` and `SNTL-24` | `CVE-2099-0021` and `CVE-2099-0022` | Ingestion | `New` | — | No | As CVEs |
| `SNTL-25` | `CVE-2099-0023` | Ingestion | `Ignored` with the reason `other` | `asmith` | No | medium |
| `SNTL-26` | `CVE-2099-0024` | Ingestion | `Analyzed` | `bwilson` | No | high |
| `SNTL-27` | `CVE-2099-0025` | `asmith` | `Analyzed` | `asmith` | Yes, with a coordinated release date `T − 2d`, without access grant | high |
| `SNTL-28` | `CVE-2099-0026` | Ingestion | `Ignored` with the reason `cna_policy`, because its CNA `fictional-plugins` is under the auto-ignore policy (CNAs) | — | No | unresolved |
| `SNTL-29` | — | `asmith`, with the manual severity medium | `Analysis` | `asmith` | No, after its embargo: made non-confidential with a coordinated release date `T + 21d`, which it keeps | medium |
| `SNTL-30` | — | `asmith`, with the manual severity high | `Analyzed` | `asmith` | No | high |
| `SNTL-31` | `CVE-2099-0027`, rejected | `bwilson` | `Analysis` | `bwilson` | No | unresolved |
| `SNTL-32` | — | `bwilson` | `Duplicated`, a duplicate of `SNTL-21` | `bwilson` | No | unresolved |

The manual Ticket creations are `create_ticket()` calls with the `manual`
source by the creator of the table, with the CVE and the manual severity of
the table. Three of them also give the Ticket a text of its own
(`docs/features/tickets/tickets.md`, Title and Description), and every other
Ticket is created without one. The text at creation:

| Ticket | Title | Description |
|---|---|---|
| `SNTL-18` | `Fictional authentication bypass in fictional-openssh` | `Reported privately by a fictional researcher; coordinated on a fictional distribution list.` |
| `SNTL-21` | `Fictional memory corruption reported upstream` | `Reported on a fictional upstream issue tracker before any CVE was requested.` |
| `SNTL-31` | `Fictional race condition in fictional-sudo` | — |

`SNTL-18` is confidential, and its CVE has no title, since only NVD ingests
it; the CVE of `SNTL-31` receives the MITRE title `Fictional flaw
CVE-2099-0027` after the creation, beside which the Ticket keeps its own.
After the load, the Ticket work (below) has changed the title of `SNTL-21` to
`Fictional heap overflow in fictional-lz4` and given `SNTL-22` the
description `Reported a second time by a fictional partner; tracked in
SNTL-21.`, without a title; every other Ticket has the text of its creation.

`SNTL-18`, `SNTL-27`, and `SNTL-29` are created confidential,
`SNTL-18` and `SNTL-29` with their coordinated release dates and `SNTL-27`
without one: a creation rejects a coordinated release date before the creation
instant (`docs/features/tickets/tickets.md`, Coordinated Release Date), so the
Ticket work sets that of `SNTL-27` after its aging (Aged Tickets). `SNTL-19` is
created non-confidential and made confidential by the Ticket work, and
`SNTL-29` is made non-confidential by it. Every creator is eligible to be the
assignee of the Ticket that they create, so each is assigned and each Ticket
starts in `Analysis`
(`docs/features/tickets/tickets.md`, Manual Creation). This includes `cwhite`,
a restricted analyst who is not a bot account, for the non-confidential
`SNTL-20` (`docs/features/identity/rbac.md`, Business Rule 10). The access
grant to `cwhite` on the confidential `SNTL-18` makes `SNTL-18` visible to
`cwhite` but does not make `cwhite` eligible to be its assignee, and the
operations of the bot account `security-scanner` never assign it.

Operations of the `Ticket work` step, in this order. Every operation without a
named user is a system operation (Attribution).

| Ticket | Operations |
|---|---|
| `SNTL-9` | `eblack` takes the Ticket: `assign_ticket()` with `eblack` as acting user and assignee |
| `SNTL-10` | `security-scanner` adds the manual reference of `SNTL-10` (References) |
| `SNTL-11` | `bwilson` adds `fictional-curl` (Packages, Tracks, and Maintainers). `bwilson` sets the `SUSE:FLFO:16.0` track to `AFFECTED`. `bwilson` adds the eleven further packages of `SNTL-11`, in the order of their table |
| `SNTL-12` | `bwilson` assigns the Ticket to `asmith`. `bwilson` sets the priority override `P1`. `asmith` adds, edits, and deletes the manual references of `SNTL-12` (References). `asmith` adds `fictional-openssl` and `fictional-zlib`, sets the track of each to `AFFECTED`, and adds the SUSE assessment. The Git observation of `SNTL-12` is applied (Git Pull Requests) |
| `SNTL-13` | `asmith` adds `fictional-httpd`, sets its track to `AFFECTED`, adds the SUSE assessment, and sets the priority override `P3`. The IBS observations of `SNTL-13` are applied in order (IBS Requests) |
| `SNTL-14` | `asmith` adds `fictional-libxml`, sets its `SUSE:FLES-15-SP7:Update` track to `AFFECTED`, and adds the SUSE assessment. The IBS observations of `SNTL-14` are applied in order. Track release detection sets both tracks to `FIXED`. Product release detection records one release of each kind of IBS evidence (`docs/features/packages/ibs-product-release-detection.md`, Release Evidence): on `SUSE:FLES-15-SP7:Update`, `Server 15 SP7` with the advisory `SUSE-SU-2099:0001-1` at `T − 2d`, `Server LTSS 15 SP5` with the track release of the release request `900003` at its acceptance time `T − 3d`, and `Server 17.0` with the Product GA evidence of the same release request, whose build its pool ships, without a time; on `SUSE:FLES-Micro-6.2:Update`, `Micro 6.2` with the codestream GA project `SUSE:FLES-Micro-6.2:GA`, without a time |
| `SNTL-15` | `bwilson` adds `fictional-sudo`, sets the `SUSE:FLFO:16.0` track to `NOT_AFFECTED`, the `SUSE:FLES-15-SP4:Update` track to `WONT_FIX`, and the `SUSE:FLES-15-SP5:Update` track to `AFFECTED`, and adds the SUSE assessment |
| `SNTL-16` | `asmith` adds `fictional-kernel`, sets the `SUSE:FLES-15-SP5:Update` track to `AFFECTED`, excludes the `SUSE:FLES-15-SP4:Update` track, and excludes `Server 15 SP7` from the `SUSE:FLES-15-SP5:Update` track. `asmith` adds `fictional-kernel-firmware` and excludes it, then adds `fictional-kernel-compat`. `asmith` excludes and restores `fictional-kernel-compat`, then excludes and restores the `SUSE:FLES-15-SP3:Update` track of `fictional-kernel`, then excludes and restores `Server 15 SP3` on that track. `asmith` adds the SUSE assessment, then sets the eligibility override `eligible = false` on `Server LTSS 15 SP5` of the `SUSE:FLES-15-SP5:Update` track |
| `SNTL-17` | `eblack` ignores the Ticket with the reason `not_shipped`. `jdoe` then deactivates `eblack` with the reason `example dataset`, which unassigns `SNTL-9` and keeps its status, and keeps `eblack` the assignee of the `Ignored` `SNTL-17` (`docs/features/identity/user-service.md`, `deactivate_user()`) |
| `SNTL-18` | `asmith` adds `fictional-openssh` and sets its track to `AFFECTED`. The IBS observations of `SNTL-18` are applied in order. `asmith` grants access to `cwhite`, then grants access to `security-scanner` and revokes it |
| `SNTL-19` | `bwilson` makes the Ticket confidential |
| `SNTL-21` | `bwilson` changes the title of the Ticket to `Fictional heap overflow in fictional-lz4` |
| `SNTL-22` | `bwilson` adds `fictional-lz4`. `bwilson` marks `SNTL-32` as a duplicate of `SNTL-22`, then marks `SNTL-22` as a duplicate of `SNTL-21`, which repoints `SNTL-32` to `SNTL-21` with a system `duplicate_target_changed` event (`docs/features/tickets/ticket-service.md`, mark_as_duplicate). `bwilson` then sets the description of the `Duplicated` Ticket to `Reported a second time by a fictional partner; tracked in SNTL-21.` |
| `SNTL-25` | `asmith` ignores the Ticket with the reason `other` |
| `SNTL-26` | `bwilson` adds `fictional-glibc` and sets its track to `AFFECTED`. `bwilson` adds `fictional-libidn` and `fictional-libunistring`, and `jdoe` sets each of their tracks to `FIXED` (`admin_ticket_ops`). `bwilson` adds the SUSE assessment. The IBS observations and then the Git observations of `SNTL-26` are applied in order. Product release detection records the three kinds of Git evidence (`docs/features/packages/git-product-release-detection.md`, Release Evidence): on the `fictional-libidn` track, `Micro 6.2` with the advisory `SUSE-FLES-Micro-6.2-1` at `T − 22d`, and `Server 16.0` with the shipped build of the same advisory, which `Server 16.0` names in no advisory of its own, without a time; on the `fictional-libunistring` track, `Server 16.0` with the changelogs of the builds that its repository `SUSE:Products:FLES:16.0:x86_64` ships, without a time |
| `SNTL-27` | `asmith` adds `fictional-bind`, sets its track to `AFFECTED`, and adds the SUSE assessment. The IBS observations of `SNTL-27` are applied in order |
| `SNTL-29` | `asmith` makes the Ticket non-confidential |
| `SNTL-30` | `asmith` adds `fictional-libarchive` and sets its track to `AFFECTED` |

The operations use `assign_ticket()`, `deactivate_user()`,
`add_package_records()`, `set_track_status()`, `upsert_cvss_assessment()`,
`set_priority_override()`, `create_reference()`, `update_reference()`,
`delete_reference()`, `ignore_ticket()`, `grant_access()`, `revoke_access()`,
`set_confidentiality()`, `mark_as_duplicate()`, `update_ticket()`,
`record_product_release()`,
`soft_delete_ticket_package()`, `soft_delete_ticket_package_track()`,
`soft_delete_ticket_package_product()`, `restore_ticket_package()`,
`restore_ticket_package_track()`, `restore_ticket_package_product()`,
`set_product_eligibility()`, `apply_ibs_request_observation()`, and
`apply_git_track_observation()`. Track release detection of an IBS track is
`set_track_status()` with `FIXED` and no acting user; the
`FIXED` of `jdoe` is `set_track_status()` with the verified `admin_ticket_ops`
of its caller (`docs/features/packages/package-model.md`, Manual
Transitions).
After these operations, the step ages the Tickets of Aged Tickets and then
sets the coordinated release date of `SNTL-27` through
`set_coordinated_release_date()` (Aged Tickets).

The resulting states follow the gates of `docs/features/tickets/tickets.md`:

- `SNTL-9` is in `Analysis` without an assignee: its assignment by `eblack`
  moved it from `New`, and the deactivation of `eblack` cleared the assignee
  without changing its status (`docs/features/tickets/tickets.md`,
  Architectural Invariant).
- `SNTL-11` stays in `Analysis` because its `SUSE:FLES-15-SP7:Update` track is
  in `ANALYSIS`.
- `SNTL-12`, `SNTL-13`, `SNTL-26`, and `SNTL-27` are `Analyzed`: each has an
  `AFFECTED` track with the eligible, unreleased Product `Server 15 SP7`.
- `SNTL-14` is `Resolved` through two `FIXED` tracks whose four eligible
  Products are released. Its `SUSE:FLES-Micro-6.2:Update` track is in
  `ANALYSIS` until track release detection, so the Ticket stays in `Analysis`
  until then, and it becomes `Resolved` with the last of the four release
  records. With the shipped build and shipped changelog evidence of `SNTL-26`,
  a client can show each `release_evidence` value, and a `released_at` of
  `null` beside the `product_ga` evidence of `Server 17.0`, the
  `codestream_ga` evidence of `Micro 6.2`, and the `shipped_build` and
  `shipped_changelog` evidence of `Server 16.0`.
- `SNTL-15` is `Resolved` through `NOT_AFFECTED` and `WONT_FIX` tracks and an
  `AFFECTED` track without an eligible actionable Product: its SUSE score
  `5.5` is below the threshold `7.0` of `Server LTSS 15 SP5`, which no
  override holds. The SUSE assessment resolves the Ticket from `Analysis`, so
  no operation regresses it (Isolation).
- `SNTL-16` is `Resolved` through an `AFFECTED` track without an eligible
  actionable Product: its SUSE score `5.5` is below the threshold `7.0` of
  `Server LTSS 15 SP5`, and `Server 15 SP7` is excluded from the track. Its
  other tracks in `ANALYSIS` are not actionable: excluded, or holding only the
  EOL `Server 15 SP3`. The exclusions and the restorations precede the SUSE
  assessment, while the Ticket is in `Analysis`, the restorations touch only
  records that are not actionable, and the eligibility override follows the
  assessment with the value that the threshold already gives the Product, so
  no operation regresses the `Resolved` Ticket (Isolation) and the assessment
  keeps its automatic `product_eligibility_changed` event.
- `SNTL-18` and `SNTL-19` stay in `Analysis` without a SUSE assessment.
- `SNTL-20` stays in `Analysis`, assigned to its creator `cwhite`: it has no
  package, so its Analyzed gate fails.
- `SNTL-22` and `SNTL-32` have no resolved severity, so each is in `Analysis`
  when `bwilson` marks it as a duplicate. `SNTL-32` keeps its repointed
  target `SNTL-21`.
- `SNTL-26` is `Analyzed` and not `Resolved` through its `AFFECTED` IBS track,
  while its `FIXED` Git tracks are resolution-complete: the eligible Products
  `Micro 6.2` and `Server 16.0` of `fictional-libidn` are released through an
  advisory and a shipped build, and `Server 16.0` of `fictional-libunistring`
  through the changelogs of its builds. Those tracks are `FIXED` before the
  SUSE assessment, while the Ticket is in `Analysis`, so its `ANALYSIS` state
  never moves an `Analyzed` Ticket back.
- `SNTL-29` and `SNTL-31` stay in `Analysis` without a package. The rejection
  of `CVE-2099-0027` does not ignore `SNTL-31`, which is no longer `New`.
- `SNTL-30` is `Analyzed`: a Ticket without a CVE needs no SUSE assessment, and
  its `AFFECTED` track has the eligible, unreleased Product `Server 15 SP7`.

`SNTL-8`, `SNTL-17`, `SNTL-25`, and `SNTL-28` are the `Ignored` Tickets, one
for each ignore reason (`docs/features/tickets/tickets.md`, Ignore Reason): the
ingestion of the rejected `CVE-2099-0008` ignores `SNTL-8` with
`cve_rejected`, the ignores of `eblack` and `asmith` record `not_shipped` and
`other`, and the ingestion of `CVE-2099-0026` ignores `SNTL-28` with
`cna_policy`. Each of the two ignores by a user first assigns its unassigned
`New` Ticket to the user who ignores it
(`docs/features/tickets/tickets.md`, Auto-Assignment on Unassigned Tickets);
the two automatic ignores leave their Tickets unassigned. The deactivation of
`eblack` that follows clears only the assignments of Tickets in `New`,
`Analysis`, or `Analyzed`, so the inactive `eblack` remains the assignee of
`SNTL-17`, and List Ticket Assignees (`docs/features/tickets/tickets.md`)
lists an inactive user: `asmith`, `bwilson`, `cwhite`, and `eblack` for the
reader `hgray`.

### Aged Tickets

The `Ticket work` step ages these Tickets after the operations of its table in
Tickets and before its last operation, one operation each in this order. Each
operation locks the Ticket and sets its `created_at` to `T − a` days; it
changes no other value of the Ticket, except `updated_at`, which records the
write, and creates no audit event (`docs/features/tickets/ticket-audit-log.md`,
Canonical Mutation and No-Event Matrix). The NVD ingestion of the CVE of an
aged Ticket supplies the published date of the table. It precedes the Ticket's
creation time, except for `SNTL-27`, whose CVE is published at the end of its
embargo, its coordinated release date. Like the audit events, the CVE of an
aged Ticket, its CVE source records, and the run that ingested it keep the
times of the load.

| Ticket | Age `a` | Published date of its CVE | Current phase after the load | Past due date of that phase |
|---|---|---|---|---|
| `SNTL-7` | 5 days | `T − 7d` (as CVEs) | `triage` | `triage_due_at`, `T − 2d` |
| `SNTL-12` | 20 days | `T − 21d` | `submission`, on the `fictional-openssl` track | `submission_due_at`, `T − 2d` |
| `SNTL-13` | 25 days | `T − 26d` | `um`, on the `fictional-httpd` track | `um_due_at`, `T − 4d` |
| `SNTL-26` | 35 days | `T − 36d` | `qa`, on the `fictional-glibc` track | `qa_due_at`, `T − 5d` |
| `SNTL-27` | 12 days | `T − 2d` | `qa`, on the `fictional-bind` track | `qa_due_at`, `T − 2d` |

The last operation of the `Ticket work` step is
`set_coordinated_release_date()` by `asmith`, which sets the coordinated
release date of `SNTL-27` to `T − 2d`: after the creation time that its aging
set, as every coordinated release date must be
(`docs/features/tickets/tickets.md`, Coordinated Release Date). It creates one
`coordinated_release_changed` event.

The aged Tickets other than `SNTL-27` have the 30-day SLA tier of their
severity, and `SNTL-27` the coordinated release window of Embargoes, so the
current phase of each is past due and `current_phase_milestone` is `overdue`
(`docs/features/tickets/ticket-deadlines.md`, Ticket Current Phase). Right
after a load the aged Tickets are the only Tickets that match an `overdue`
value of `GET /api/v1/tickets`, each the value of its current phase:
`overdue=qa` lists `SNTL-26` and `SNTL-27`, and each other value one Ticket.
Every other Ticket was created at the load, and no due date of a phase that is
still open has passed, also on `SNTL-18` and `SNTL-29`, whose due dates derive
from their coordinated release dates. The submission milestone of `SNTL-13`,
`SNTL-26`, and `SNTL-27` is done through their delivery, and the `um` milestone
of `SNTL-26` and `SNTL-27` through their release requests (IBS Requests). The
`fictional-zlib` track of `SNTL-12` has its submission milestone done through
the delivery that its pull request establishes, and its `um` milestone pending
until `T + 1d`; the `fictional-libidn` track of `SNTL-26` has both done (Git
Pull Requests), and its `qa` milestone through its Product release (Tickets).

### Embargoes

Two confidential Tickets have a coordinated release date, so that a client can
show an embargo that is still running and one that has expired, and a third
Ticket keeps its coordinated release date after it became non-confidential
(`docs/features/tickets/tickets.md`, Coordinated Release Date). With a
coordinated release date, the due dates of a Ticket divide the window from its
`created_at` to that date instead of the SLA window
(`docs/features/tickets/ticket-deadlines.md`, Coordinated Release Window), so
the three Tickets have due dates that differ from those of their SLA tier:

| Ticket | Coordinated release date | `triage_due_at` | `submission_due_at` | `um_due_at` | `qa_due_at` and `release_due_at` |
|---|---|---|---|---|---|
| `SNTL-18`, critical | `T + 14d`, still running | About 1 day 9 h 36 min after `created_at` (SLA: 3 days) | About 8 days 9 h 36 min after (SLA: 18 days) | About 9 days 19 h 12 min after (SLA: 21 days) | `T + 14d` (SLA: 30 days after `created_at`) |
| `SNTL-27`, high | `T − 2d`, expired | `T − 11d` (SLA: `T − 9d`) | `T − 6d` (SLA: `T + 6d`) | `T − 5d` (SLA: `T + 9d`) | `T − 2d` (SLA: `T + 18d`) |
| `SNTL-29`, medium, not confidential | `T + 21d`, kept after the embargo | About 2 days 2 h 24 min after `created_at` (SLA: 9 days) | About 12 days 14 h 24 min after (SLA: 54 days) | About 14 days 16 h 48 min after (SLA: 63 days) | `T + 21d` (SLA: 90 days after `created_at`) |

The windows of `SNTL-18` and `SNTL-29` begin at their creation times, the
database times of their creations shortly after `T`, so each is slightly
shorter than 14 or 21 days and each of their due dates is that share of it
after `created_at`, rounded down to a whole microsecond. The window of
`SNTL-27` is exactly 10 days. Right after a load the current phase of
`SNTL-18` and of `SNTL-29` is `triage`, which is `pending` until its due date
passes as the dataset ages, and that of `SNTL-27` is `qa`, `overdue` (Aged
Tickets).

`SNTL-29` shows an embargo that ended before its coordinated release date:
`asmith` creates it confidential with that date and then makes it
non-confidential, which leaves the date in place, still deciding the due dates
and still editable (`docs/features/tickets/ticket-service.md`,
set_confidentiality). It is visible to every authenticated user.

Right after a load, for a caller whose effective scope is `all`, the Embargo
filters of `GET /api/v1/tickets` (`docs/features/tickets/tickets.md`, List
Tickets) list:

| Filter | Tickets |
|---|---|
| `is_confidential=true` | `SNTL-18`, `SNTL-19`, and `SNTL-27` |
| `coordinated_release_passed=true` | `SNTL-27` |

`SNTL-19` has no coordinated release date, and that of `SNTL-18` has not
passed. The Embargo filters match confidential Tickets only, so neither lists
`SNTL-29`. `SNTL-27` has no access grant and its package no maintainer, so only
the users whose effective scope is `all` see it, and it changes no maintainer
workbench (`docs/features/identity/rbac.md`).

### Priorities

The priorities of the Tickets follow from their resolved severities (Tickets)
and the exploitation evidence of their CVEs (CVEs) under
`docs/features/tickets/ticket-priority.md`. A client can therefore show every
exploitation level and every kind of deciding evidence in an automatic
priority basis (`docs/features/tickets/ticket-priority.md`, Automatic Priority
Basis), two pieces of evidence together, and an override above and one below
the automatic priority. These Tickets have deciding evidence or a priority
override:

| Ticket | Basis severity | Exploitation | Deciding evidence | Automatic | Override | Effective |
|---|---|---|---|---|---|---|
| `SNTL-1` | critical | `kev` | `kev`, added `D − 2` | `P1` | — | `P1` |
| `SNTL-7` | critical | `likely` | `epss_percentile` `0.97` | `P2` | — | `P2` |
| `SNTL-10` | medium | `likely` | `ssvc_exploitation` `poc`, then `epss_percentile` `0.96` | `P3` | — | `P3` |
| `SNTL-12` | high | `unknown` | — | `P3` | `P1`, set by `bwilson` | `P1` |
| `SNTL-13` | high | `active` | `ssvc_exploitation` `active` | `P1` | `P3`, set by `asmith` | `P3` |

Every other Ticket has the exploitation level `unknown`, no deciding evidence,
and no override; its automatic and effective priority is the `unknown` cell
of its severity: `P2` for critical (`SNTL-18`), `P3` for high, `P4` for
medium, low, and none, and no priority for an unresolved severity (`SNTL-6`,
`SNTL-8`, `SNTL-22`, `SNTL-28`, `SNTL-31`, and `SNTL-32`). The EPSS
percentiles of `CVE-2099-0002` and `CVE-2099-0018` are below the threshold of
the `likely` level, and that of `CVE-2099-0001` is not deciding evidence,
because the KEV entry decides its level.

The override provenance of each override names the user who set it and the
time of that operation, the `created_at` of its `priority_changed` event
(`docs/features/tickets/ticket-priority.md`, Persistence and Effective
Priority); the aging of `SNTL-12` and `SNTL-13` does not change it. The
override of `SNTL-13` lies below its automatic priority: before the Ticket
work, the MITRE ingestion of `CVE-2099-0013` raises the automatic priority of
`SNTL-13` from `P3` to `P1` with a system `priority_changed` event, and the
override of `asmith` returns the effective priority to `P3` with its own
`priority_changed` event.

### Packages, Tracks, and Maintainers

Each package is added by one `add_package_records()` call by the user of
Tickets, with the tracks and Products below; `maintainer_emails` contains the
email (Users) of every user of the Maintainers column. A track's delivery
status is `PENDING` unless IBS Requests or Git Pull Requests changes it.

| Ticket | Package | Workflow | Track | Products | Track status | Delivery | Maintainers |
|---|---|---|---|---|---|---|---|
| `SNTL-11` | `fictional-curl` | `git` | `SUSE:FLFO:16.0` | `Server 16.0`, `Micro 6.2` | `AFFECTED` | `PENDING` | `dbrown` |
| | | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `ANALYSIS` | `PENDING` | |
| | `fictional-expat`, `fictional-gzip`, `fictional-jq`, `fictional-libpng`, `fictional-libssh`, `fictional-libtiff`, `fictional-ncurses`, `fictional-pcre`, `fictional-rsync`, `fictional-sqlite`, `fictional-xz`, each | `git` | `SUSE:FLFO:16.0` | `Server 16.0` | `ANALYSIS` | `PENDING` | — |
| `SNTL-12` | `fictional-openssl` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `AFFECTED` | `PENDING` | `dbrown`, `ghill` |
| | `fictional-zlib` | `git` | `SUSE:FLFO:16.0` | `Server 16.0`, `Micro 6.2` | `AFFECTED` | `IN_PROGRESS` | `ghill` |
| `SNTL-13` | `fictional-httpd` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `AFFECTED` | `IN_PROGRESS` | `dbrown` |
| `SNTL-14` | `fictional-libxml` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7`, `Server LTSS 15 SP5`, and `Server 17.0`, each released | `FIXED` | `RELEASED` | `dbrown` |
| | | `ibs` | `SUSE:FLES-Micro-6.2:Update` | `Micro 6.2`, released | `FIXED` | `PENDING` | |
| `SNTL-15` | `fictional-sudo` | `git` | `SUSE:FLFO:16.0` | `Server 16.0`, `Micro 6.2` | `NOT_AFFECTED` | `PENDING` | — |
| | | `ibs` | `SUSE:FLES-15-SP4:Update` | `Server LTSS 15 SP4`, not eligible | `WONT_FIX` | `PENDING` | |
| | | `ibs` | `SUSE:FLES-15-SP5:Update` | `Server LTSS 15 SP5`, not eligible | `AFFECTED` | `PENDING` | |
| `SNTL-16` | `fictional-kernel` | `ibs` | `SUSE:FLES-15-SP5:Update` | `Server LTSS 15 SP5`, not eligible, set by hand; `Server 15 SP7`, excluded | `AFFECTED` | `PENDING` | — |
| | | `ibs` | `SUSE:FLES-15-SP3:Update` | `Server 15 SP3`, EOL | `ANALYSIS` | `PENDING` | |
| | | `ibs` | `SUSE:FLES-15-SP4:Update`, excluded | `Server LTSS 15 SP4`, not eligible | `ANALYSIS` | `PENDING` | |
| | `fictional-kernel-firmware`, excluded | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `ANALYSIS` | `PENDING` | — |
| | `fictional-kernel-compat` | `ibs` | `SUSE:FLES-15-SP3:Update` | `Server 15 SP3`, EOL | `ANALYSIS` | `PENDING` | — |
| `SNTL-18` | `fictional-openssh` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `AFFECTED` | `IN_PROGRESS` | `dbrown` |
| `SNTL-22` | `fictional-lz4` | `git` | `SUSE:FLFO:16.0` | `Server 16.0` | `ANALYSIS` | `PENDING` | — |
| `SNTL-26` | `fictional-glibc` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `AFFECTED` | `IN_PROGRESS` | `ghill` |
| | `fictional-libidn` | `git` | `SUSE:FLFO:16.0` | `Server 16.0` and `Micro 6.2`, each released | `FIXED` | `RELEASED` | — |
| | `fictional-libunistring` | `git` | `SUSE:FLFO:16.0` | `Server 16.0`, released | `FIXED` | `PENDING` | — |
| `SNTL-27` | `fictional-bind` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `AFFECTED` | `IN_PROGRESS` | — |
| `SNTL-30` | `fictional-libarchive` | `ibs` | `SUSE:FLES-15-SP7:Update` | `Server 15 SP7` | `AFFECTED` | `PENDING` | — |

A Product is eligible unless the table states otherwise
(`docs/features/packages/package-model.md`, Axis 2: Eligibility): `Server LTSS
15 SP4` is in Reactive Support, and the SUSE scores `5.5` of `CVE-2099-0015`
and `CVE-2099-0016` are below the threshold `7.0` of `Server LTSS 15 SP5`. Each
assessment makes its `Server LTSS 15 SP5` not eligible with an automatic
`product_eligibility_changed` event with the reason `cvss`; until then the
Ticket has no SUSE assessment and the Product is eligible through the fallback
score `10.0`. On `SNTL-15` the eligibility stays automatic, so a SUSE
assessment of at least `7.0` makes the Product eligible again and moves the
Ticket from `Resolved` back to `Analyzed` (`docs/features/tickets/tickets.md`,
Gate: Analyzed → Resolved). On `SNTL-16` the eligibility of `Server LTSS 15
SP5` is also set by hand, and the override keeps it when the score changes:
`asmith` sets the override `eligible = false` after the
SUSE assessment, so `is_eligible_override` is `true`,
`eligibility_override_by` names `asmith`, and `eligibility_override_at` is the
time of that operation, the `created_at` of its `product_eligibility_changed`
event with `override_action = set` (`docs/features/packages/package-model.md`,
Override Model). The automatic `product_eligibility_changed` event of the
assessment, with the reason `cvss`, precedes it.

A record marked excluded has `deleted_at` set by the exclusion of `asmith`; no
other record of the dataset has it, because each restoration of `asmith`
clears the `deleted_at` of the record that it restores. The package tree of
`SNTL-16` therefore holds a direct exclusion at each level and every
`non_actionable_reason` (`docs/features/packages/package-model.md`, Derived
Actionability):

| Record | `actionable` | `non_actionable_reason` |
|---|---|---|
| `fictional-kernel` | Yes | — |
| `SUSE:FLES-15-SP5:Update`; its `Server LTSS 15 SP5` | Yes | — |
| `Server 15 SP7` under `SUSE:FLES-15-SP5:Update` | No | `product_excluded` |
| `SUSE:FLES-15-SP3:Update` of `fictional-kernel` and of `fictional-kernel-compat` | No | `no_actionable_products` |
| `Server 15 SP3` under each `SUSE:FLES-15-SP3:Update` | No | `eol` |
| `SUSE:FLES-15-SP4:Update`; its `Server LTSS 15 SP4` | No | `track_excluded` |
| `fictional-kernel-firmware`; its track and Product | No | `package_excluded` |
| `fictional-kernel-compat` | No | `no_actionable_tracks` |

`package_names` of `SNTL-16` lists `fictional-kernel` and
`fictional-kernel-compat`, its packages that are not excluded
(`docs/features/tickets/tickets.md`, TicketSummary).

The packages of `SNTL-22`, `SNTL-26`, and `SNTL-30` show further track
states. The track of `SNTL-22` has every milestone `null`, because a
`Duplicated` Ticket has no due dates
(`docs/features/tickets/ticket-deadlines.md`, Track Milestones). The `FIXED`
Git tracks of `SNTL-26` have every milestone `done`, their `qa` milestones
through the release of their Products, and the earlier milestones of the
`fictional-libunistring` track, which has no pull request, through
Monotonicity, and the track of `SNTL-30`, on a Ticket
without a CVE, has its later milestones `null`, so the current phase of
`SNTL-30` is `null` with due dates (Ticket Current Phase there).

`SNTL-11` has 12 packages, more than ten besides its first, so that a client
can show a Ticket with a long list of package names; `fictional-curl` comes
first in its `package_names` (`docs/features/tickets/tickets.md`,
TicketSummary). Its further packages have no maintainer, so they change no
maintainer workbench.

`SNTL-12` has several packages, with different maintainers, and a package with
two maintainers. The maintainer workbenches
(`docs/features/packages/maintainer.md`, Classification) therefore hold:

| Maintainer | Pending | In progress | Completed |
|---|---|---|---|
| `dbrown` | `SNTL-11` (`SUSE:FLFO:16.0`), `SNTL-12` (`fictional-openssl`) | `SNTL-13`, `SNTL-18` | `SNTL-14` |
| `ghill` | `SNTL-12` (`fictional-openssl`) | `SNTL-12` (`fictional-zlib`), `SNTL-26` | — |

`dbrown` sees the confidential `SNTL-18` through maintainership. Another
user who reads the workbench of `dbrown` (`docs/features/packages/maintainer.md`,
Another User's Workbench) sees only the rows of the Tickets that they can see
themselves: the In progress of `dbrown` holds `SNTL-13` and `SNTL-18` for
`asmith`, through the effective scope `all`, and for `cwhite`, through the
access grant, but only `SNTL-13` for `ghill` and `hgray`.

### IBS Requests

| Request | Type | Ticket | Incident | Upstream created | Final state |
|---|---|---|---|---|---|
| `900000` | `maintenance_incident` | `SNTL-13` | — | `T − 20d` | `declined` |
| `900001` | `maintenance_incident` | `SNTL-13` | — | `T − 5d` | `review` |
| `900002` | `maintenance_incident` | `SNTL-14` | `90001` | `T − 12d` | `accepted` |
| `900003` | `maintenance_release` | `SNTL-14` | `90001` | `T − 6d` | `accepted` |
| `900004` | `maintenance_incident` | `SNTL-18` | `90002` | `T − 9d` | `accepted` |
| `900005` | `maintenance_release` | `SNTL-18` | `90002` | `T − 2d` | `new` |
| `900006` | `maintenance_incident` | `SNTL-26` | `90003` | `T − 30d` | `accepted` |
| `900007` | `maintenance_release` | `SNTL-26` | `90003` | `T − 20d` | `review` |
| `900008` | `maintenance_incident` | `SNTL-27` | `90004` | `T − 11d` | `accepted` |
| `900009` | `maintenance_release` | `SNTL-27` | `90004` | `T − 7d` | `review` |

The evidence arrives as the sequence of complete observations that the shared
reconciliation would make over the history of the requests
(`docs/features/packages/ibs-submission-tracking.md`, Required Roots and
Delivery Derivation). Each observation is one system operation of
`apply_ibs_request_observation()`; it holds the listed requests in the listed
state, with that state's upstream update time:

| Ticket | Observation | Requests | Delivery |
|---|---|---|---|
| `SNTL-13` | 1 | `900000` `review` (`T − 19d`) | `IN_PROGRESS` |
| `SNTL-13` | 2 | `900000` `declined` (`T − 18d`); `900001` `review` (`T − 4d`) | `IN_PROGRESS` |
| `SNTL-14` | 1 | `900002` `review` (`T − 11d`) | `IN_PROGRESS` |
| `SNTL-14` | 2 | `900002` `accepted` (`T − 10d`); `900003` `new` (`T − 6d`) | `IN_PROGRESS` |
| `SNTL-14` | 3 | `900003` `accepted` (`T − 3d`), its release proven | `RELEASED` |
| `SNTL-18` | 1 | `900004` `review` (`T − 9d`) | `IN_PROGRESS` |
| `SNTL-18` | 2 | `900004` `accepted` (`T − 8d`); `900005` `new` (`T − 2d`) | `IN_PROGRESS` |
| `SNTL-26` | 1 | `900006` `review` (`T − 29d`) | `IN_PROGRESS` |
| `SNTL-26` | 2 | `900006` `accepted` (`T − 27d`); `900007` `review` (`T − 19d`) | `IN_PROGRESS` |
| `SNTL-27` | 1 | `900008` `review` (`T − 10d`) | `IN_PROGRESS` |
| `SNTL-27` | 2 | `900008` `accepted` (`T − 8d`); `900009` `review` (`T − 6d`) | `IN_PROGRESS` |

A `review` SR, an effective accepted SR, and a `new` or `review` RR establish
progress, a proven release establishes `RELEASED`, and a later observation
holds only the requests whose evidence it observes anew, as Required Roots
defines: the proving RR alone for a proven release.

Every request has one action, for the package of its Ticket `L` in the
codestream `SUSE:FLES-15-SP7:Update`, with the values of
`docs/features/packages/ibs-submission-tracking.md` (Package and Codestream
Identity, IBSRequestAction):

- a `maintenance_incident` action has the source project
  `SUSE:FLES-15-SP7:Branches`, a `SUSE:` project whose open request diff IBS
  makes available (`docs/features/integrations/ibs-integration.md`, Request
  Action Diff), the source package `L.SUSE_FLES-15-SP7_Update`, and the target
  release project
  `SUSE:FLES-15-SP7:Update`; when accepted, also the target project
  `SUSE:Maintenance:{incident}` and the target package
  `L.SUSE_FLES-15-SP7_Update`;
- a `maintenance_release` action has the source project
  `SUSE:Maintenance:{incident}`, the source package
  `L.SUSE_FLES-15-SP7_Update`, the target project `SUSE:FLES-15-SP7:Update`,
  and the target package `L.{incident}`; and
- an accepted action carries the incident of the first table and acceptinfo:
  the revision `1` and the checksum formed by the request number left-padded
  with zeros to 32 digits, for example `00000000000000000000000000900002`. An
  action that is not accepted carries no acceptinfo, and a
  `maintenance_incident` action that is not accepted carries no incident.

### Git Pull Requests

| Pull request | Type | Ticket and package | Opened | Final state |
|---|---|---|---|---|
| `fictional-pool/fictional-zlib` 21 | `package` | `SNTL-12`, `fictional-zlib` | `T − 2d` | `open` |
| `fictional-pool/fictional-libidn` 22 | `package` | `SNTL-26`, `fictional-libidn` | `T − 30d` | `merged` at `T − 22d` |
| `fictional-products/FLFO` 901 | `codestream` | `SNTL-26`, `fictional-libidn` | `T − 28d` | `closed` at `T − 25d` |
| `fictional-products/FLFO` 902 | `codestream` | `SNTL-26`, `fictional-libidn` | `T − 25d` | `merged` at `T − 22d` |

Like the IBS requests, they arrive as the sequence of complete observations
that the detector would make
(`docs/features/packages/git-track-release-detection.md`, Evidence;
Derivation). Each observation is one system operation of
`apply_git_track_observation()` for the `SUSE:FLFO:16.0` track of the package.
It holds the complete set of pull requests of the track in the listed state:

| Ticket | Observation | Pull requests | Fix count | Delivery |
|---|---|---|---|---|
| `SNTL-12` | 1 | 21 `open` | 0 | `IN_PROGRESS` |
| `SNTL-26` | 1 | 22 `open`, 901 `open` | 0 | `IN_PROGRESS` |
| `SNTL-26` | 2 | 22 `open`, 901 `closed`, 902 `open` | 0 | `IN_PROGRESS` |
| `SNTL-26` | 3 | 22 `merged`, 901 `closed`, 902 `merged` | 1 | `RELEASED` |

`SNTL-26` shows a codestream pull request that another one replaced. Its last
observation proves the fix, but `jdoe` has already set the track to `FIXED`, so
the affectedness does not change. The Ticket stays `Analyzed` although its
`fictional-libidn` Git track is `FIXED` and `RELEASED` and its Products are
released (Tickets): its
`AFFECTED` IBS track is not resolution-complete.

### References

- `CVE-2099-0001` has two automatic references from its first ingestion,
  applied by `upsert_references()` with the source `sync_nvd_cves`, the name
  of the fetcher of the represented source:
  `https://www.example.com/advisories/CVE-2099-0001` with the upstream tag
  `Vendor Advisory`, and
  `https://git.example.com/fictional-lib/commit/0123abc` with the upstream tag
  `Patch`.
- `SNTL-10` has one manual reference by `security-scanner`:
  `https://scanner.example.com/findings/CVE-2099-0010`, titled
  `Fictional scanner finding`, of type `issue`.
- `SNTL-12` has two manual references by `asmith`, created in this order:
  - `https://bugzilla.example.com/show_bug.cgi?id=1000012`, titled
    `Fictional bug report`, of type `issue`; and
  - a reference created as
    `https://advisories.example.com/fictional-openssl/draft`, titled
    `Fictional advisory draft`, of type `article`, which one
    `update_reference()` by `asmith` changes to
    `https://advisories.example.com/fictional-openssl/2099-0012`, titled
    `Fictional advisory`, with the description `Fixed in fictional-openssl
    3.0.99.`, of type `advisory`.

  `asmith` then creates
  `https://lists.example.com/fictional-openssl/2099-0012`, titled `Fictional
  mailing list post`, of type `article`, and deletes it.

### Audit Trails

The load writes no audit event itself, and its own writes of the run records
and of the aging create none. The delegated services create every
event of their contracts, so every audit trail of
`docs/features/platform/audit-trail-infrastructure.md` (Audit Trail Index)
holds events after the load:

| Audit trail | Events from the dataset |
|---|---|
| Identity | `user_created`, `role_added`, and `user_deactivated` |
| Setting | Two `setting_changed` events by `jdoe` |
| Fetcher | One `disabled` event by `jdoe` for every fetcher |
| CNA | `auto_ignore_enabled` and `auto_ignore_disabled` for `example`, then `auto_ignore_enabled` for `fictional-plugins`, all by `jdoe` |
| Ticket | The events of every Ticket creation and Ticket work operation, which hold every `TicketAuditEventType` member except `duplicate_removed`: only `revert_duplicate()` creates it, and it always registers a Ticket convergence effect (`docs/features/tickets/ticket-service.md`, `_complete_manual_zone_exit()`), which Isolation excludes |

## Operating a Dataset Backend

A dataset backend runs the API process; the Celery worker and Beat may run, and
find no enabled fetcher. The IBS RabbitMQ consumer is not needed and is run,
if at all, with `IBS_RABBITMQ_ENABLED=false`
(`docs/features/integrations/ibs-rabbitmq-integration.md`). Users sign in
through local authentication with the Credentials above.

Operations that need an external source do not complete on a dataset backend:

- adding a package through the API queries SMELT and fails
  (`docs/features/packages/package-service.md`, `add_package_to_ticket()`),
  while the search of maintained packages answers from the names of
  Maintained Package Names;
- an on-demand CVE refetch reports every source as disabled;
- the count of Bugzilla needinfo requests queries SUSE Bugzilla: it answers
  `503 BUGZILLA_UNAVAILABLE` without access to Bugzilla, and otherwise the
  real count, of public bugs only unless `BUGZILLA_API_KEY` is set
  (`docs/features/integrations/bugzilla-needinfo-count.md`);
- a manual fetcher trigger is rejected, because the fetcher is disabled; and
- enabling a fetcher would contact its external source, and is not done on a
  dataset backend.

Operations that publish a Celery task, such as the recalculation of the default
CVSS version, wait for a Celery worker.

## Drift Protection

The dataset changes with Sentinel. Two tests of
`docs/features/platform/testing-strategy.md` (Mandatory Test Scenarios →
Example Dataset) keep it aligned:

- the load test loads the complete dataset in every test run and compares the
  result with Dataset Content, so a change that breaks the load or alters its
  result fails the pull request that makes it; and
- the coverage test derives the tables and the enumerations that the dataset
  must cover from the code, so a new table or enumeration value fails it until
  the dataset covers it or its exception list names it.

A capability that the UI needs and the dataset lacks is requested as a change
of this specification.

## Security Considerations

- **Known credentials (accepted risk)**: every dataset user, the administrator
  included, has the published password of Credentials. Anyone who reaches the
  API of a dataset backend can sign in as any active dataset user. A dataset
  backend MUST therefore be reachable only from the developer's host or from
  inside its test environment, never from a shared network: its API port is
  published on the loopback interface only (`docs/deployment.md`, Loading the
  Example Dataset).
- **Empty-database guard**: the load refuses a non-empty database
  (Empty-Database Guard), so it never adds known credentials to an
  installation in use.
- **Residual risk (accepted)**: an operator who loads the dataset into a newly
  created staging or production database creates an administrator with a
  public password. The command has no configuration switch against this:
  the dataset is documented for development and test environments only, and
  `docs/deployment.md` requires verifying that no dataset user exists, in the
  Staging-Specific Notes and in the Pre-Production Checklist.
- **No real data**: every identifier is fictional, and every email address
  uses `example.com`, so no message from a dataset backend reaches a real
  person.
- **No secret**: the dataset contains no credential other than its public
  password and reads none from the environment.

## Cross-references

- `docs/architecture.md` — System Boundary; Backend Layer Architecture
- `docs/cli-reference.md` — `sentinel example-data load`
- `docs/deployment.md` — Loading the Example Dataset; Pre-Production Checklist
- `docs/conventions.md` — CLI Conventions; Example Data in Documentation;
  Caller-Owned Service Transactions
- `docs/features/platform/cli-infrastructure.md` — shared CLI mechanism
- `docs/features/packages/maintained-package-names.md` — Publication Boundary
- `docs/features/platform/testing-strategy.md` — Example Dataset scenarios
- `docs/features/identity/rbac.md` — Predefined Roles
- `docs/features/identity/local-authentication.md` — local sign-in
