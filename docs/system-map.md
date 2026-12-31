# System Map

Visual overview of the Sentinel platform. This document provides navigational
diagrams to understand how components, data, and features relate to each
other. For full details, follow the links to the relevant specification
documents.

## Table of Contents

- [System Components](#system-components)
- [Data Model](#data-model)
- [Data Flows](#data-flows)
  - [CVE Ingestion](#cve-ingestion)
  - [Package and Release Tracking](#package-and-release-tracking)
  - [Ticket Lifecycle](#ticket-lifecycle)
  - [Ticket Status Zones](#ticket-status-zones)
- [Feature Specification Map](#feature-specification-map)

---

## System Components

How the main components of Sentinel connect to each other and to external
services. See [architecture.md](architecture.md) for architectural
decisions and design constraints.

```mermaid
flowchart TB
    subgraph backend["Backend"]
        API["FastAPI API<br/>(api/v1/)"]
        SVC["Services<br/>(business logic)"]
        MDL["SQLAlchemy Models"]
        API --> SVC --> MDL
    end

    subgraph taskqueue["Task Queue"]
        BEAT["Celery Beat<br/>(scheduler)"]
        WORKER["Celery Workers<br/>(background tasks)"]
        GITWORKER["Git Worker<br/>(git-based fetchers)"]
        BEAT -->|triggers| WORKER
        BEAT -->|triggers| GITWORKER
    end

    subgraph datastores["Data Stores"]
        PG[("PostgreSQL")]
        RD[("Redis<br/>(broker + cache +<br/>ephemeral status)")]
    end

    CONSUMER["IBS RabbitMQ<br/>Consumer"]

    subgraph external["External Services"]
        NVD["NVD<br/>(services.nvd.nist.gov)"]
        MITRE["MITRE cvelistV5<br/>(github.com)"]
        KERNEL["Linux Kernel<br/>(git.kernel.org)"]
        REDHAT["Red Hat<br/>(access.redhat.com)"]
        IBS["IBS<br/>(build.suse.de)"]
        SUSEGIT["SUSE Git<br/>(src.suse.de)"]
        SMELT["SMELT<br/>(smelt.suse.de)"]
        AIMAAS["AIMAAS<br/>(aimaas.suse.de)"]
        RABBIT["IBS RabbitMQ<br/>(rabbit.suse.de)"]
        IDP["SUSE IdP<br/>(id.suse.com)"]
    end

    MDL --> PG
    WORKER --> PG
    WORKER <--> RD
    GITWORKER --> PG
    GITWORKER <--> RD
    BEAT <--> RD
    CONSUMER -->|"inline domain writes"| PG

    API -.->|"OIDC/SSO (deferred)"| IDP

    WORKER -->|"REST API"| NVD
    WORKER -->|"REST API"| REDHAT
    WORKER -->|"REST API"| IBS
    WORKER -->|"REST API"| SUSEGIT
    WORKER -->|"REST API"| SMELT
    WORKER -->|"REST API"| AIMAAS

    GITWORKER -->|"Git (clone/fetch)"| MITRE
    GITWORKER -->|"Git (clone/fetch)"| KERNEL

    CONSUMER -->|"AMQP"| RABBIT
    CONSUMER -->|"current request/source state"| IBS
    CONSUMER -->|"current pull request/source state"| SUSEGIT
    CONSUMER -->|"codestream locations"| SMELT
    CONSUMER -->|"best-effort heartbeat"| RD

    style backend fill:#fef3c7,stroke:#d97706
    style taskqueue fill:#fce7f3,stroke:#db2777
    style datastores fill:#d1fae5,stroke:#059669
    style external fill:#f3e8ff,stroke:#7c3aed
```

The dashed SSO connection to the SUSE IdP belongs to
[sso-authentication.md](features/identity/sso-authentication.md#status), a
deferred specification.

---

## Data Model

Entity-relationship diagram showing all database tables and their
connections. Only primary keys and foreign keys are shown for readability.
See [data-model.md](data-model.md) for full column details.

The diagram contains 37 tables across the groups summarized below.
`RoleMapping` belongs to
[identity-provisioning.md](features/identity/identity-provisioning.md#status),
a deferred specification, and has no physical table while that specification
is deferred.

```mermaid
erDiagram
    CVE {
        UUID id PK
        VARCHAR cve_id UK
        VARCHAR severity
        VARCHAR cve_state
        UUID cna_id FK "nullable"
    }

    CNA {
        UUID id PK
        UUID org_id UK
        BOOLEAN auto_ignore
    }

    CNAAuditEvent {
        UUID id PK
        UUID cna_id FK
        UUID user_id FK "nullable"
        VARCHAR event_type
    }

    CVESource {
        UUID id PK
        UUID cve_id FK
        VARCHAR source
        VARCHAR status
    }

    CVECVSSAssessment {
        UUID id PK
        UUID cve_id FK
        VARCHAR provider_name
        VARCHAR cvss_version
        DECIMAL score
    }

    CVEExternalIdentifier {
        UUID id PK
        UUID cve_id FK
        VARCHAR source
        VARCHAR identifier
    }

    CVEAffectedVersion {
        UUID id PK
        UUID cve_id FK
        VARCHAR source_container
        VARCHAR vendor "nullable"
        VARCHAR product "nullable"
    }

    CVECWE {
        UUID id PK
        UUID cve_id FK
        VARCHAR cwe_id
        VARCHAR source
    }

    CVESSVCAssessment {
        UUID id PK
        UUID cve_id FK "unique"
        VARCHAR exploitation
    }

    CVEKEVEntry {
        UUID id PK
        UUID cve_id FK "unique"
        DATE date_added
    }

    CVEEPSSScore {
        UUID id PK
        UUID cve_id FK "unique"
        FLOAT score
        FLOAT percentile
    }

    Ticket {
        UUID id PK
        INTEGER sequence_id UK
        UUID cve_id FK "nullable, unique"
        VARCHAR status
        BOOLEAN is_confidential
        UUID assignee_id FK "nullable"
        UUID duplicate_of_id FK "nullable, self-ref"
    }

    TicketAuditEvent {
        UUID id PK
        UUID ticket_id FK
        UUID user_id FK "nullable"
        VARCHAR event_type
    }

    TicketAccessGrant {
        UUID ticket_id PK_FK
        UUID user_id PK_FK
        UUID granted_by_id FK
    }

    TicketReference {
        UUID id PK
        UUID ticket_id FK
        TEXT url
    }

    TicketPackage {
        UUID id PK
        UUID ticket_id FK
        VARCHAR package_name
    }
    TicketPackageMaintainer {
        UUID id PK
        UUID ticket_package_id FK
        UUID user_id FK
    }

    TicketPackageTrack {
        UUID id PK
        UUID ticket_package_id FK
        VARCHAR workflow_type
        VARCHAR reference
        VARCHAR status
        VARCHAR delivery_status
    }

    TicketPackageProduct {
        UUID id PK
        UUID ticket_package_track_id FK
        UUID product_id FK
        BOOLEAN eligible
        BOOLEAN is_eligible_override
        VARCHAR release_evidence "nullable"
        TIMESTAMPTZ released_at "nullable"
    }

    Product {
        UUID id PK
        VARCHAR cpe UK
        VARCHAR name
        VARCHAR version
        DECIMAL cvss_threshold "nullable"
        DATE first_customer_ship_date "nullable"
        DATE general_support_end_date "nullable"
        DATE extended_support_end_date "nullable"
        DATE reactive_support_end_date "nullable"
        TIMESTAMPTZ catalog_last_seen_at
    }

    ProductRepository {
        UUID id PK
        UUID product_id FK
        VARCHAR repo_name
        TIMESTAMPTZ catalog_last_seen_at
    }

    MaintainedPackage {
        UUID id PK
        VARCHAR name UK
        TIMESTAMPTZ created_at
    }

    User {
        UUID id PK
        VARCHAR username UK
        VARCHAR email UK
        UUID external_id "UNIQUE, nullable"
        UUID manager_id FK "nullable"
    }

    UserRole {
        UUID id PK
        UUID user_id FK
        VARCHAR role
        VARCHAR group_name
        UUID assigned_by FK "nullable"
    }

    RoleMapping {
        UUID id PK
        VARCHAR group_name
        VARCHAR role
        UUID created_by FK
    }

    Session {
        UUID id PK
        UUID user_id FK
        TIMESTAMPTZ expires_at
        BOOLEAN is_active
    }

    ApiKey {
        UUID id PK
        UUID user_id FK
        VARCHAR key_hash UK
        VARCHAR prefix
        VARCHAR name
        TIMESTAMPTZ expires_at "nullable"
        TIMESTAMPTZ revoked_at "nullable"
        UUID revoked_by FK "nullable"
    }

    IdentityAuditEvent {
        UUID id PK
        VARCHAR event_type
        UUID user_id FK "nullable"
        UUID target_user_id FK "nullable"
    }

    SystemSetting {
        VARCHAR key PK
        VARCHAR value
    }

    SettingAuditEvent {
        UUID id PK
        VARCHAR event_type
        VARCHAR setting_key
        UUID user_id FK "nullable"
    }

    GitTrackPullRequest {
        UUID id PK
        UUID ticket_package_track_id FK
        VARCHAR pull_request_type
        VARCHAR repository
        INTEGER number
        VARCHAR state
    }

    TrackReleaseCheckpoint {
        UUID id PK
        UUID ticket_package_track_id FK
        VARCHAR srcmd5
        TIMESTAMPTZ last_seen_at
    }

    IBSRequest {
        UUID id PK
        INTEGER request_number UK
        VARCHAR state
        INTEGER superseded_by_request_number "nullable"
        TIMESTAMPTZ upstream_created_at
        TIMESTAMPTZ upstream_updated_at
    }

    IBSRequestAction {
        UUID id PK
        UUID ibs_request_id FK
        VARCHAR action_type
        VARCHAR logical_package
        VARCHAR codestream_name
        INTEGER incident_number "nullable"
    }

    IBSRequestActionTrack {
        UUID id PK
        UUID ibs_request_action_id FK
        UUID ticket_package_track_id FK
    }

    FetcherConfig {
        VARCHAR fetcher_name PK
        BOOLEAN enabled
    }

    FetcherRun {
        UUID id PK
        VARCHAR fetcher_name FK
        VARCHAR status
        UUID triggered_by_user_id FK "nullable"
    }

    FetcherAuditEvent {
        UUID id PK
        VARCHAR fetcher_name FK
        VARCHAR event_type
        UUID user_id FK "nullable"
    }

    CNA |o--o{ CVE : "owns record of"
    CNA ||--o{ CNAAuditEvent : "has policy events"
    CNAAuditEvent }o--o| User : "performed by"
    CVE ||--o{ CVESource : "has sources"
    CVE ||--o{ CVECVSSAssessment : "has assessments"
    CVE ||--o{ CVEExternalIdentifier : "has external identifiers"
    CVE ||--o{ CVEAffectedVersion : "has affected versions"
    CVE ||--o{ CVECWE : "has weaknesses"
    CVE ||--o| CVESSVCAssessment : "has SSVC assessment"
    CVE ||--o| CVEKEVEntry : "is in KEV catalog"
    CVE ||--o| CVEEPSSScore : "has EPSS score"
    CVE |o--o| Ticket : "tracked by"

    Ticket ||--o{ TicketAuditEvent : "has events"
    Ticket ||--o{ TicketAccessGrant : "has access grants"
    Ticket ||--o{ TicketReference : "has references"
    Ticket ||--o{ TicketPackage : "has packages"
    Ticket }o--o| User : "assigned to"
    Ticket }o--o| Ticket : "duplicate of"

    TicketAccessGrant }o--|| User : "granted to"
    TicketAccessGrant }o--|| User : "granted by"

    TicketPackage ||--o{ TicketPackageTrack : "has tracks"
    TicketPackage ||--o{ TicketPackageMaintainer : "has maintainers"
    TicketPackageMaintainer }o--|| User : "references"
    TicketPackageTrack ||--o{ TicketPackageProduct : "has products"
    TicketPackageTrack ||--o| TrackReleaseCheckpoint : "has release checkpoint"
    TicketPackageTrack ||--o{ GitTrackPullRequest : "has pull requests"
    TicketPackageProduct }o--|| Product : "targets"

    Product ||--o{ ProductRepository : "has repositories"

    User ||--o{ UserRole : "has roles"
    User ||--o{ Session : "has sessions"
    User ||--o{ ApiKey : "owns keys"
    User ||--o{ TicketAuditEvent : "performed"
    RoleMapping }o--|| User : "created by"
    ApiKey }o--o| User : "revoked by"
    IdentityAuditEvent }o--o| User : "performed by"
    IdentityAuditEvent }o--o| User : "targets"

    IBSRequest ||--o{ IBSRequestAction : "has actions"
    IBSRequestAction ||--o{ IBSRequestActionTrack : "has track links"
    IBSRequestActionTrack }o--|| TicketPackageTrack : "correlates"

    FetcherConfig ||--o{ FetcherRun : "has runs"
    FetcherConfig ||--o{ FetcherAuditEvent : "has audit events"
    SystemSetting ||--o{ SettingAuditEvent : "has audit events"
    FetcherRun }o--o| User : "triggered by"
    FetcherAuditEvent }o--o| User : "performed by"
    SettingAuditEvent }o--o| User : "performed by"
```

### Entity Groups

| Group | Tables | Purpose |
|-------|--------|---------|
| **CVE Core** | CVE, CVESource, CVECVSSAssessment, CVEExternalIdentifier, CNA, CNAAuditEvent | Vulnerability data from external sources — drives ticket creation and severity; the CNA that owns each record, its auto-ignore policy, and that policy's audit trail |
| **CVE Enrichment** | CVEAffectedVersion, CVECWE, CVESSVCAssessment, CVEKEVEntry, CVEEPSSScore | Supplementary CVE intelligence from secondary sources (CISA, FIRST) |
| **Ticket Domain** | Ticket, TicketAuditEvent, TicketAccessGrant, TicketReference, TicketPackage, TicketPackageMaintainer, TicketPackageTrack, GitTrackPullRequest, TicketPackageProduct | Security workflow, audit trail, and access control |
| **Product Domain** | Product, ProductRepository, MaintainedPackage | SUSE distribution products and update repositories, and the names of the source packages that SMELT maintains |
| **Identity Domain** | User, UserRole, RoleMapping (deferred), Session, ApiKey, IdentityAuditEvent | Users, roles, sessions, API keys, and identity audit trail |
| **IBS Integration** | IBSRequest, IBSRequestAction, IBSRequestActionTrack | Current IBS request parents, normalized submission/release actions, and exact track correlations |
| **Platform** | FetcherConfig, FetcherRun, FetcherAuditEvent, SystemSetting, SettingAuditEvent | Background task monitoring and system configuration |
| **Operational** | TrackReleaseCheckpoint | Per-track expanded IBS source state last successfully examined |

---

## Data Flows

### CVE Ingestion

How CVEs flow from all external sources into Sentinel, trigger ticket creation,
and hand package candidates to post-commit resolution. The nine current CVE
sources share one source-neutral boundary, so the diagram represents the
sources as a group rather than duplicating one pipeline per source. See
[features/tickets/cve-tracking.md](features/tickets/cve-tracking.md),
[features/tickets/cve-service.md](features/tickets/cve-service.md),
[features/tickets/cvss-scoring.md](features/tickets/cvss-scoring.md), and
[features/packages/package-service.md](features/packages/package-service.md).

```mermaid
flowchart LR
    subgraph sources["External CVE Sources (9)"]
        SRC["NVD · MITRE cvelistV5 · Linux Kernel<br/>Red Hat · GHSA · OSV · CISA KEV · FIRST EPSS<br/>SUSE Bugzilla"]
    end

    subgraph dispatch["Scheduling and Dispatch"]
        PERIODIC["Periodic fetchers<br/>BaseCVEFetcher.execute()<br/>(source-specific Beat schedule)"]
        ONDEMAND["fetch_single_cve<br/>on-demand sub-operation"]
        CATCHUP["catch_up()<br/>(Ticket convergence)"]
        RETRY["evaluate_failed_cve_sources<br/>(daily, 30-day failure window)"]
        DIRECT["fetcher.fetch_single()<br/>direct call, no pending marker"]
        REDIS["Redis<br/>fetch_pending marker<br/>dedup + pending overlay (best-effort)"]
    end

    subgraph boundary["Shared Boundary: BaseCVEFetcher / cve_service"]
        UPSERT["upsert_cve()<br/>Phase 1: DB-only transaction"]
        CVSS["CVSS batch + severity<br/>+ Product eligibility<br/>+ Ticket priority refresh"]
        NEWTKT["Auto-create Ticket (New)"]
        REFS["reference_service<br/>automatic references"]
        SRCLATEST["CVESource latest-state<br/>one row per (cve_id, source)"]
    end

    COMMIT["Commit<br/>release CVE and Ticket locks"]
    HANDOFF["Post-commit best-effort<br/>package handoff<br/>resolve_ticket_packages"]
    FRESH["Post-commit freshness<br/>publication (Redis + Celery)"]

    READ_PROT["Protected per-CVE source read<br/>CVE accessibility applied"]
    READ_GLOBAL["Global source listing<br/>CVE accessibility applied"]

    SRC --> PERIODIC
    PERIODIC --> UPSERT
    RETRY -.-> ONDEMAND
    CATCHUP -.-> DIRECT
    DIRECT --> UPSERT
    ONDEMAND --> UPSERT
    ONDEMAND -.-> REDIS

    UPSERT --> NEWTKT --> CVSS --> SRCLATEST --> REFS
    REFS --> COMMIT
    COMMIT -.->|"best-effort"| HANDOFF
    COMMIT -.->|"best-effort"| FRESH
    FRESH -.-> REDIS

    SRCLATEST --> READ_PROT
    SRCLATEST --> READ_GLOBAL
    REDIS -.->|"best-effort pending overlay"| READ_PROT

    style sources fill:#f3e8ff,stroke:#7c3aed
    style dispatch fill:#fce7f3,stroke:#db2777
    style boundary fill:#d1fae5,stroke:#059669
```

Reading the diagram:

- **Periodic fetchers** run source-specific Beat schedules. **On-demand**
  `fetch_single_cve` and the daily **failure evaluator** reuse the on-demand
  publication path and its Redis pending marker; **catch-up** instead calls
  `fetcher.fetch_single()` directly through Ticket convergence and does not
  create or inspect the marker. All paths converge on the same per-CVE boundary.
- `BaseCVEFetcher` and `cve_service.upsert_cve()` form the shared, source-neutral
  boundary. Phase 1 is one database-only PostgreSQL transaction in the
  authoritative order: CVE merge, Ticket, CVSS batch and lifecycle,
  `CVESource` latest-state, then references. No external I/O occurs while the
  CVE or Ticket lock is held.
- Commit releases the CVE and Ticket locks **before** any post-commit effect.
  The pure package-candidate handoff and the freshness publication are
  best-effort and never reclassify committed ingestion.
- Redis holds only the ephemeral `fetch_pending` deduplication marker and the
  best-effort pending overlay; it is never authoritative. When the overlay read
  fails, the per-CVE read falls back to the complete durable status.
- The **protected per-CVE read** (`GET /api/v1/cves/{cve_id}/sources`) applies
  CVE accessibility and returns `404 CVE_NOT_FOUND` for missing or inaccessible
  CVEs. The **global source listing** (`GET /api/v1/cve-sources`) applies the
  same accessibility as a list: it returns only the records of accessible CVEs
  and excludes the others from the page and the total.

User-attributed creation or mutation paths that may assign first stabilize the
acting User's assignment eligibility. System ingestion does not assign and omits
that User root; its database order remains CVE then Ticket.

### Package and Release Tracking

How packages are resolved, tracked across codestreams and products, and how
releases are detected. See
[features/packages/package-model.md](features/packages/package-model.md),
[features/integrations/ibs-integration.md](features/integrations/ibs-integration.md),
[features/integrations/ibs-rabbitmq-integration.md](features/integrations/ibs-rabbitmq-integration.md),
[features/packages/ibs-submission-tracking.md](features/packages/ibs-submission-tracking.md),
[features/packages/git-track-release-detection.md](features/packages/git-track-release-detection.md),
and
[features/packages/git-product-release-detection.md](features/packages/git-product-release-detection.md).

```mermaid
flowchart LR
    subgraph add_pkg["Package Addition"]
        VA_ADD["VA adds package<br/>to ticket"]
        CPE_MATCH["Post-commit task:<br/>resolve_ticket_packages"]
    end

    subgraph resolve["Resolution (on-demand)"]
        SMELT_Q["Query SMELT<br/>maintained (v2)"]
        SMELT_M["Query SMELT<br/>maintainership"]
        PACKAGE_UNIT["Independent transaction<br/>(one package)"]
        CREATE_CS["Create<br/>TicketPackageTrack<br/>(per codestream)"]
        CREATE_PR["Create<br/>TicketPackageProduct<br/>(per product)"]
        CREATE_PM["Create additive<br/>TicketPackageMaintainer"]
    end

    subgraph status["Track Status & Eligibility"]
        VA_SET["VA sets codestream<br/>status"]
        ELIG["Eligibility check<br/>(CVSS vs threshold)"]
        ELIG_OVR["VA overrides<br/>product eligibility"]
    end

    subgraph release["Release Detection"]
        direction TB
        RT["Real-time:<br/>IBS RabbitMQ<br/>Consumer"]
        PERIODIC["Periodic:<br/>detect_ibs_track_releases<br/>(daily 02:00 UTC)"]
        SELECT["Select exact existing<br/>IBS project + package tracks"]
        INFO["Targeted IBS source info<br/>(expanded srcmd5)"]
        CHECKPOINT["Per-track checkpoint<br/>(TrackReleaseCheckpoint)"]
        DIFF["Expanded IBS diff<br/>(canonical Ticket CVE)"]
        CS_REL["Codestream → FIXED"]

        RT --> SELECT
        PERIODIC --> SELECT
        SELECT --> INFO
        INFO --> CHECKPOINT
        CHECKPOINT --> DIFF
        DIFF --> CS_REL
    end

    subgraph prod_release["Product Release"]
        PROD_PERIODIC["detect_ibs_product_releases<br/>(daily 04:00 UTC)"]
        REPOS["Current repositories,<br/>then historical fallback"]
        UINFO["Validate repomd + updateinfo<br/>integrity and resource bounds"]
        MATCH["Stable security advisory<br/>+ exact CVE/source package<br/>(+ codestream's source RPM when<br/>the Product has several tracks)"]
        TRACK_EV["No advisory: IBS track releases<br/>that reached the Product or<br/>that its pool ships,<br/>then codestream GA project"]
        PKG_SVC["package_service<br/>atomic mutation + audit"]
        PR_REL["Product release_evidence set<br/>(advisory, track_release,<br/>product_ga, codestream_ga)"]

        PROD_PERIODIC --> REPOS --> UINFO --> MATCH --> PKG_SVC --> PR_REL
        MATCH -->|no match| TRACK_EV --> PKG_SVC
    end

    subgraph request_delivery["IBS Request and Delivery Reconciliation"]
        direction TB
        REQ_EVENT["IBS RabbitMQ consumer:<br/>inline request-number wake-up"]
        REQ_PERIODIC["sync_ibs_requests<br/>(daily 02:30 UTC)"]
        REQ_CATCHUP["Package-add / Ticket convergence<br/>catch-up"]
        CURRENT["Point-fetch current request detail<br/>+ action diffs and source history"]
        SHARED["Shared authoritative<br/>track-scope reconciliation"]
        subgraph request_tx["One atomic track-scope PostgreSQL transaction"]
            REQUEST_PARENT["Upsert IBSRequest<br/>(current parent state)"]
            REQUEST_ACTION["Upsert IBSRequestAction<br/>(submission / release action)"]
            ACTION_TRACK["Upsert IBSRequestActionTrack<br/>(exact action / track join)"]
            DELIVERY["Derive TicketPackageTrack<br/>delivery_status"]
        end

        REQ_EVENT --> CURRENT
        REQ_PERIODIC --> CURRENT
        REQ_CATCHUP --> CURRENT
        CURRENT --> SHARED
        SHARED --> REQUEST_PARENT --> REQUEST_ACTION --> ACTION_TRACK --> DELIVERY
    end

    subgraph git_detection["Git Track Detection"]
        direction TB
        GIT_PERIODIC["detect_git_track_releases<br/>(daily 03:30 UTC)"]
        GIT_CATCHUP["Package-add / Ticket convergence<br/>catch-up"]
        GIT_EVENT["IBS RabbitMQ consumer:<br/>pull request wake-up"]
        GIT_READ["Read codestream branch,<br/>package changelog,<br/>and pull requests"]
        subgraph git_tx["One atomic track PostgreSQL transaction"]
            GIT_PR["Reconcile<br/>GitTrackPullRequest"]
            GIT_DELIVERY["Derive TicketPackageTrack<br/>delivery_status"]
            GIT_FIXED["Codestream → FIXED"]
        end

        GIT_PERIODIC --> GIT_READ
        GIT_CATCHUP --> GIT_READ
        GIT_EVENT --> GIT_READ
        GIT_READ --> GIT_PR --> GIT_DELIVERY
        GIT_READ -->|"codestream state"| GIT_DELIVERY
        GIT_READ --> GIT_FIXED
    end

    subgraph git_prod_release["Git Product Release"]
        direction TB
        GPR_PERIODIC["detect_git_product_releases<br/>(daily 04:30 UTC)"]
        GPR_UINFO["Product repositories:<br/>validate repomd + updateinfo"]
        GPR_MATCH["Stable security advisory<br/>+ exact CVE/source package"]
        GPR_BUILD["No advisory: Product primary<br/>ships a build that a track<br/>advisory published no earlier<br/>than the first advisory of the fix"]
        GPR_PKG_SVC["package_service<br/>atomic mutation + audit"]
        GPR_LOG["No shipped build: every build<br/>that the first SUSE:Products:<br/>repository ships names the CVE<br/>in its changelog<br/>(ranged package headers)"]
        GPR_REL["Product release_evidence set<br/>(advisory, shipped_build,<br/>shipped_changelog)"]

        GPR_PERIODIC --> GPR_UINFO --> GPR_MATCH --> GPR_PKG_SVC --> GPR_REL
        GPR_MATCH -->|no match| GPR_BUILD --> GPR_PKG_SVC
        GPR_BUILD -->|no match| GPR_LOG --> GPR_PKG_SVC
    end

    VA_ADD --> SMELT_Q
    CPE_MATCH -.->|"best-effort handoff"| SMELT_Q
    SMELT_Q --> SMELT_M --> PACKAGE_UNIT
    PACKAGE_UNIT --> CREATE_CS --> CREATE_PR
    PACKAGE_UNIT --> CREATE_PM
    CREATE_CS -.->|"post-commit acceleration"| REQ_CATCHUP
    CREATE_CS -.->|"post-commit acceleration"| GIT_CATCHUP

    VA_SET --> ELIG
    ELIG_OVR -.->|manual| ELIG

    style add_pkg fill:#e0f2fe,stroke:#0284c7
    style resolve fill:#fef3c7,stroke:#d97706
    style status fill:#d1fae5,stroke:#059669
    style release fill:#fce7f3,stroke:#db2777
    style prod_release fill:#f3e8ff,stroke:#7c3aed
    style request_delivery fill:#ede9fe,stroke:#7c3aed
    style git_detection fill:#ffedd5,stroke:#ea580c
    style git_prod_release fill:#fae8ff,stroke:#a21caf
```

### Ticket Lifecycle

State machine for ticket status transitions. Gates control automatic
transitions between Analysis, Analyzed, and Resolved. See
[features/tickets/tickets.md](features/tickets/tickets.md).

```mermaid
flowchart TD
    NEW["🔵 New"]
    ANALYSIS["🟡 Analysis"]
    ANALYZED["🟢 Analyzed"]
    RESOLVED["✅ Resolved"]
    IGNORED["⚪ Ignored"]
    DUPLICATED["🔗 Duplicated"]

    NEW -->|"assignment or<br/>any modifying operation"| ANALYSIS
    NEW -->|"manual, CVE rejection,<br/>or CNA policy"| IGNORED

    ANALYSIS -->|"✓ all gates met:<br/>≥1 included track,<br/>no actionable ANALYSIS tracks,<br/>severity set,<br/>≥1 accepted-version SUSE CVSS (if CVE)"| ANALYZED
    ANALYSIS -->|"manual"| IGNORED

    ANALYZED -->|"✓ all tracks<br/>resolution-complete"| RESOLVED
    ANALYZED -->|"gate conditions<br/>no longer met"| ANALYSIS

    RESOLVED -->|"resolved gates broken,<br/>analyzed gates still met"| ANALYZED
    RESOLVED -->|"both gates broken"| ANALYSIS

    NEW -->|"manual"| DUPLICATED
    ANALYSIS -->|"manual"| DUPLICATED
    ANALYZED -->|"manual"| DUPLICATED
    RESOLVED -->|"manual"| DUPLICATED

    DUPLICATED -->|"ticket_service<br/>revert"| ANALYSIS
    IGNORED -->|"ticket_service<br/>reopen"| ANALYSIS

    style NEW fill:#dbeafe,stroke:#2563eb
    style ANALYSIS fill:#fef9c3,stroke:#ca8a04
    style ANALYZED fill:#dcfce7,stroke:#16a34a
    style RESOLVED fill:#d1fae5,stroke:#059669
    style IGNORED fill:#f3f4f6,stroke:#6b7280
    style DUPLICATED fill:#e0e7ff,stroke:#4f46e5
```

**Analyzed gate** (all must be true):
- At least one manually included `TicketPackageTrack`
- No actionable `TicketPackageTrack` in `ANALYSIS` status
- Severity is determined (not `NULL`)
- If CVE is associated: at least one canonical SUSE assessment exists in any
  accepted CVSS version (currently v2.0, v3.0, v3.1, or v4.0)

**Resolved gate**: every actionable `TicketPackageTrack` is
resolution-complete: (a) `NOT_AFFECTED`/`WONT_FIX`, or (b) `FIXED`, with all
actionable eligible Products having `release_evidence IS NOT NULL` when the
Ticket has a CVE and no release requirement when it is CVE-less, or (c)
`AFFECTED` with no actionable eligible Products. Actionability combines manual
hierarchical exclusion with derived Product EOL; it is not persisted. Delivery
status (`PENDING`/`IN_PROGRESS`/`RELEASED`) is tracked independently for
workflow visibility but is not a gate condition.

Assignment is serialized separately from Ticket status. Only a user eligible
to be the assignee can own a Ticket: active, not a bot account, holding
`triage_ticket`, and with scope `all` for a confidential Ticket
([features/identity/rbac.md](features/identity/rbac.md), Business Rule 10).
Assignment-capable paths lock the prospective User before optional CVE and
Ticket roots; deactivation, bot marking, and an active manual role-origin
removal lock the same User incompatibly and then clear the active-status
assignments that they make ineligible in Ticket UUID order. Making a Ticket
confidential clears an ineligible active-status assignee under the Ticket lock.
Reconciliation defensively clears an ineligible assignee when its final
gate result is `Analysis` or `Analyzed`, while `Resolved` preserves the current
assignee. The current assignee can also clear their own assignment under the
Ticket lock alone, without a status change. An explicit assignment or
self-unassignment can state the assignee that it expects to replace; a stale
expectation fails under the Ticket lock with no effect.

### Ticket Status Zones

The ticket state machine is divided into distinct zones that determine how
status transitions are governed. See
[features/tickets/ticket-mutations.md](features/tickets/ticket-mutations.md)
for the authoritative zone definitions and gate evaluation logic.

```mermaid
flowchart TD
    subgraph pre["PRE-STATE"]
        direction LR
        NEW["New"]
        NOTE_PRE["reconcile_ticket_status() skips<br/>this status entirely"]
    end

    subgraph gate["GATE ZONE — automatic status via reconcile_ticket_status()"]
        direction TB
        ANALYSIS["Analysis<br/>(floor)"]
        ANALYZED["Analyzed"]
        RESOLVED["Resolved"]

        ANALYSIS -->|"Gate #1 met"| ANALYZED
        ANALYZED -->|"Gate #1 unmet"| ANALYSIS
        ANALYZED -->|"Gate #2 met"| RESOLVED
        RESOLVED -->|"Gate #2 unmet"| ANALYZED
        RESOLVED -->|"Both gates unmet"| ANALYSIS
    end

    subgraph manual["NON-GATE ZONE (Manual) — gate mutations blocked"]
        direction LR
        IGNORED["Ignored"]
        DUPLICATED["Duplicated"]
        NOTE_MANUAL["Gate-relevant mutations → 409<br/>reconcile_ticket_status() never runs"]
    end

    subgraph gates_ref["Gate Conditions"]
        direction LR
        G1["<b>Gate #1 (→ Analyzed)</b><br/>① ≥1 manually included track<br/>② all actionable tracks decided<br/>③ severity determined<br/>④ ≥1 canonical SUSE assessment in any accepted version (CVE only)"]
        G2["<b>Gate #2 (→ Resolved)</b><br/>Every actionable track is resolution-complete:<br/>(a) NOT_AFFECTED / WONT_FIX, or<br/>(b) FIXED + CVE-aware Product release rule, or<br/>(c) AFFECTED + no actionable eligible Products"]
    end

    %% Entry from pre-state to gate zone
    NEW -->|"first assignment<br/>(irreversible)"| ANALYSIS

    %% Exit to manual zone
    NEW -->|"ignore / CVE rejection /<br/>CNA policy"| IGNORED
    ANALYSIS -->|"ignore"| IGNORED
    ANALYSIS -->|"mark duplicate"| DUPLICATED
    ANALYZED -->|"mark duplicate"| DUPLICATED
    RESOLVED -->|"mark duplicate"| DUPLICATED

    %% Re-entry from manual zone to gate zone
    IGNORED -->|"ticket_service<br/>reopen"| ANALYSIS
    DUPLICATED -->|"ticket_service<br/>revert"| ANALYSIS

    %% Styling
    style pre fill:#dbeafe,stroke:#2563eb
    style gate fill:#dcfce7,stroke:#16a34a
    style manual fill:#f3f4f6,stroke:#6b7280
    style gates_ref fill:#fef9c3,stroke:#ca8a04

    style NEW fill:#bfdbfe,stroke:#2563eb
    style ANALYSIS fill:#fef08a,stroke:#ca8a04
    style ANALYZED fill:#86efac,stroke:#16a34a
    style RESOLVED fill:#6ee7b7,stroke:#059669
    style IGNORED fill:#e5e7eb,stroke:#6b7280
    style DUPLICATED fill:#c7d2fe,stroke:#4f46e5

    style NOTE_PRE fill:none,stroke:none
    style NOTE_MANUAL fill:none,stroke:none
```

**Zone summary:**

| Zone | Statuses | Governed by | Gate mutations |
|------|----------|-------------|----------------|
| Pre-state | `New` | Explicit assignment only | Allowed but do not trigger reconciliation |
| Gate zone | `Analysis`, `Analyzed`, `Resolved` | `reconcile_ticket_status()` — sole authority | Allowed; each triggers reconciliation |
| Non-gate zone | `Ignored`, `Duplicated` | Explicit user actions | **Blocked** (`TicketNotMutableError` → 409) |

For re-entry from the non-gate zone, the public `ticket_service` workflow sets
the floor (`Analysis`), then its private `_complete_manual_zone_exit()` helper
invokes the package-owned synchronous convergence for existing automatic
Product eligibility and calls `ticket_mutations.reconcile_ticket_status()`
exactly once to promote to the correct status in a single transaction.

---

## Feature Specification Map

How the feature specifications relate to each other. Arrows indicate
dependencies (A → B means A depends on or references B). Specs are
grouped by domain. See individual specs in [features/](features/).

```mermaid
flowchart TD
    subgraph core["Core"]
        TICKETS["tickets"]
        HISTORY["ticket-audit-log"]
        PKG["package-model"]
    end

    subgraph ingestion["Data Ingestion"]
        CVE["cve-tracking"]
        CVSS["cvss-scoring"]
        REFS["references"]
        CPE_MAP["cpe-package-mapping"]
    end

    subgraph integration["External Integration"]
        OBS["ibs-integration"]
        RABBIT["ibs-rabbitmq-integration"]
        SUBMISSION["ibs-submission-tracking"]
        TRACK_RELEASE["ibs-track-release-detection"]
        GIT_TRACK["git-track-release-detection"]
        GIT_PRODUCT["git-product-release-detection"]
        PRODUCT_RELEASE["ibs-product-release-detection"]
        REPO_DOWNLOADS["product-repository-downloads"]
        MAINTAINERSHIP["package-maintainership"]
        MAINT["maintainer"]
    end

    subgraph identity["Identity and Access"]
        IDP["identity-provisioning"]
        RBAC["rbac"]
    end

    subgraph platform["Platform"]
        SETTINGS["system-settings"]
        CVSS_OPS["default-cvss-version-operations"]
        FETCHER_INFRA["fetcher-infrastructure"]
        CVE_FETCHER_INFRA["cve-fetcher-infrastructure"]
        GIT_FETCHER_INFRA["git-fetcher-infrastructure"]
        NETWORKING["networking"]
        FETCHER["fetcher-operations"]
    end

    %% Core internal links
    TICKETS <--> PKG
    TICKETS --> HISTORY

    %% Ingestion → Core
    CVE --> TICKETS
    CVE --> CVSS
    CVE --> REFS
    CVE --> CPE_MAP
    CPE_MAP --> PKG
    CVSS --> TICKETS
    CVSS --> PKG

    %% Integration → Core
    OBS --> PKG
    RABBIT --> PKG
    RABBIT --> OBS
    RABBIT --> SUBMISSION
    SUBMISSION --> OBS
    SUBMISSION --> PKG
    TRACK_RELEASE --> OBS
    RABBIT --> TRACK_RELEASE
    RABBIT --> GIT_TRACK
    TRACK_RELEASE --> PKG
    GIT_TRACK --> PKG
    PRODUCT_RELEASE --> OBS
    PRODUCT_RELEASE --> PKG
    PRODUCT_RELEASE --> REPO_DOWNLOADS
    GIT_PRODUCT --> PKG
    GIT_PRODUCT --> REPO_DOWNLOADS
    MAINTAINERSHIP --> PKG
    MAINT --> MAINTAINERSHIP
    MAINT --> PKG

    %% Identity → Core
    IDP --> RBAC
    RBAC --> TICKETS

    %% Platform → everything
    SETTINGS --> CVSS_OPS
    CVSS_OPS --> CVSS
    CVSS_OPS --> TICKETS
    SETTINGS --> CVSS
    FETCHER --> CVE
    FETCHER --> RABBIT

    %% History links
    HISTORY --> PKG

    style core fill:#fef3c7,stroke:#d97706
    style ingestion fill:#d1fae5,stroke:#059669
    style integration fill:#f3e8ff,stroke:#7c3aed
    style identity fill:#e0f2fe,stroke:#0284c7
    style platform fill:#fce7f3,stroke:#db2777
```

### Hub Specifications

The two most interconnected specifications, referenced by almost every
other feature:

- **[tickets](features/tickets/tickets.md)**: the central workflow entity — ticket
  creation, lifecycle, status gates, severity resolution. The service-layer
  module contract is in
  [ticket-mutations](features/tickets/ticket-mutations.md)
- **[package-model](features/packages/package-model.md)**: codestream/product
  resolution, status propagation, eligibility rules, and release detection

### Specification Index

| Spec | Domain | Summary |
|------|--------|---------|
| [tickets](features/tickets/tickets.md) | Core | Ticket entity, lifecycle, gates, severity resolution |
| [ticket-audit-log](features/tickets/ticket-audit-log.md) | Core | Audit trail via TicketAuditEvent records |
| [ticket-priority](features/tickets/ticket-priority.md) | Core | Informational Ticket priority from severity and exploitation evidence, with manual override |
| [package-model](features/packages/package-model.md) | Core | Track affectedness, product eligibility, and release detection |
| [cve-tracking](features/tickets/cve-tracking.md) | Ingestion | CVE sync from NVD, MITRE, and other sources |
| [cvss-scoring](features/tickets/cvss-scoring.md) | Ingestion | Multi-provider CVSS assessment and severity derivation |
| [references](features/tickets/ticket-references.md) | Ingestion | External links on tickets (auto and manual) |
| [cpe-package-mapping](features/packages/cpe-package-mapping.md) | Ingestion | CPE-to-package resolution via static mapping file |
| [ibs-integration](features/integrations/ibs-integration.md) | Integration | IBS API client for source info, diffs, requests, and project metadata |
| [ibs-rabbitmq-integration](features/integrations/ibs-rabbitmq-integration.md) | Integration | Real-time IBS track-release and request/submission acceleration, and Git track-release acceleration from `src.suse.de` pull request events, via RabbitMQ |
| [ibs-submission-tracking](features/packages/ibs-submission-tracking.md) | Integration | Current IBS request actions, exact track correlation, and delivery reconciliation |
| [ibs-track-release-detection](features/packages/ibs-track-release-detection.md) | Integration | Existing-track reconciliation via expanded IBS source state and per-track checkpoints |
| [ibs-product-release-detection](features/packages/ibs-product-release-detection.md) | Integration | Product release reconciliation via validated stable security advisories and exact source-package matches, then IBS track releases, Product pool builds, and codestream GA projects |
| [product-repository-downloads](features/integrations/product-repository-downloads.md) | Integration | Anonymous downloads of published Product RPM repositories: origin, redirect, integrity, resource and XML safety, the `updateinfo` and `primary` documents, and package headers |
| [git-track-release-detection](features/packages/git-track-release-detection.md) | Integration | Pull requests, delivery, and fixes of Git tracks from package changelogs on src.suse.de |
| [git-product-release-detection](features/packages/git-product-release-detection.md) | Integration | Product release reconciliation of Git tracks via validated advisories, shipped builds, and the changelogs of the builds that the published Product repositories ship |
| [package-maintainership](features/packages/package-maintainership.md) | Integration | SMELT package maintainer acquisition and durable package associations |
| [maintained-package-names](features/packages/maintained-package-names.md) | Integration | Daily snapshot of the source package names that SMELT maintains and their case-insensitive search |
| [identity-provisioning](features/identity/identity-provisioning.md) | Identity | External identity provisioning (not yet active) |
| [rbac](features/identity/rbac.md) | Identity | Role-based access control and permissions |
| [user-avatars](features/identity/user-avatars.md) | Identity | User picture URLs from Slack profile pictures |
| [system-settings](features/platform/system-settings.md) | Platform | System settings (default CVSS version) |
| [default-cvss-version-operations](features/platform/default-cvss-version-operations.md) | Platform | Default-CVSS impact preview, all-CVE recalculation, observability, and recovery |
| [fetcher-infrastructure](features/platform/fetcher-infrastructure.md) | Platform | BaseFetcher base class, registry, data model |
| [cve-fetcher-infrastructure](features/platform/cve-fetcher-infrastructure.md) | Platform | BaseCVEFetcher base class, CVE fetcher conventions |
| [git-fetcher-infrastructure](features/platform/git-fetcher-infrastructure.md) | Platform | BaseGitFetcher base class, git_operations, delta flow |
| [networking](features/platform/networking.md) | Platform | Shared HTTP client factory, transport retry, TLS trust store |
| [fetcher-operations](features/platform/fetcher-operations.md) | Platform | Background task monitoring, API, and CLI diagnostics |
| [maintainer](features/packages/maintainer.md) | Integration | Maintainer-oriented package/ticket views |
