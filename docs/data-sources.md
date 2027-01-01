# External Data Sources

## Overview

Sentinel integrates with multiple external data sources — both public services
and SUSE-internal infrastructure — to ingest CVE data, track product
lifecycle information, detect security update releases, and coordinate the
patch management workflow. This document catalogs all known data sources,
including those not yet integrated but potentially useful in the future.

For integration patterns (fetcher hierarchy, scheduled vs event-driven),
see `docs/architecture.md`. For per-source specifications, see the
relevant feature specifications in `docs/features/`.

### Summary

| Source | Scope | Data Provided | Integration Status |
|---|---|---|---|
| NVD | Public | CVE data, CVSS scores, CPE matches | Active |
| MITRE CVE List (cvelistV5) | Public | CVE Records, early CVE assignments | Active |
| CVE Program CNA List | Public | CNA organization names, types, and scopes | Active |
| Red Hat Security Data | Public | CVSS assessments | Active |
| SUSE CSAF VEX | Public | SUSE CVSS assessments per CVE | Not integrated |
| IBS | Internal | Source packages, builds, repos, declarative product channels | Active |
| OBS | Public | Source packages, builds, repos (openSUSE) | Not planned |
| IBS RabbitMQ | Internal | Package and request wake-up events of IBS; pull request wake-up events of `src.suse.de` | Active |
| OBS RabbitMQ | Public | Real-time build and publish events | Not planned |
| SMELT | Internal | Aggregated Product catalog, maintained package names, package-target resolution, and maintainership | Active |
| SCC | Internal | Product registration catalog, architectures, extensions, migrations | Reference only |
| AIMAAS | Internal | Product lifecycle dates, CVSS thresholds | Active |
| SUSEID (Authentik) | Internal | Centralized identity provisioning via SCIM push | Planned |
| Slack | Internal | Profile picture URLs of Sentinel users | Active |
| SUSE Bugzilla | Public | Bug tracking, security issues, the bug of each CVE, needinfo requests to the security team | Active |
| CISA KEV | Public | Known exploited vulnerabilities catalog | Active |
| EPSS | Public | Exploit probability scores | Active |
| GHSA | Public | Security advisories, CVSS, CWE | Active |
| Linux Kernel CVE | Public | Kernel CVE data, fix/introduce commits | Active |
| OSV | Public | Aggregated vulnerability data | Active |
| SMASH | Internal | Security update management (predecessor to Sentinel) | Not planned |
| PackTrack | Internal | Patch submission tracking for maintainers | Not integrated |
| embedded-code-wg-data | Internal | Embedded third-party library tracking per SUSE/openSUSE package | Not integrated |
| Package Server | Internal | Package search, embedded code lookup, build dependencies (REST API) | Not integrated |
| git.suse.de | Internal | Package sources, changelogs, and pull requests of next-gen SUSE products | Active |
| openQA | Internal/Public | Automated OS testing in the release pipeline | Not integrated |

---

## CVE and Vulnerability Data

### NVD (National Vulnerability Database)

The National Vulnerability Database is a public vulnerability repository
maintained by NIST (National Institute of Standards and Technology). It is
the most comprehensive public source for CVE data, providing enriched
vulnerability information including severity scores, affected product
configurations, and references to advisories and patches.

- **Relevant data**: CVE identifiers, descriptions, CVSS v3.1 scores
  (v4.0 support is being gradually added by NVD), NVD's own and
  CNA/ADP assessments, CWE identifiers, CPE-based affected
  product configurations with version ranges, vulnerability status, and
  reference links to advisories and patches
- **Access**: REST API v2 at `services.nvd.nist.gov/rest/json/cves/2.0`.
  Public access without authentication is rate-limited; an API key
  (free registration) provides higher rate limits. A companion Source API
  at `services.nvd.nist.gov/rest/json/source/2.0` resolves CNA identifiers
  to human-readable names. Rate limits: 5 req/30s without key, 50 req/30s
  with key
- **Integration status**: **Active**
- **Documentation**: https://nvd.nist.gov/developers

> See [cve-sync-nvd.md](features/tickets/cve-sync-nvd.md) for the full
> fetcher specification.

### MITRE CVE List (cvelistV5)

MITRE Corporation operates the CVE Program and assigns CVE identifiers. The
CVE Program publishes every CVE Record in the `cvelistV5` GitHub repository,
which it updates from CVE Services shortly after a CNA publishes a record.
Records often appear there before NVD adds CVSS scores and CPE
configurations, which makes the repository a valuable source for early
awareness of new vulnerabilities.

- **Relevant data**: CVE identifiers, descriptions, and CNA-provided
  metadata. MITRE itself publishes no CVSS assessment. The CVE 5.x record
  format includes ADP (Authorized Data Publisher) containers with
  additional data from multiple providers, including CISA Vulnrichment
  (SSVC, KEV, CWE). The owner of each record (`providerMetadata.orgId` and
  `shortName` of its CNA container) identifies its CNA; the first run of
  `sync_mitre_cves` reads it from every record of the repository to create
  the CNA rows (`cna.md`, Initial Population), and later runs read the
  record of every published CVE with a Ticket that has no `mitre` source
  status (`cve-sync-mitre.md`, Record Backfill)
- **Access**: `cvelistV5` GitHub repository
  (`https://github.com/CVEProject/cvelistV5.git`, bare clone + fetch).
  Public access, no authentication. Sentinel does not use the CVE Services
  REST API (see `cve-sync-mitre.md`)
- **Integration status**: **Active**
- **Documentation**: https://www.cve.org/,
  https://github.com/CVEProject/cvelistV5

> See [cve-sync-mitre.md](features/tickets/cve-sync-mitre.md) for the full
> fetcher specification.

### CVE Program CNA List

The CVE Program website publishes the list of CVE Numbering Authorities
(CNAs) that it shows at `https://www.cve.org/PartnerInformation/ListofPartners`
from a JSON data file of its source repository. Each entry describes one
partner organization.

- **Relevant data**: per entry, the short name (`shortName`), the organization
  name (`organizationName`), the CNA types (`CNA.type`), and the scope
  (`scope`, which contains HTML markup). Entries also carry contacts,
  disclosure policies, advisories, roles, and hierarchy, which Sentinel does
  not read. An entry carries no CVE Services organization UUID, so Sentinel
  matches it to a CNA by its short name
- **Access**: anonymous HTTPS download of
  `https://raw.githubusercontent.com/CVEProject/cve-website/main/src/assets/data/CNAsList.json`,
  the file `src/assets/data/CNAsList.json` of the `main` branch of the public
  `CVEProject/cve-website` GitHub repository. No authentication. GitHub
  applies limits to unauthenticated requests, downloads from this host
  included, without publishing their values; Sentinel makes one request a
  day. On 2026-11-09 the file held 564 entries in 757,202 bytes and was served
  as `text/plain` with a five-minute CDN cache
- **Contract and license**: the file is a data file of a website, not a
  versioned API: its location and format can change without notice, and the
  repository declares no license. Sentinel stores only the organization name,
  types, and plain-text scope of the CNAs that own ingested CVEs, and shows
  them to its users. The failure behavior is owned by the fetcher
  specification below
- **Integration status**: **Active**
- **Documentation**: https://www.cve.org/PartnerInformation/ListofPartners,
  https://github.com/CVEProject/cve-website

> See [cna.md](features/tickets/cna.md#fetcher-sync_mitre_cnas) for the
> full fetcher specification.

### Red Hat Security Data

Red Hat publishes its own CVSS assessments for CVEs affecting Red Hat
products. Since Red Hat Enterprise Linux and SUSE Linux Enterprise share a
common upstream heritage for many packages, Red Hat's severity assessments
provide a useful secondary perspective when evaluating vulnerabilities.

- **Relevant data**: CVSS v2.0 and v3.x base scores and scoring vectors,
  CWE identifiers, reference URLs, and source package names for CVEs
  affecting Red Hat products
- **Access**: REST API at
  `access.redhat.com/hydra/rest/securitydata/cve/{CVE-ID}.json`. Public
  access, no authentication required. Rate limits undocumented
- **Integration status**: **Active**
- **Documentation**:
  https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/html-single/red_hat_security_data_api/index

> See [cve-sync-redhat.md](features/tickets/cve-sync-redhat.md) for the
> full fetcher specification.

### SUSE CSAF VEX

SUSE Product Security publishes one CSAF 2.0 VEX document per CVE. It is the
public source of SUSE's own CVSS assessment, including for CVEs that SUSE did
not assign. A SUSE vector reaches the CVE Record and NVD only when SUSE is the
CNA; for CVEs assigned by another CNA, neither carries it.

- **Relevant data**: per-CVE document with the SUSE impact, the per-product
  status, and the SUSE CVSS vector under `vulnerabilities[].scores[]`, each
  with the list of products it applies to. Document `tracking` carries the
  initial and current release dates and a status
- **Observed limits** (random sample of 60 documents, 2026-10-02): scores
  are present for a minority of CVEs (8 of 51 documents that contain a
  vulnerability entry); every observed score is `cvss_v3` with a CVSS 3.1
  vector; no document had more than one score entry, and no `cvss_v2` or
  `cvss_v4` score was observed; 9 files contained no `vulnerabilities`
  entry. A CVE assigned by SUSE (for example CVE-2024-22030) may have no
  score in the document although the CVE Record carries one
- **Access**: public HTTPS, no authentication, at
  `https://ftp.suse.com/pub/projects/security/csaf-vex/`:
  - `cve-<year>-<number>.json`, with a detached signature (`.asc`) and a
    checksum (`.sha256`) per document;
  - `index.txt`, the list of documents;
  - `changes.csv`, one `"<file>","<timestamp>"` row per change.

  No `provider-metadata.json` was found at that location
- **Integration status**: **Not integrated**. The SMASH → Sentinel migration
  tool described under SMASH retrieves the SUSE CVSS from these documents.
  Sentinel itself does not ingest them: SUSE assessments are created in
  Sentinel through the SUSE CVSS API (see
  [cvss-scoring.md](features/tickets/cvss-scoring.md), Provider Identity and
  Authority)
- **Documentation**: https://www.suse.com/support/security/

### CISA KEV (Known Exploited Vulnerabilities)

The CISA Known Exploited Vulnerabilities catalog is a curated list of CVEs
with confirmed active exploitation in the wild, maintained by the
Cybersecurity and Infrastructure Security Agency (US). The catalog contains
approximately 1,700 CVEs (1,734 on 2026-10-07) and is updated almost daily.
Presence in the KEV catalog is a strong signal for prioritization — it
indicates that the vulnerability is being actively used by threat actors.

- **Relevant data**: CVE ID, date added to the KEV catalog, CWE
  classifications; reference URL constructed per-CVE
- **Access**: JSON feed at
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
  No authentication required, no significant rate limits. Single file
  (~1.8MB), complete download each sync
- **Integration status**: **Active**
- **Documentation**:
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog

> See [cve-sync-kev.md](features/tickets/cve-sync-kev.md) for the full
> fetcher specification.

### EPSS (Exploit Prediction Scoring System)

EPSS is a probabilistic scoring system developed by FIRST.org that
estimates the likelihood that a CVE will be exploited in the wild within
the next 30 days. It provides a score (0.0 to 1.0) and a percentile
ranking for each CVE. EPSS covers 200,000+ CVEs and is updated daily.
EPSS complements CVSS by adding an exploitation probability dimension —
CVSS measures severity, EPSS measures likelihood of exploitation.

- **Relevant data**: EPSS score (0.0-1.0), percentile ranking per CVE
- **Access**: REST API at `https://api.first.org/data/v1/epss`. Supports
  single-CVE queries and bulk queries with pagination. Supports date
  filtering for incremental sync. No authentication required. Also
  available as a bulk CSV download (~15MB compressed). Rate limit:
  1000 req/min (public, unauthenticated)
- **Integration status**: **Active**
- **Documentation**: https://www.first.org/epss/,
  https://api.first.org/epss/

> See [cve-sync-epss.md](features/tickets/cve-sync-epss.md) for the full
> fetcher specification.

### GHSA (GitHub Security Advisories)

The GitHub Advisory Database contains security advisories for open source
packages, maintained by GitHub with community contributions. Each advisory
has a GHSA-ID and is typically associated with a CVE-ID. Advisories cover
packages across multiple ecosystems (npm, pip, Go, Maven, RubyGems, Cargo,
NuGet, etc.). While these ecosystems differ from RPM, SUSE packages
frequently wrap upstream packages from these ecosystems, making the version
information relevant for Vulnerability Analysts.

- **Relevant data**: CVSS scores (GitHub's own assessment, v3.x and
  v4.0), CWE identifiers, affected packages with precise version ranges
  across multiple ecosystems, reference links, GHSA-IDs. GitHub is a
  CNA — may publish CVEs before other sources
- **Access**: REST API at `https://api.github.com/advisories`. Requires a
  GitHub personal access token (free). Rate limit: 5,000 requests/hour
  with token (60/hour without — insufficient for production). The advisory
  database is also available as a Git repository at
  `https://github.com/github/advisory-database.git` (not used by Sentinel)
- **Volume**: one paginated query (100 advisories per page) per 3-hour run;
  304 reviewed advisories were modified between 2026-10-05 and 2026-10-08
  (measured windows of 3 hours held 0 to 77), so a typical run fetches one
  page and rarely more than two
- **Integration status**: **Active**
- **Documentation**:
  https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database

> See [cve-sync-ghsa.md](features/tickets/cve-sync-ghsa.md) for the full
> fetcher specification.

### Linux Kernel CVE Feed

The Linux kernel project operates as a CVE Numbering Authority (CNA) since
February 2024, publishing kernel-specific CVE data in a dedicated Git
repository. This feed is particularly valuable for SUSE because the kernel
is one of the most critical maintained packages. Unlike generic CVE
sources, the kernel feed includes the exact Git commit hashes that
introduced the vulnerability and the commits that fix it, enabling
backport verification.

- **Relevant data**: CVE identifiers, CVSS scores (kernel CNA
  assessment), affected kernel version ranges, Git commit hashes for the
  introducing (offending) and fixing commits, reference links to kernel
  patches, affected source files (`programFiles`)
- **Access**: Git repository at
  `https://git.kernel.org/pub/scm/linux/security/vulns.git/`. Each CVE is
  a CVE Record Format 5.x JSON file organized by publication state and year;
  directory state does not imply one fixed schema minor version. No
  authentication required. Sync via
  bare clone + fetch (plain bare clone; `git.kernel.org` does not
  support partial clone, but all fetchers use plain bare clones
  regardless)
- **Integration status**: **Active**
- **Documentation**: https://docs.kernel.org/process/cve.html

> See [cve-sync-kernel.md](features/tickets/cve-sync-kernel.md) for the
> full fetcher specification.

**Access note — Anubis bot protection**: the `git.kernel.org` web
interface (cgit) is protected by Anubis (proof-of-work anti-bot
system). Raw file access via HTTP (`/plain/` URLs) is blocked for
automated tools. Git protocol access (clone, fetch) is unaffected.
When investigation of repository content is needed, use a local bare
clone — do NOT attempt HTTP access to individual files.

**Clone command**: `git clone --bare --single-branch https://git.kernel.org/pub/scm/linux/security/vulns.git`

#### Repository Structure

```
vulns.git/cve/
├── published/YEAR/
│   ├── CVE-YEAR-ID             # Empty (0 bytes)
│   ├── CVE-YEAR-ID.json        # ★ Full CVE record (JSON 5.x) — PROCESSED by fetcher
│   ├── CVE-YEAR-ID.sha1        # Fixing commit SHA (redundant with JSON)
│   ├── CVE-YEAR-ID.mbox        # Email announcement format
│   ├── CVE-YEAR-ID.dyad        # Vulnerable:fixed version pairs (redundant with JSON affected[])
│   ├── CVE-YEAR-ID.vulnerable  # (optional) Introducing commit SHA (redundant with JSON)
│   ├── CVE-YEAR-ID.reference   # (optional) Additional URLs (redundant with JSON references[])
│   ├── CVE-YEAR-ID.cvss        # (optional) CVSS vector (redundant with JSON metrics[])
│   └── CVE-YEAR-ID.message     # (optional, 7 files) Description override
├── rejected/YEAR/
│   ├── CVE-YEAR-ID             # Empty
│   ├── CVE-YEAR-ID.json        # ★ CVE record (state field unreliable!) — PROCESSED by fetcher
│   ├── CVE-YEAR-ID.dyad        # (redundant)
│   ├── CVE-YEAR-ID.sha1
│   ├── CVE-YEAR-ID.mbox
│   └── CVE-YEAR-ID.mbox.rejected  # Rejection announcement
├── reserved/YEAR/              # Reserved CVE-IDs (no .json files, not processed)
├── returned/YEAR/              # Returned CVE-IDs (no .json files, not processed)
├── review/                     # Review notes (no CVE files, not processed)
├── testing/                    # Test tree with its own published/YEAR/CVE-YEAR-ID.json files (not processed)
├── schema, README, ...         # Repository files (not processed)
└── CVE_JSON_*_schema.json      # Schema files (not processed)
```

The fetcher processes **only `.json` files** directly in `cve/published/YEAR/`
and `cve/rejected/YEAR/` (the complete path matches the pattern); the records
under `cve/testing/published/` are not processed. All other file types are
redundant with JSON content and are ignored (see
`docs/features/tickets/cve-sync-kernel.md` for the full rationale).

#### Volume and Publishing Pattern

The kernel CNA publishes CVEs in **large batches** aligned with stable
kernel releases, followed by periods of inactivity. Observed 2026 data
(measured 2026-10-09):

- Peak: 848 new published records on a single day (2026-08-15)
- Typical batch: about 125-275 new records per release day (interquartile
  range of the 28 days with at least 50; median about 180)
- Bulk regenerations rewrite thousands of existing `.json` files in one day
  (up to 10,825 on 2026-05-12)
- Total published `.json` files: 17,327
- Total rejected `.json` files: 317
- Bare clone size: ~167 MB

### OSV (Open Source Vulnerabilities)

OSV is an aggregated vulnerability database operated by Google that unifies
advisories from 20+ databases (GitHub, PyPI, crates.io, Go, Debian,
Alpine, Linux kernel, and more) into a standardized format. It provides a
simple REST API that supports queries by CVE ID. The OSV fetcher is an
**enrichment fetcher** — it enriches CVEs already tracked by Sentinel with
additional metadata from ecosystem-specific advisory databases.

- **Relevant data**: GIT fix/introduce commit SHAs and reference links with
  type tags (FIX, ADVISORY, REPORT, ARTICLE) from the CVE record; from the
  alias records that describe the same CVE, ecosystem-specific affected
  version ranges (PyPI, npm, Go, crates.io, Maven, etc.), package-name
  candidates for the post-ingest handoff, external identifiers (GHSA, PYSEC,
  RUSTSEC), and their references. `related` records (downstream
  distribution and container advisories) are not consumed
- **Access**: REST API at `https://api.osv.dev/v1/vulns/{id}`. No
  authentication required. No rate limits (confirmed in OSV docs/FAQ)
- **Volume**: one request for the CVE record plus one per non-CVE alias;
  about 3 requests per CVE on average in a 2026-10 live sample
- **Integration status**: **Active**
- **Documentation**: https://osv.dev/,
  https://google.github.io/osv.dev/api/

> See [cve-sync-osv.md](features/tickets/cve-sync-osv.md) for the full
> fetcher specification.

### SUSE Bugzilla

SUSE's Bugzilla instance is the primary bug tracking system for SUSE
products. Two web interfaces exist — `bugzilla.suse.com` (primary, for SUSE
products) and `bugzilla.opensuse.org` (for openSUSE) — but they share the
same underlying database. Sentinel always references `bugzilla.suse.com`
regardless of which interface was originally used.

Bugzilla bugs frequently appear in the security update workflow: a Bugzilla
bug is typically opened for each CVE that affects SUSE products, and IBS
source commits reference these bugs via tracker annotations in the commit
metadata.

Multiple historical prefixes exist for Bugzilla IDs due to SUSE's corporate
history:

- `bnc#` — bugzilla.novell.com (legacy, from when SUSE was owned by Novell)
- `bsc#` — bugzilla.suse.com (current canonical form)
- `boo#` — bugzilla.opensuse.org

All three prefixes refer to the same database and the same bug IDs. Sentinel
normalizes all forms to the canonical `bsc#` prefix.

- **Relevant data**: Bug reports, security issue tracking, embargo status,
  CVE-to-bug associations. The SUSE security team sets the CVE ID as an alias
  of the bug it opens for a CVE, and opens per-package bugs without an alias,
  which the "Depends on" field of the aliased bug lists. IBS source diffs
  include Bugzilla tracker references (with tracker type `bnc`) alongside CVE
  references
- **Access**: Web UI at `bugzilla.suse.com`, the Bugzilla REST API at
  `bugzilla.suse.com/rest/`, and the JSON-RPC interface at
  `bugzilla.suse.com/jsonrpc.cgi`, which Bugzilla 5.0 deprecates (Bugzilla
  5.0.6 on 2026-11-16 and 2026-11-26). Public bugs are readable anonymously;
  `sync_bugzilla_bugs` uses the REST API and sends no credential. The
  needinfo count uses the JSON-RPC interface and sends the API key of a
  Bugzilla account in the request body, when one is configured, so that its
  search also sees the restricted bugs that this account can see. Rate
  limits are not published. SMASH integrates deeply with Bugzilla for issue
  creation, status tracking, and embargo detection
- **Observations** (anonymous requests, 2026-11-16):
  - `GET /rest/bug?alias={cve_id}` returns the bug of a CVE, matching the
    alias case-insensitively, and an empty `bugs` array for an alias without
    a bug; `GET /rest/bug/{cve_id}` also returns the bug, but answers HTTP
    400 for an alias without a bug. A restricted (embargoed or live-patch)
    bug is absent from search results and answers HTTP 401 by ID
  - The bugs with a CVE alias belong mostly to the product
    `SUSE Security Incidents`, and also to `openSUSE Distribution` and
    `openSUSE Tumbleweed`. One bug can carry several CVE IDs and other
    identifiers, such as a GHSA ID, as aliases
  - Filtering by `last_change_time` (UTC) with keyset pagination on the bug ID
    (`f2=bug_id&o2=greaterthan`, `order=bug_id`) returned the same bugs as one
    unpaginated request. One response holds at most 10000 bugs, whatever
    `limit` requests
  - 7263 bugs with a CVE alias changed in the 30 days before 2026-11-16,
    returned in eight pages of at most 1000 bugs and the closing empty page;
    the hours with a change had a median of 6 changed bugs, and a bulk change
    reached 1455 bugs in one hour. The bugs of `SUSE Security Incidents` that
    changed in that period name 7053 CVEs in their aliases or summaries; 6 of
    these CVEs had bugs but no public bug with the CVE alias. Of the bugs with
    a CVE alias created 20 to 30 days earlier, a quarter had not changed since
    the first 6 hours after their creation
  - In the seven days before 2026-11-16, a 13-hour window held a median of
    about 100 bugs with a CVE alias
  - The response contains the personal data of Bugzilla users (reporter,
    assignee, CC list) unless `include_fields` selects other fields
  - The status whiteboard carries the SUSE CVSS vectors of the bug, which
    Sentinel does not ingest (`cvss-scoring.md`, Provider Identity and
    Authority)
- **Observations** (2026-11-26):
  - `count_only=1` is ignored: the search returns its bugs with all default
    fields; `include_fields=id` returns only the IDs
  - A search without `limit`, and one with `limit=0`, returned all 1591 open
    bugs with a requested `needinfo` flag, so the server applies no default
    search limit below the 10000-bug maximum
  - An anonymous search by flag (`f1=flagtypes.name&o1=equals&v1=needinfo%3F`)
    and requestee (`f2=requestees.login_name&o2=equals&v2=<address>`)
    returned the public bug of a test pair in 0.3 seconds, and not its
    restricted twin: requestees are searchable without authentication
  - The JSON-RPC interface (`POST /jsonrpc.cgi`, `Content-Type:
    application/json`) answers `Bug.search` with the same search parameters
    and the same bugs as the REST search, in a JSON object whose `result`
    holds the bugs and whose `error` is `null`. It answers an error, such as
    an unknown method, with HTTP 200, `result` `null`, and an `error` object
    with an integer `code` and a `message`
  - The API key is read only from the request parameters, never from a
    header: a REST search with an invalid key in the header
    `X-BUGZILLA-API-KEY` returned the anonymous result. The same key as the
    REST query parameter `api_key` answered HTTP 400 with `{"code": 306,
    "error": true}`, and as the member `Bugzilla_api_key` of a JSON-RPC
    `Bug.search` it answered HTTP 200 with an `error` of `code` 306; both
    messages state that the key is invalid
  - A REST response carries `Access-Control-Allow-Origin: *`; a CORS
    preflight request to `/jsonrpc.cgi` answers HTTP 403
  - With the key of an account that sees the security team's restricted
    bugs, the same JSON-RPC search returned both bugs of the test pair
- **Observations** (2026-12-01):
  - With the key of Sentinel's own account, a JSON-RPC `Bug.search` for the
    IDs of the test pair returned both bugs, and the same search without a
    key only the public one
  - The search of the needinfo count answered with `error` `null` and no
    bug, with and without that key: both bugs of the test pair were resolved
    on 2026-11-30
- **Access note — Anubis bot protection**: the HTML and XML pages
  (`show_bug.cgi`, including `ctype=xml`) answer a client that has not solved
  the Anubis proof-of-work challenge with the challenge page, whatever the
  User-Agent; a browser solves it. The REST API under `/rest/` is not
  protected and answers JSON to a request with `Accept: application/json`;
  with `Accept: text/html` it answers an HTML page. The JSON-RPC interface
  `/jsonrpc.cgi` is not protected either. Automated access uses only these
  two interfaces
- **Integration status**: **Active**. `sync_bugzilla_bugs` links the public
  bug that carries the CVE ID as alias to the Ticket of each known CVE.
  `GET /api/v1/bugzilla/needinfo-count` counts, on request, the open bugs
  whose `needinfo?` flag asks the security team for information. Further
  Bugzilla IDs appear in IBS source diffs and can be manually linked to
  tickets via the `TicketReference` system. SMASH's extensive Bugzilla
  integration (fetchers for recent bugs, foreign bugs, CVE alias correction,
  CVSS marking, and reopen detection) provides a reference for what a deeper
  integration could look like
- **Documentation**: https://bugzilla.suse.com,
  https://bugzilla.readthedocs.io/en/5.0/api/

> See [cve-sync-bugzilla.md](features/tickets/cve-sync-bugzilla.md) for the
> full fetcher specification and
> [bugzilla-needinfo-count.md](features/integrations/bugzilla-needinfo-count.md)
> for the needinfo count.

---

## Build and Package Infrastructure

### IBS (Internal Build Service)

IBS is the internal instance of the Open Build Service operated by SUSE at
`build.suse.de`. It is used for building and maintaining packages for SUSE
commercial products (SLE, SLES, SLED, SUSE Linux Enterprise Micro, etc.).
Source packages for maintenance updates are maintained in codestream projects
(e.g., `SUSE:SLE-15-SP6:Update`), and released binaries are published to
product-specific update repositories.

IBS is the primary source for Sentinel's release and maintenance-request
tracking: Sentinel queries IBS to determine whether security fixes have landed
in source codestreams, how relevant request actions relate to represented
tracks, and whether a fix has reached product repositories, through a
published update advisory, a release of the codestream, the build of a release
that a Product's GA pool ships, or the codestream's GA project.

- **Relevant data**: expanded source package checksums, source diffs with
  structured CVE and Bugzilla references, linked-package context, normalized
  maintenance-request detail and action-scoped diffs, package source history,
  build results, and Product repository metadata. Product detection consumes
  bounded `repomd.xml` integrity metadata, gzip- or zstd-compressed
  `updateinfo` stable security advisories with exact CVE, issued-time, and
  `src`/`nosrc` source-package fields, the source RPM file names of the
  `primary` documents of Product pool repositories, and, for Git tracks, the
  changelogs of ranged, digest-verified package headers, and, through the API,
  project metadata, codestream source history, the accepted release requests of
  a package into a codestream, and the source RPMs of their release packages'
  builds, which also attribute an advisory to a codestream when a Product ships
  a package from several codestreams
- **Product channel projects**:
  - `SUSE:Channels` contains the current declarative IBS delivery mapping.
    Each `_channel` file associates source packages and binaries from one or
    more codestream projects with a target repository project, architecture,
    and optional package support status.
  - `SUSE:Channels:EOL` contains historical channel definitions that have
    left normal maintenance. Channel location is not Product lifecycle
    authority: these files contain no Product CPE or lifecycle dates.
  - A target repository is not a globally unique Product identifier. Products
    commonly have architecture-specific targets, and a target may be linked
    to more than one Product projection. Consumers need the Product linkage
    provided by SMELT rather than deriving Product identity from the target
    name.
- **Access**: REST API at `api.suse.de`. Every consumed API operation requires
  SSH-signature authentication (`WWW-Authenticate: Signature`); Sentinel uses a
  dedicated account and its Ed25519 key. HTTP Basic credentials are not used,
  and OBS API tokens authorize only trigger operations. The complete contract
  is in `docs/features/integrations/ibs-integration.md` (Origins and
  Authentication). Anonymous Product repository downloads use the configurable
  HTTPS MirrorCache front door at `download.suse.de/ibs`. A repository artifact
  or package header may perform one validated same-path HTTP 302 redirect to
  `dist.suse.de`; Sentinel never sends or forwards IBS API credentials on this
  path. The download, integrity, and document rules are in
  `docs/features/integrations/product-repository-downloads.md`. Key API
  endpoints:
  - `GET /source/{project}?view=info&nofilename=1&package={package}...` —
    targeted package source info; `srcmd5` is the expanded source-tree state
  - `POST /source/{project}/{package}?cmd=diff&view=xml&onlyissues=1&expand=1` —
    expanded source diff. Track release detection uses canonical CVE identity
    from `issue.label`, accepts `added` and `changed`, and ignores `bnc` for CVE
    matching; submission tracking reads the current issue set of a codestream
    package with the same operation, and Product release detection also the
    issue sets of historical codestream revisions and of GA project packages
  - `GET /search/request/id?match={typed_narrow_predicate}` — complete ID-only
    discovery for a bounded maintenance action, state, and package-prefix
    scope. Every returned number is point-fetched; an inconsistent count is
    incomplete evidence, not a negative result
  - `GET /search/request?match={typed_release_predicate}` — the complete
    accepted release requests of one package into one codestream, used only by
    Product release detection; a count that differs from `matches` is
    incomplete evidence
  - `GET /request/{request_number}` — authoritative current request state and
    complete REST action representation. Request-event state and action arrays
    are not used as domain evidence
  - `POST /source/{project}/{package}?cmd=diff&view=xml&withissues=1&onlyissues=1`
    — semantically read-only issue evidence for one request action, with the
    form derived from point detail. The request diff
    (`POST /request/{request_number}?cmd=diff`) is not used
  - `GET /source/{project}/{package}/_history[?rev={revision}]` — complete
    unpaged source history, or an exact revision or checksum lookup, with
    revision, checksum, time, and optional request-number provenance used for
    request delivery reconciliation and for the release revisions of Product
    release detection
  - `GET /source/{project}/{package}?deleted=1` — whether IBS deleted a
    package, used after the source history of an incident package, or the
    release diff or exact lookup of a release action, answers 404
  - `GET /source/{project}/_meta` — the project link and lock state, used by
    Product release detection to find a codestream's locked GA project
  - `GET /build/{project}/_result?view=binarylist&repository=standard&multibuild=1&package={package}...`
    — the source RPM file names of the builds of release packages, used by
    Product release detection to identify the build that a Product's pool
    ships and the codestream whose build an advisory names
- **Integration status**: **Active**. Codestream-level release detection
  uses two complementary mechanisms: the `IBSEventConsumer` (real-time
  via IBS RabbitMQ, see `docs/features/integrations/ibs-rabbitmq-integration.md`) and
  the periodic `detect_ibs_track_releases` fetcher (catch-up every 24
  hours at 02:00 UTC). Maintenance-request and track-delivery reconciliation
  uses the cursorless `sync_ibs_requests` complete state scan daily at 02:30
  UTC; request RabbitMQ events and generic catch-up only accelerate that same
  reconciliation. Product-level release detection remains polling-only:
  `detect_ibs_product_releases` runs daily at 04:00 UTC as a periodic
  `BaseFetcher` subclass. It validates anonymous repository advisories of
  current associations before retained historical associations, uses the IBS
  API to attribute the advisories of a Product that ships a package from
  several codestreams, and, for an occurrence without an advisory, uses the
  IBS API and the Product's pool repositories to establish track release,
  Product GA, or codestream GA evidence. For the Products of Git tracks,
  `detect_git_product_releases` runs daily at 04:30 UTC and reads only the
  anonymous Product repositories, including the package headers of the
  builds that they ship, never the IBS API
  (`docs/features/packages/git-product-release-detection.md`).
  All IBS package operations require a parent track whose persisted
  `workflow_type` is `ibs`; a Git reference is never interpreted as an IBS
  project. IBS owner/person/group endpoints are not consumed for package
  maintainership; SMELT is the sole Sentinel boundary for that concern
- **Documentation**: https://build.suse.de (internal). The OBS API
  documentation at https://api.opensuse.org/apidocs/ applies to IBS as
  both run the same software
- **Source code verification**: The official OBS/IBS API documentation is
  often incomplete or outdated. When evaluating available endpoints,
  accepted parameters, response formats, or edge-case behaviors, always
  verify against the OBS source code repository
  (`openSUSE/open-build-service` on GitHub — particularly
  `src/api/app/controllers/` for endpoint logic and `src/api/config/routes.rb`
  for route definitions) rather than relying solely on the published docs
- **Contract verification**: sanitized read-only verification against the IBS
  API established:
  - the track-release source-info and source-diff shapes on 2026-09-03;
  - the request search, point-detail, and source-history shapes on 2026-09-08;
  - the source-diff unavailable-revision responses on 2026-10-11 and
    2026-10-12;
  - SSH-signature authentication on 2026-10-12, including a live signed
    request by Sentinel's own IBS client;
  - on 2026-10-13, the request operations as currently specified, including
    the request action diff forms compared with the request diff and the
    unpaged source history with exact lookups;
  - on 2026-10-14, the request naming, incident identity, codestream-history
    composition, release provenance, and release actions without acceptinfo
    used by submission tracking;
  - on 2026-11-12, codestream-history entries of release requests that are
    not accepted, left by failed acceptances;
  - on 2026-11-16, the link-base form of the request action diff for source
    links that conflict with the current codestream;
  - on 2026-11-24, the deleted package lookup for incident packages deleted
    with and without their incident project;
  - on 2026-11-25, the release diffs and exact lookups of release actions
    whose target package or `opackage` IBS deleted, and the deleted package
    lookup of those packages;
  - on 2026-12-14 and 2026-12-15, the project metadata, source-info link
    context, release request collection search, and historical issue sets
    used by Product release detection, with sanitized contract fixtures
    retained on 2026-12-15; and
  - on 2026-12-16 and 2026-12-23, the build result source packages used by
    Product release detection, with sanitized contract fixtures retained.

  Verified shapes, fields verified only through OBS source inspection, and
  the remaining unverified details of the track-release, authentication,
  request-operation, and Product-release contracts are recorded in the
  Authentication, Track-Release, Request, and Product-Release Contract
  Verification Status sections of
  `docs/features/integrations/ibs-integration.md`
- **See also**: `docs/features/integrations/ibs-integration.md`,
  `docs/features/integrations/product-repository-downloads.md`,
  `docs/features/integrations/ibs-rabbitmq-integration.md`,
  `docs/features/packages/package-model.md`,
  `docs/features/packages/ibs-track-release-detection.md`,
  `docs/features/packages/ibs-product-release-detection.md`,
  `docs/features/packages/ibs-submission-tracking.md`

### OBS (Open Build Service)

OBS is the public instance of the Open Build Service at
`build.opensuse.org`, used for building and maintaining packages for
openSUSE community distributions (Tumbleweed, Leap). It runs the same
software as IBS and exposes the same REST API, but operates independently
with separate projects, packages, and user accounts.

- **Relevant data**: Same types as IBS (source packages, build results,
  published repositories) but for openSUSE distributions
- **Access**: REST API at `api.opensuse.org`. Supports anonymous read
  access for public projects; write operations require authentication
- **Integration status**: **Not planned**. There is currently no intention
  to integrate openSUSE package tracking into Sentinel. This may be evaluated
  in the future if there is demand for tracking security updates across
  openSUSE distributions
- **Documentation**: https://openbuildservice.org/help/,
  https://api.opensuse.org/apidocs/

### IBS/OBS RabbitMQ Event Bus

Both IBS and OBS operate RabbitMQ message brokers that publish real-time
notifications of events occurring in the build service, including package
commits, build completions, request activity, and repository activity. For
Sentinel, the bus is a transient wake-up transport that reduces latency; it is
not an alternative source of authoritative or durable domain state. Current
state comes from the IBS REST API, for the events of `src.suse.de` from its
Gitea API and SMELT, and from PostgreSQL, and periodic polling owns recovery.

- **Relevant data**: Events published to a `pubsub` topic exchange. The three
  Sentinel bindings of IBS events carry UTF-8 JSON bodies with AMQP content
  type `application/octet-stream`. Topics follow the format
  `SCOPE.APPLICATION.OBJECT.ACTION`. The IBS scope prefix is `suse`
  (e.g., `suse.obs.package.commit`); the OBS scope prefix is `opensuse`.
  The deployed event catalog includes:

  **Package events:**
  - `*.obs.package.commit` — source package committed. Sentinel consumes only
    non-empty string `project` and `package` as a wake-up identity and obtains
    current source state from the IBS HTTP API. **Consumed** by Sentinel for
    codestream-level release reconciliation
  - `*.obs.package.version_change` — package version changed (payload
    includes `project`, `package`, `oldversion`, `newversion`)
  - `*.obs.package.upstream_version_change` — upstream package version
    changed
  - `*.obs.package.create` — new package created in a project
  - `*.obs.package.update` — package metadata updated
  - `*.obs.package.delete` — package deleted from a project
  - `*.obs.package.undelete` — package restored after deletion
  - `*.obs.package.upload` — file uploaded to a package
  - `*.obs.package.branch` — package branched

  **Build events:**
  - `*.obs.package.build_success` — package build completed successfully
    (payload includes `project`, `package`, `repository`, `arch`,
    `srcmd5`)
  - `*.obs.package.build_fail` — package build failed (payload includes
    `project`, `package`, `repository`, `arch`, `srcmd5`)
  - `*.obs.package.build_unchanged` — package build completed with no
    changes in output

  **Repository events:**
  - `*.obs.repo.published` — repository published (payload includes
    `project`, `repo`, `buildid`)
  - `*.obs.repo.build_started` — repository build started
  - `*.obs.repo.build_finished` — repository build finished
  - `*.obs.repo.publish_state` — repository publish state changed
  - `*.obs.repo.packtrack` — package-tracking backend notification
  - `*.obs.repo.status_report` — repository status report
  - `*.obs.published.status_report` — published-repository status report
  - `*.obs.container.published` — container image published

  **Request events (maintenance/submit requests):**
  - `*.obs.request.create` — new request created. Sentinel consumes only the
    positive numeric public `number` as a wake-up identity, never the
    internal event `id`. **Consumed**
  - `*.obs.request.state_change` — conclusive request state changed. Sentinel
    consumes only the positive numeric public `number`; the event `id`, event
    state, action arrays, order, timestamps, and actor data are ignored.
    **Consumed**
  - `*.obs.request.change` — request metadata changed; not consumed as a
    request-lifecycle signal
  - `*.obs.request.reviews_done` — all reviews for a request completed
  - `*.obs.request.review_changed` — individual review changed
  - `*.obs.request.review_wanted` — review requested
  - `*.obs.request.comment` — comment on a request

  **Project events:**
  - `*.obs.project.create` — new project created
  - `*.obs.project.update` — project metadata updated
  - `*.obs.project.update_project_conf` — project build config updated
  - `*.obs.project.delete` — project deleted
  - `*.obs.project.undelete` — project restored after deletion

  **Service events:**
  - `*.obs.package.service_success` — source service completed
    successfully
  - `*.obs.package.service_fail` — source service failed

  **Comment events:**
  - `*.obs.comment.for_package` — comment on a package
  - `*.obs.comment.for_project` — comment on a project
  - `*.obs.comment.for_report` — comment on a report

  **Status check events:**
  - `*.obs.status_check.for_build` — status check for a build
  - `*.obs.status_check.for_published` — status check for published repo
  - `*.obs.status_check.for_request` — status check for a request

  **User/group events:**
  - `*.obs.group.added_user` — user added to a group
  - `*.obs.group.removed_user` — user removed from a group
  - `*.obs.relationship.create` — role relationship created
  - `*.obs.relationship.delete` — role relationship deleted
  - `*.obs.role.global_assigned` — global role assigned
  - `*.obs.token.membership_update` — token membership updated

  **Moderation events:**
  - `*.obs.report.for_comment` — report filed for a comment
  - `*.obs.report.for_package` — report filed for a package
  - `*.obs.report.for_project` — report filed for a project
  - `*.obs.report.for_request` — report filed for a request
  - `*.obs.report.for_user` — report filed for a user
  - `*.obs.decision.cleared` — moderation decision cleared
  - `*.obs.decision.favored` — moderation decision favored
  - `*.obs.appeal.created` — appeal created

  **Workflow events:**
  - `*.obs.workflow_run.fail` — workflow run failed

  **Telemetry events:**
  - `*.obs.metrics` — upstream telemetry in Influx line protocol, not JSON

  **`src.suse.de` events:** the event forwarder of `src.suse.de`
  (`gitea-events-rabbitmq-publisher` of the autogits project, AMQP `app_id`
  `rabbitmq-forwarder`) publishes the Gitea webhook events of the instance on
  the same `pubsub` exchange, and those of private repositories on
  `pubsub-private`. Routing keys are `suse.src.<owner>.<type>` or
  `suse.src.<owner>.<type>.<action>`, where `<owner>` is the organization or
  user that owns the repository; a `suse.src-test.` family also exists. The
  body is the unchanged Gitea webhook payload as UTF-8 JSON with AMQP content
  type and content encoding `application/json`. Event types include
  `pull_request` (actions `opened`, `edited`, `reopened`, `closed`, the last
  also for a merge), `pull_request_sync` (new commits, no action), `push`,
  `create`, `delete`, `fork`, `repository`, `status`, comment, review,
  review-request, label, milestone, assignment, issue, release, and wiki
  events. Sentinel binds only the `pull_request` and `pull_request_sync`
  events of `pool` and `products`
- **Access**:
  - IBS: credential-bearing AMQPS URL configured by `IBS_RABBITMQ_URL`
    (default host `rabbit.suse.de`, port 5671). The user information of the
    default is the shared account of the bus. The full URL is excluded from
    settings representations and is never logged
  - OBS: `amqps://opensuse:opensuse@rabbit.opensuse.org`
  - Both use the existing `pubsub` exchange. Sentinel declares it with
    `passive=True` and the expected type `topic` and `durable=True`, creates
    one server-named exclusive non-durable auto-delete queue per connection,
    requests a 60-second AMQP heartbeat, applies per-consumer prefetch 1, and
    creates fixed, non-wildcard bindings: always `suse.obs.package.commit`,
    `suse.obs.request.create`, and `suse.obs.request.state_change`, and,
    when `SUSE_GIT_TOKEN` is non-empty, the ten pull request keys
    `suse.src.{pool,products}.pull_request.{opened,edited,reopened,closed}`
    and `suse.src.{pool,products}.pull_request_sync`. Sentinel never creates
    or modifies the
    exchange and never publishes to it. A passive declaration verifies only
    that the exchange exists and is accessible, not its type or durability; a
    fanout or argument-less-headers `pubsub` would stop the routing-key
    filtering (see `docs/features/integrations/ibs-rabbitmq-integration.md`,
    Known Limitations)
- **Integration status**: **Active**. Sentinel consumes
  `suse.obs.package.commit`, `suse.obs.request.create`, and
  `suse.obs.request.state_change` events from IBS for near-real-time track and
  request reconciliation. Package events carry only the package wake-up
  identity; request events carry only the request-number wake-up identity.
  Current IBS REST and PostgreSQL state determine the outcome of every IBS
  event. The periodic `detect_ibs_track_releases` and `sync_ibs_requests`
  fetchers recover missed or terminally failed deliveries while sufficient
  upstream evidence remains available. The same consumer uses the pull
  request events of `src.suse.de` as wake-ups for Git track release
  reconciliation: it consumes only the repository, number, base branch, and
  `PR:` lines of the body, reads
  the current state from `src.suse.de` and SMELT, and leaves recovery to
  `detect_git_track_releases`. Product-level release detection does not
  consume RabbitMQ events and remains polling-only. See
  `docs/features/integrations/ibs-rabbitmq-integration.md` for the full specification
- **Contract verification**: sanitized, read-only, structure-only
  verification against `rabbit.suse.de` (RabbitMQ 4.1.5) through the default
  shared account, with no publication and only a passive exchange declaration:
  - between 2026-09-04 and 2026-10-15, with aio-pika 9.6.2 and aiormq 6.9.4:
    dedicated `suse.obs.package.commit` captures of 72 hours and 1 hour
    (11,434 deliveries), sampled wildcard inventories, a topology probe of the
    exact specified topology, and IBS source-info correlation;
  - on 2026-10-15, with aio-pika 10.1.1 and aiormq 7.2.2, the TLS, topology,
    failure-classification, and package-commit shapes again, and a 57-minute
    run of the consumer itself against a throwaway database with
    SSH-signature IBS API access, including a stalled connection that the
    client heartbeat detected after 183 seconds and a reconnection with a
    fresh queue;
  - between 2026-09-04 and 2026-10-15, with aio-pika 9.6.2 and aiormq 6.9.4:
    dedicated `suse.obs.request.#` captures of 72 hours and 1 hour (157
    `suse.obs.request.create` and 195 `suse.obs.request.state_change`
    deliveries), a topology probe of the exact three bindings, and IBS request
    point-detail correlation of 13 events.

  Verified: AMQPS on port 5671 with the combined trust store (the committed
  SUSE CA alone verifies the chain; an empty or certifi-only store fails, and
  a host name outside the certificate fails hostname verification); a
  60-second heartbeat; the passive `pubsub` declaration, while a missing
  exchange closes only the channel with `NOT_FOUND`; the server-named
  exclusive queue; per-consumer prefetch 1 with one delivery in flight; exact
  bindings delivering only their routing key; the broker capabilities
  `consumer_cancel_notify` and `per_consumer_qos`; an authentication rejection
  as `ACCESS_REFUSED` during the handshake; content type
  `application/octet-stream`, no content encoding, empty headers, and
  `redelivered = false` on every delivery; strict UTF-8 JSON object bodies;
  and `project` and `package` as non-empty strings without surrounding
  whitespace, control characters, or non-ASCII characters, equal to the IBS
  source-info identity. The other package-commit members are `rev`, `user`,
  `files`, `comment`, and a string `requestid`; `srcmd5` and `sender` never
  occur. Request events have the same encoding with compact JSON bodies;
  `number` is a positive JSON integer no greater than 2,147,483,647 in every
  event and, in each of the 13 correlated events, equals the `id` of the
  `<request>` that `GET /request/{number}` returns, with the same action
  count, while the event `id` is a different internal identifier in every
  event. Six requests were visible through REST 0.10 to 0.41
  seconds after their event, in the event's state. IBS publishes some
  `create` events twice with byte-identical bodies, no `state_change`
  preceded its request's `create`, and a `review` to `new` transition is
  published as `suse.obs.request.reviews_done`, not as `state_change`; the
  ignored members are `author`, `comment`, `description`, `duration`, `id`,
  `namespace`, `oldstate`, `state`, `when`, `who`, and the action array.
  Documentation-only: exchange durability and type at the declaration
  level (topic routing is confirmed behaviorally only), broker queue policies
  on server-named queues, the broker's own heartbeat timeout,
  `connection.blocked`, broker consumer cancellation causes other than queue
  deletion, the authorization refusals (`ACCESS_REFUSED` on a channel or
  connection), the `NOT_ALLOWED` connection refusal, and topology
  `PRECONDITION_FAILED` replies, which are classified from the client
  library's source and wire-level tests, the
  aiormq 7.2.2 broker-cancellation callback, which is covered by a
  wire-level test (queue deletion was observed with aiormq 6.9.4 only),
  request reopen events, the `deleted` request state, the semantics of
  `suse.obs.request.change`, REST visibility of a request beyond the sampled
  lookups, and the stability of the publisher's content type

  The `src.suse.de` events were verified, sanitized, read-only, and
  structure-only, from the same wildcard inventories of September 2026 (two
  sessions of 6.1 and 7.0 days, the complete count of every routing key, and
  at most 5 payloads per key; 594 `suse.src.` payloads, 67 of them pull
  request events of `pool` and `products`), against the Gitea API
  of `src.suse.de` (Gitea 28.5.0), and against the public source of the
  forwarder (branch `main`, last changed on 2026-11-17). Verified: AMQP
  content type and content encoding `application/json`, `app_id`
  `rabbitmq-forwarder`, persistent delivery, and empty headers on every
  delivery; strict UTF-8 JSON object bodies of 13 to 32 KB for pull request
  events; in every pull request event, a JSON integer `number` equal to
  `pull_request.number`, a `repository.full_name` equal to
  `pull_request.base.repo.full_name` and owned by the routing-key owner, a
  string `pull_request.base.ref`, a string `pull_request.body`, 64-character
  head and merge-base commits for SHA-256 repositories, and a merge published
  as `pull_request.closed` with `merged = true`; `pull_request_sync`
  additionally carrying `before` and `after`. Volumes of the pull request
  events of `pool` and `products`: 75 in 7.0 days and 241 in 6.1 days, against
  935 and 1,915 IBS deliveries of the three IBS bindings per day; `push` of the
  same organizations: 62 and 345. `pool` (19,432 repositories) and `products`
  (34) are public organizations without a private repository. On 2026-12-30,
  a 51-minute capture of `suse.src.{pool,products}.pull_request.*` and
  `suse.src.{pool,products}.pull_request_sync`, in a holiday period with low
  traffic, received three `suse.src.products.pull_request.opened` events on
  `pubsub` with the same AMQP properties. For each, the pull request that the
  Gitea API returned seconds later had the state, base branch, head commit,
  and merge base of the event, and the codestream pull request search found
  the new codestream pull request at the first attempt. On the same day, a
  70-minute local run of the consumer with the ten pull request bindings
  received 15 pull request deliveries of the `opened` and `closed` keys of
  both organizations and decoded, parsed, and ran the selection for each
  without a malformed outcome; none selected a represented track. The
  contract tests load one sanitized delivery per observed key and variant
  from the September inventories; a JSON serialization with a two-space
  indentation reproduced the recorded body size of all 67 deliveries.
  Documentation-only (from the forwarder's source): the
  `pull_request.reopened` key, the `pubsub-private` exchange, and the
  completeness of the action list
- **Documentation**: https://rabbit.opensuse.org (OBS),
  https://github.com/openSUSE/suse_msg/blob/master/amqp_infra.md,
  https://src.opensuse.org/git-workflow/autogits (`src.suse.de` event
  forwarder, `gitea-events-rabbitmq-publisher`),
  OBS event types: https://github.com/openSUSE/open-build-service/tree/master/src/api/app/models/event

### embedded-code-wg-data (Embedded Code Tracking)

The Embedded Code Working Group data repository is a Git-based dataset
maintained by the SUSE Security team. It contains structured records
produced by automated scanners that analyze source packages in IBS/OBS to
determine which third-party libraries are bundled (embedded) within each
package. This data is critical for security analysis because embedded
libraries do not receive updates through the system package manager — when
a CVE affects `libwebp`, packages that bundle their own copy of `libwebp`
are also affected but will not appear in standard CPE-based or
SMELT-based package resolution.

Multiple language-specific scanners contribute data:

| Language | Scanner | Method |
|---|---|---|
| C/C++ | `idlib` + `osc-prep-source` | Source code analysis of unpacked sources |
| Go | `dep-scanner` | Go module dependency extraction |
| JavaScript | `dep-scanner` | Node.js dependency extraction |
| Ruby | `dep-scanner` | Gemfile/gemspec analysis |
| Rust | `dep-scanner` | Cargo.lock analysis |
| Other | spec file parser | `Provides: ?bundled(...)` annotations in RPM spec files |

- **Relevant data**: CSV records mapping each SUSE/openSUSE source package
  to the third-party libraries it embeds, with version information where
  detectable. Data format: `PROJECT,PACKAGE,REVISION,PROVIDES_NAME,PROVIDES_VERSION`.
  Example: `openSUSE:Factory,389-ds,64,byteorder,1.4.3`. Covers all
  actively maintained codestream projects across SLE, SLFO, and openSUSE
  distributions. The dataset contains approximately 1.4 million embedding
  records across ~58,500 packages
- **Access**: Git repository at
  `https://gitlab.suse.de/security/embedded-code-wg-data`. Branch:
  `master`. No authentication required for clone (internal network).
  Data files are plain CSV with `.txt` extension, organized in
  subdirectories. The repository is updated regularly by automated
  scanner pipelines (~1,009 commits since December 2022)
- **Integration status**: **Not integrated**. The data is currently
  consumed and exposed via Package Server (see below), which provides a
  REST API for querying. Direct Git-based consumption is also possible
  for batch processing. Potential Sentinel use cases:
  - **Embedded vulnerability propagation**: given a CVE affecting an
    upstream library (e.g., `curl`, `libpng`, `openssl`), identify all
    SUSE packages that bundle a vulnerable version of that library
  - **Package resolution enhancement**: supplement CPE-based and
    SMELT-based package matching with embedded code data for broader
    coverage
- **Documentation**: README in repository
- **Source code**: https://gitlab.suse.de/security/embedded-code-wg-data
- **Related tooling**:
  - `dep-scanner`: https://gitlab.suse.de/security/dep-scanner
  - `idlib`: https://github.com/wfrisch/idlib
  - `psc` (CLI client): https://gitlab.suse.de/security/psc
  - `imtools`: https://gitlab.suse.de/security/imtools

### Package Server

Package Server is an internal REST API service developed by the SUSE
Security team that aggregates package data from multiple sources into a
unified searchable index. It is used by Vulnerability Analysts to look up
packages, discover embedded (bundled) third-party libraries, check build
dependencies, and filter results by version. The service consolidates data
that would otherwise require querying IBS, OBS, SMELT, and the
embedded-code-wg-data repository individually.

The server loads data from all configured sources at startup and refreshes
periodically (default: every 24 hours). It exposes an OpenAPI 3.1.0
specification at `/openapi.json` and interactive documentation at `/docs`.

#### Aggregated Sources

| Source Type | Description |
|---|---|
| `embedded` | embedded-code-wg-data Git repository (see above) — provides the embedded library mapping |
| `channels` | `SUSE:Channels` IBS project — channel metadata (`_channel` files) |
| `smelt` | SMELT `/maintained/` API (v2) — maintained package and product resolution |
| `buildfiles` | OBS/IBS `_buildinfo` and `_buildenv` files — build-time dependency data |
| `project` | Direct IBS/OBS project tracking (e.g., `SUSE:SLE-15-SP6:Update`, `SUSE:SLFO:Main`, `openSUSE:Factory`) |

- **Relevant data**: Unified package index with package names, binary
  names, embedded third-party library names and versions, build
  dependencies, and support status. Key capabilities:
  - Search packages by name (substring, case-insensitive)
  - Find packages that embed a specific library at specific versions
  - Query build dependency relationships (which packages require a given
    package)
  - Filter by version using comparison operators (`=`, `!=`, `<`, `<=`,
    `>`, `>=`) with support for combining multiple constraints
  - Restrict results to trusted sources only
  - Retrieve full package details including embedded libraries, binaries,
    support status, and data provenance
- **Access**: REST API. Live instance at
  `https://sec-gsonnu.suse.de/package-server`. No authentication required
  (authentication is supported but disabled on the live instance). Key
  endpoints:
  - `GET /package/{query}` — search packages by name
  - `GET /binary/{query}` — find packages containing matching binaries
  - `GET /embeds/{query}` — find packages embedding a given library
    (supports `?version=<=X.Y.Z` filtering)
  - `GET /search/{query}` — generic search across packages, binaries,
    and embedded libraries (configurable via `packages`, `binaries`,
    `embedded` parameters)
  - `GET /show/{query}` — detailed package information (binaries,
    embedded libs, support status, sources, build dependencies)
  - `GET /requires/{query}` — packages with a build dependency on the
    given package
  - `GET /support/{query}` — support status (regular, ltss, reactive,
    unknown)
  - `GET /stats` — database statistics and last update timestamp
  - `GET /config` — current server configuration and source list
  - `GET /openapi.json` — OpenAPI 3.1.0 specification
- **Scale** (live instance, as observed): ~58,500 packages, ~120,000
  binaries, ~1.4 million embedded package records, ~3.2 million build
  dependency relationships across 80+ IBS/OBS projects. Version 2.2.1
- **Integration status**: **Not integrated**. Potential Sentinel use cases:
  - **Embedded vulnerability propagation**: when a CVE affects an
    upstream library, query `/embeds/{lib}?version=<=<vulnerable_version>&trusted_only=true`
    to find all SUSE packages bundling vulnerable versions. This covers
    cases invisible to CPE-based and SMELT-based resolution (e.g., a
    `libcurl` CVE also affects `MozillaFirefox`, `git`, `nodejs20` which
    bundle their own copies)
  - **Alternative package name resolution**: when CPE mapping fails,
    `/package/{name}?trusted_only=true` can serve as a fallback to
    locate packages across codestreams
  - **Build dependency blast radius**: `/requires/{pkg}` reveals which
    packages depend on a vulnerable package at build time, useful for
    assessing indirect impact
  - **Version-filtered triage**: the version comparison operators allow
    precise identification of packages at vulnerable versions without
    client-side filtering
- **Documentation**: OpenAPI spec at
  `https://sec-gsonnu.suse.de/package-server/openapi.json`, interactive
  docs at `https://sec-gsonnu.suse.de/package-server/docs`
- **Source code**: https://gitlab.suse.de/security/package-server
- **See also**: embedded-code-wg-data (above) — primary source for
  embedded library data

### git.suse.de (SUSE Source Management)

`git.suse.de` (also accessible as `src.suse.de`) is a Gitea-based source
management platform for next-generation SUSE products. These products follow
a new development workflow that does not use the traditional maintenance
update (MU) process via IBS. Instead, package sources are managed directly
in Git repositories, organized by product and source pool.

- **Relevant data**: Package source repositories, Product catalog YAML,
  product-compose definitions, and branches for next-generation SUSE
  products. The platform organizes Product definitions in product-specific
  groups (visible at `src.suse.de/products`) and package sources in a shared
  source pool (`src.suse.de/pool/`). Product build reports provide SBOM
  snapshots that relate binaries back to source packages and Git
  codestreams.
- **Access**: Web UI and Git over HTTPS at `src.suse.de`. Authentication
  via SUSE SSO (SAML). The Gitea REST API at `https://src.suse.de/api/v1`
  accepts an access token and refuses anonymous reads
- **Integration status**: **Active**. The `detect_git_track_releases` fetcher
  reads the package changelogs and the pull requests of the Git codestreams
  through the REST API, with a read-only access token (`SUSE_GIT_TOKEN`). It
  reads the repository and branch of each codestream from SMELT. The IBS
  RabbitMQ consumer runs the same reconciliation when a pull request event of
  `pool` or `products` arrives on the IBS RabbitMQ bus (see IBS/OBS RabbitMQ
  Event Bus). Sentinel does
  not call Gitea for package resolution: SMELT already imports Git Product
  definitions and resolves current package-to-Product relationships from
  released Product SBOM snapshots
- **Contract characteristics** (verified live on 2026-12-28, Gitea 28.5.0):
  lists return at most 50 items per page, with the total in `X-Total-Count`;
  `products/SLFO` and `products/SLFO_Kernel` use SHA-256 commit IDs of 64
  characters and `products/SUSE_ALP_Standard` SHA-1; no rate limit is
  documented. The consumed operations and fields are listed in
  `docs/features/packages/git-track-release-detection.md` (External Contract)
- **Documentation**: https://src.suse.de/products,
  https://src.suse.de/pool/
- **See also**: `docs/features/packages/git-track-release-detection.md`

---

## Product and Lifecycle Data

### SMELT

SMELT is an internal SUSE aggregator service that consolidates data from
IBS, Git Product catalogs, Product build SBOM snapshots, SCC, AIMAAS, and
other sources into a unified view of the SUSE Product and package landscape.
It is Sentinel's current integration boundary for Product catalog and
package-target resolution, but it is not the upstream authority for every
attribute it exposes.

- **Relevant data**: Product catalog (name, version, CPE identifier,
  associated repository project names), per-package maintenance information
  (which codestreams contain a given package and which Products it is shipped
  to, with direct CPE identification), the names of the maintained source
  packages, and package maintainership aggregated across IBS roles and
  Git/SLFO declarations
- **Access**: REST API at `smelt.suse.de/api`. Key endpoints:
  - `v1/basic/products/` relative to the API prefix (paginated) — product
    listing
  - `experimental/v2/maintained/{package_name}?include_reactive_ltss=true`
    relative to the API prefix (non-paginated) — package-scoped unified
    resolver that combines IBS channel records with Git/SLFO Product SBOM
    records. Returns codestream-grouped entries with direct Product CPE, the
    authoritative codestream maintenance process (`codestream.type`:
    `SLFO`, `SLFO_IBS`, `IBS`, or `UNKNOWN`), and aggregated targets.
    Sentinel consumes only the fields required for package resolution (see
    `package-model.md`, SMELT Query for Package Resolution)
  - `experimental/v2/maintained/` relative to the API prefix (paginated) —
    sweep operation with optional source-package, binary, and codestream
    filters. It is not used for Sentinel's per-package resolution. Sentinel
    reads the complete sweep, without filters and with
    `include_reactive_ltss=true`, only to synchronize the names of the
    maintained source packages (`sync_smelt_packages`, see
    `docs/features/packages/maintained-package-names.md`); it consumes only
    `results[].package`. `detect_git_track_releases`, and the IBS RabbitMQ
    consumer for pull request events, read the location of one Git
    codestream with `codestream_name`, `include_reactive_ltss=true`,
    `include_eol=true`, and a page size of 1; it consumes `name`, `type`, and
    `url` of `results[].codestream`. The filter matches the complete name with
    its letter case (verified live on 2026-12-28)
  - `experimental/v2/packages/search` relative to the API prefix — partial,
    case-insensitive name search over every package name that SMELT knows.
    Not used: it searches beyond the maintained set, including maintenance
    incidents and names that no codestream maintains, and it truncates each
    of its candidate sets to 20 names before ordering them, so it can omit a
    maintained name that matches (verified live on 2026-11-19)
  - `experimental/v2/packages/{package_name}/maintainership` relative to the
    API prefix (non-paginated) - package maintainership across IBS and
    Git/SLFO sources. Sentinel consumes only non-null individual emails from
    direct users and group members; it ignores username, group name,
    collective group email, and codestream for persistence and identity
- **Integration status**: **Active**. Sentinel periodically syncs the product
  catalog (`sync_smelt_products` fetcher) and the names of the maintained
  source packages (`sync_smelt_packages` fetcher), reads the location of
  each Git codestream (`detect_git_track_releases` fetcher and the pull
  request events of the IBS RabbitMQ consumer), and queries package
  maintenance information on demand when adding packages to tickets. CPE
  identifiers from SMELT are the primary join key between Sentinel's product
  records and AIMAAS lifecycle data
- **Contract characteristics**: The Product listing endpoint (`v1/basic/products/`)
  uses the paginated envelope `count`, `total_pages`, `next`, `previous`, and
  `results`; SMELT currently serializes continuation metadata with an HTTP URL
  even for HTTPS requests; Sentinel constructs every page request from the
  configured HTTPS API prefix and treats continuation URLs only as consistency
  metadata. The package-scoped maintained endpoint
  (`experimental/v2/maintained/{package_name}`) uses a JSend envelope
  `{status, data}` and returns all results in a single non-paginated response.
  The maintained sweep operation is paginated within the JSend `data` object:
  `data` carries `results`, `page`, `page_size`, `has_next`, and
  `has_previous`, and no total count. `page_size` is at most 200; a larger
  value returns HTTP 400 with a JSend `fail` envelope. Each result is one
  source `package` shipped from one codestream to one Product through one
  Product definition, so a package appears in many results. According to the
  SMELT source (`tools/smelt`, read on 2026-11-19), SMELT orders the results
  by source package name and then by codestream, Product, and Product
  definition, slices them by offset, and derives `has_next` from one
  additional result, and the sweep and the package-scoped operation read the
  same pre-computed read model. A page beyond the last returns no result with
  `has_next = false`, and the codestreams that the sweep reports for a package
  equal those of the package-scoped operation (verified live for sampled
  packages). The source-package filter of the sweep matches the whole name
  with its letter case: `openss` and `OpenSSL` match nothing. Live
  verification on 2026-11-19 with `include_reactive_ltss=true` found 1201
  pages of 200 results, 240,159 results, and 7,154 distinct source package
  names, the longest of 60 characters. Read one page after the other, the
  complete sweep took 31.5 minutes: a median of 1.87 seconds per page, 2.08
  seconds at the 95th percentile, and at most 5.91 seconds. The latency grows
  with the offset, from about 0.3 seconds on the first pages, so the mean is
  below the median. No name ends in a
  dot and four or more digits, the form of a maintenance incident, while 27
  maintained names end in a dot and digits, such as `go1.25`; 1,088 names
  contain an uppercase letter, and at least one pair of maintained names
  differs only in letter case. Every name is ASCII, starts with a letter or a
  digit, and holds only letters, digits, `.`, `_`, `+`, and `-`; two names end
  with a plus sign, `libxml++` and `libdbus-c++`, and the shortest have two
  characters. The package-scoped and maintainership operations decode a
  percent-encoded `%2B` in the name segment to `+`: for `libxml%2B%2B`, the
  package-scoped operation returns the codestreams of `libxml++` and the
  maintainership operation returns HTTP 200 (verified live on 2026-11-19).
  The maintainership endpoint also uses JSend, is non-paginated, and exposes
  no freshness marker. These endpoints require no authentication.
- **Source semantics**:
  - IBS package resolution originates from declarative `SUSE:Channels`
    records. The IBS codestream of a package is the `project` of the channel's
    `<binaries>` group that ships it (SMELT source). A package that later
    codestreams inherit through a project link is therefore reported in its
    origin codestream, which is also the codestream named by the package's IBS
    maintenance requests (verified live on 2026-10-14). The package that a
    channel names is resolved to the package that holds its sources: a
    link-only package, whose only file is a `_link` to another package of
    the same project (for example the kernel flavor `kernel-default`, linked
    to `kernel-source`), is reported under that source package and is not a
    maintained source package itself; links to another project are not
    followed (SMELT source, `tools/smelt#1483`; verified live on 2026-12-09
    for every IBS codestream of the maintained sweep). With Reactive LTSS
    explicitly requested
    (`include_reactive_ltss=true`), SMELT also exposes selected records
    located in `SUSE:Channels:EOL`, but only when the linked Product has an
    AIMAAS-derived Reactive LTSS status.
  - Git/SLFO package resolution originates from the latest released Product
    SBOM snapshot and Product-compose metadata, not from `SUSE:Channels`.
  - `codestream.type` identifies the codestream maintenance process; the
    declared value `UNKNOWN` means SMELT could not classify the codestream.
    Target-level `product_definition.type` identifies how an individual
    Product target was resolved; it is not workflow authority and Sentinel
    does not consume it.
  - Selecting one authoritative representation per Product, including
    excluding channel records that only mirror a Product delivered through
    compose, is SMELT's responsibility. Sentinel does not deduplicate channel
    and compose representations.
  - Absence from one upstream catalog is not evidence that a Product is EOL,
    deleted, or ineligible. Catalog presence and lifecycle are independent.
  - Maintained-package codestreams identify delivery/update or compose targets;
    maintainership codestreams may identify assignment origins. Sanitized live
    comparison found the namespaces neither equal nor directly joinable.
    Sentinel therefore applies maintainership package-wide to one
    `TicketPackage` and does not map it to tracks.
- **Documentation**: https://smelt.suse.de (internal)
- **See also**: `docs/features/packages/product-catalog.md` (product
  sync), `docs/features/packages/package-model.md` (package query),
  `docs/features/packages/package-maintainership.md` (maintainer acquisition),
  `docs/features/packages/maintained-package-names.md` (maintained package
  names)

### SCC (SUSE Customer Center)

SCC maintains the Product registration and repository catalog presented to
SUSE customers and registration proxies. It models Products at a finer
granularity than Sentinel's Product catalog, including architecture-specific
records and Product extension/module relationships.

- **Relevant data**: SCC Product ID, identifier and former identifier, name,
  version, architecture, CPE when assigned, Product family and type
  (the public schema documents `base`, `extension`, and `module`; live
  responses also contain `saas` records), release stage (`alpha`, `beta`, or
  `released`), recommended extensions, migration predecessors, and
  customer-facing repositories
- **Access**: SUSE Connect API at `scc.suse.com/connect`. Organization-level
  endpoints use HTTP Basic authentication with mirroring credentials. Key
  endpoints:
  - `GET /organizations/products/unscoped` — all Products available through
    the SCC catalog, independent of the organization's subscriptions
  - `GET /organizations/products` — entitlement-scoped Product subset for
    the authenticated organization
  - `GET /organizations/repositories` — entitlement-scoped repositories
- **Contract characteristics**: SCC Product records are not one-to-one with
  Sentinel Products. A CPE can occur in multiple architecture records, and
  released historical records may have no CPE. Repository URLs can contain
  organization-specific access tokens and must never be retained as fixtures
  or documentation examples. The scoped Product endpoint is not a complete
  SUSE catalog because its result depends on organization entitlements.
- **Integration status**: **Reference only**. SMELT consumes SCC for Product
  structure and release-stage metadata. Sentinel does not need a direct SCC
  integration for its currently specified SMELT-backed catalog. SCC could
  support future architecture, extension, or migration enrichment, but it
  cannot replace AIMAAS lifecycle data or IBS/Git package-target resolution.
- **Documentation**: https://scc.suse.com/connect/v4/swagger.json

### AIMAAS

AIMAAS is an internal SUSE service that manages product lifecycle metadata
and CVSS score thresholds. It provides the authoritative dates for when
products enter and exit various support phases (general support, LTSS,
ESPOS, Reactive LTSS), as well as the minimum CVSS score thresholds that
determine whether a product in extended support phases is eligible for a
security update.

- **Relevant data**: Product lifecycle dates (`fcs`, `end_of_gs`,
  `end_of_ltss`, `end_of_espos`, `end_of_reactive_ltss`) and CVSS
  thresholds per product (approximately 24 entries for products in
  LTSS/ESPOS phases). Products are matched to Sentinel's local records by
  exact CPE. Catalog coverage differs between AIMAAS and SMELT, so an
  unmatched Product is expected and must not be joined heuristically by name
  or version
- **Access**: REST API at `aimaas.suse.de/api` (OpenAPI 3.1.0 spec at
  `/api/openapi.json`). Key endpoints:
  - `GET /api/entity/products?size={size}&page={page}&all_fields=true` —
    paginated Product discovery with lifecycle dates. The `all_fields=true`
    parameter is required to include `fcs`, `end_of_reactive_ltss`, and
    `version` in list responses; without it, only key fields are returned
  - `GET /api/entity/products/{id_or_slug}` — individual product lifecycle
    dates (accepts both numeric ID and string slug)
  - `GET /api/entity/cvss-threshold?size={size}&page={page}` (paginated) —
    CVSS thresholds. Each entry has a `product` field (numeric AIMAAS
    product ID) but no CPE; CPE resolution requires joining with the product
    list
  - `GET /api/entity/cpe-map` (paginated) — complete CPE 2.3 names and
    associated SUSE source package lists
- **Pagination**: envelope `{items, total, page, size, pages}` with max
  page size 100, 1-based page numbering, and no continuation URLs.
  Products: 475 active, 70 deleted (test import artifacts), 545 total.
  Thresholds: 24 active, 3 deleted
- **Authentication**: anonymous HTTPS GET (no credentials). Write endpoints
  require authentication per OpenAPI spec; Sentinel uses only read operations
- **Deleted flag**: list endpoints expose a `deleted` boolean. By default,
  only `deleted: false` records are returned. The `all=true` and
  `deleted_only=true` parameters control inclusion of deleted records.
  Sentinel uses the default behavior
- **Integration status**: **Active**. Sentinel periodically syncs lifecycle
  dates (`sync_aimaas_lifecycle` fetcher) and CVSS thresholds
  (`sync_aimaas_thresholds` fetcher). When thresholds change,
  `sync_aimaas_thresholds` triggers immediate eligibility re-evaluation.
  When lifecycle dates change, the separate `evaluate_lifecycle_transitions`
  fetcher reconciles resulting eligibility and Ticket-gate effects on its next
  scheduled run. An explicit `Ignored` or `Duplicated` exit separately
  converges existing automatic Product eligibility synchronously before its
  final gate result; a `Resolved` regression already receives ordinary gate-
  zone eligibility maintenance. The CPE map
  endpoint is not consumed
  at runtime; it may serve only as an out-of-band input to reviewed updates
  of `backend/app/data/cpe-package-mapping.json`, whose canonical contract
  is defined in `docs/features/packages/cpe-package-mapping.md`
- **Documentation**: https://aimaas.suse.de (internal)
- **See also**: `docs/features/packages/product-catalog.md`,
  `docs/features/tickets/cvss-scoring.md`,
  `docs/features/packages/cpe-package-mapping.md`

### Product Data Authority by Attribute

No single service is authoritative for every aspect of a SUSE Product. The
following ownership boundaries prevent catalog presence, lifecycle, and
delivery topology from being conflated:

| Data | Upstream authority | Sentinel integration boundary |
|---|---|---|
| Product projection used by the current catalog | IBS and Git Product definitions, aggregated by SMELT | SMELT Product API |
| Product lifecycle dates and CVSS thresholds | AIMAAS | AIMAAS API |
| IBS package/codestream-to-target mapping | IBS `SUSE:Channels` | SMELT channel resolver |
| Historical IBS channel location | IBS `SUSE:Channels:EOL` | SMELT, only when explicitly relevant |
| Git package/codestream-to-Product mapping | Released Product SBOM and Product-compose data | Active SMELT v2 package-scoped `experimental/v2/maintained/{package_name}` compose-target resolution |
| Architecture, extension/module, release-stage, and migration structure | SCC | SMELT today; possible future direct enrichment |

CPE is the cross-source Product reconciliation key when present. Exact CPE
sets are not identical between the services, and some SCC records have no
CPE, so absence or non-match is preserved as missing enrichment rather than
interpreted as a lifecycle transition.

---

## Identity and Directory Services

### SUSEID (Authentik)

SUSE's centralized identity platform based on Authentik, replacing
direct AD/LDAP access for application integrations. SUSEID provides
identity provisioning via the SCIM 2.0 protocol (push-based), with
hourly full sync and near-real-time event delivery.

- **Relevant data**: User identity (stable UUID, username, email,
  display name), active status, direct manager, group memberships
- **Access**: SCIM 2.0 push protocol — SUSEID pushes to application
  endpoints (Sentinel would act as a SCIM Service Provider). Static
  bearer token authentication (rotation mechanism TBD)
- **Integration status**: **Planned**. See
  `docs/features/identity/identity-provisioning.md` for the deferred
  specification and open questions
- **Documentation**: Internal — SCIM contract negotiation in progress
  with the infrastructure team

### Slack

SUSE's Slack workspace holds a profile for every employee, with the picture
that the person uploaded, if any. Sentinel uses it only as the source of user
pictures.

- **Relevant data**: the URL of the 192-pixel profile picture
  (`user.profile.image_192`) of a member found by email address. Sentinel
  stores the URL only when it points to a picture that the person uploaded to
  Slack (`avatars.slack-edge.com`); Slack returns a Gravatar URL
  (`secure.gravatar.com`) for a member without one, which Sentinel does not
  use. No other profile field is read
- **Access**: Web API method `users.lookupByEmail` at
  `https://slack.com/api/users.lookupByEmail`, called with `POST` and a form
  body. Authenticated with the bot token of an internal Slack app installed in
  SUSE's workspace (not Enterprise Grid), with the bot scopes `users:read` and
  `users:read.email` and token rotation disabled. Errors are HTTP 200 with
  `"ok": false` and an `error` code, such as `users_not_found` or
  `invalid_auth`. Rate-limit tier 3 (at least 50 requests per minute for each
  app and workspace); a request over the limit receives HTTP 429 with
  `Retry-After`. Verified live on 2026-11-12, except the `users_not_found`
  outcome for a member deactivated in Slack, the rate limit (HTTP 429 and the
  `ratelimited` code), and the token error codes other than `invalid_auth` and
  `not_authed`, which are documentation-only
- **Integration status**: **Active**. See
  [user-avatars.md](features/identity/user-avatars.md) for the fetcher and
  the data-privacy conditions of its use
- **Documentation**: https://docs.slack.dev/reference/methods/users.lookupByEmail

---

## Related Internal Tools

### SMASH (SUSE Maintenance And Security Helper)

SMASH is the predecessor platform to Sentinel. It currently fulfills the same
role that Sentinel is being built to replace: managing and tracking security
updates across SUSE's maintained product portfolio. Sentinel's design is
directly informed by lessons learned from operating SMASH.

SMASH has a rich fetcher/worker architecture with integrations to many of
the same sources Sentinel uses (NVD, MITRE, Bugzilla, IBS, SMELT, AIMAAS, Red
Hat) as well as additional sources that Sentinel does not yet integrate
(Google Project Zero, ZDI, GitHub Security Advisories, Linux Kernel CVE
feeds, Oracle CSAF, Amazon ALAS, Debian Security, oss-security mailing
list, IBM Java advisories, and Jira/ECO). SMASH's `TrackedReleaseFetcher`
— which uses MD5 checksum comparison against IBS source info to detect
codestream-level releases — directly inspired Sentinel's equivalent mechanism.

SMASH manages "issues" (equivalent to Sentinel's tickets) through a workflow
of states: New, Analysis, Analyzed/Pending, Running, Resolved. Each issue
tracks affected packages across codestreams and products, CVSS scores from
multiple providers, and references to external bug trackers and advisories.

- **Relevant data**: Issue tracking, affected software per codestream and
  product, CVSS assessments, audit logs, embargoed bug tracking,
  maintenance update coordination
- **Access**: Web UI and REST API at `smash.suse.de`. API authentication
  via personal tokens. Endpoints include `/api/issues/`,
  `/api/embargoed-bugs/`, `/api2/issues/`, `/api2/cvss/`, and more
- **Integration status**: **Not integrated**. Sentinel is designed as SMASH's
  successor, not as an integration partner. A data migration from SMASH to
  Sentinel is planned as a separate tool outside this repository. It uses
  only the public Sentinel API once Sentinel is operational, and it retrieves
  the SUSE CVSS assessments from the [SUSE CSAF VEX](#suse-csaf-vex)
  documents
- **Documentation**: https://tools.io.suse.de/smash/
- **Source code**: https://gitlab.suse.de/tools/smash

### PackTrack

PackTrack is a dashboard tool designed to simplify packaging work for SUSE
package maintainers. It serves as a centralized hub where packagers can
monitor their packages, track bug reports, and manage OBS requests. PackTrack
aggregates data from OBS, Bugzilla, SMELT, and SMASH, and notably includes
its own RabbitMQ consumer for receiving real-time OBS events.

While PackTrack serves a different audience (package maintainers rather than
security analysts), it operates in the same update pipeline and tracks
complementary information — specifically the patch submission and build
status from the maintainer's perspective.

- **Relevant data**: Patch submission tracking, build status per package
  and codestream, bug associations, OBS request state. Data model includes
  bugs, packages, projects, and software entities
- **Access**: Web UI at `packtrack.suse.cz`. REST API v1 with
  documentation at `packtrack.suse.cz/api/v1/docs`. Authentication via
  SUSE SSO
- **Integration status**: **Not integrated**. PackTrack serves a different
  audience (package maintainers) but operates in the same update pipeline.
  Its API could potentially be useful for cross-referencing patch
  submission status in the future
- **Documentation**: https://packaging.io.suse.de/packtrack/
- **API documentation**: https://packtrack.suse.cz/api/v1/docs
- **Source code**: https://gitlab.suse.de/packaging/packtrack/

### openQA

openQA is an automated testing tool for operating systems. It creates
virtual machines, performs installation and usage test sequences, and
verifies expected behavior through screenshot matching ("needles") and
serial console output analysis. In the SUSE/openSUSE ecosystem, openQA
is a critical part of the release pipeline: maintenance updates are tested
by openQA before they are published to customers.

While openQA is not a direct data source for Sentinel's core workflow, it
occupies an important position in the update release pipeline between "fix
submitted to IBS" and "update published to customers." openQA can also
emit AMQP events to RabbitMQ, meaning its test results could theoretically
be consumed in real time.

- **Relevant data**: Test results for builds and maintenance updates
  (pass/fail per test suite), test job status and history
- **Access**:
  - SUSE internal: `openqa.suse.de`
  - openSUSE public: `openqa.opensuse.org`
  - REST API for job management, results querying, and test triggering.
    AMQP event emission is configurable for publishing test completion
    events to RabbitMQ
- **Integration status**: **Not integrated**. Mentioned here for
  completeness as part of the release pipeline context. openQA sits
  between the build phase (tracked by Sentinel via IBS) and the publication
  phase (tracked by Sentinel via `updateinfo.xml`)
- **Documentation**: https://open.qa/docs/,
  https://openqa.suse.de (internal)

---

## Fetcher Registry

All `BaseFetcher` subclasses are automatically registered in the fetcher
registry. The table below lists every fetcher defined by a feature
specification, with its schedule, authentication requirements, rate limits,
and data ingested. See `docs/features/platform/fetcher-infrastructure.md` for
generic `BaseFetcher` infrastructure details,
`docs/features/platform/cve-fetcher-infrastructure.md` for the
`BaseCVEFetcher` contract (CVE fetchers), and
`docs/features/platform/git-fetcher-infrastructure.md` for the
`BaseGitFetcher` contract (git-based CVE fetchers).

**Spec Status** indicates how completely the fetcher is specified in the
feature documentation (not its implementation status):

| Status | Meaning |
|--------|---------|
| Complete | All required sections present: properties table, algorithm, error handling, metrics |
| Partial | Fetcher section exists but one or more required sections are missing or stubbed |
| TBD | No dedicated fetcher section exists, or the entire section is placeholder |

| Fetcher | Source | Schedule | Auth | Rate Limits | Data Ingested | Spec | Spec Status |
|---------|--------|----------|------|-------------|---------------|------|-------------|
| `sync_nvd_cves` | NVD | Every 6 hours | API key (free, optional) | Without key: 5 req/30s; with key: 50 req/30s | CVE records, CVSS (NVD's own and CNA/ADP assessments), CWE, CPE applicability statements, references | [cve-sync-nvd.md](features/tickets/cve-sync-nvd.md#fetcher-definition) | Complete |
| `sync_mitre_cves` | MITRE cvelistV5 (Git) | Every hour at minute 5 (`5 * * * *`) | None | None (bare clone + fetch) | CVE records, the CNA owner of each record, all ADP data (affected versions, CVSS), CISA-specific (SSVC, KEV, CWE), references; on its first run, the CNA rows of every record owner; on later runs, also the records of the published CVEs with a Ticket that have no `mitre` source status (Record Backfill) | [cve-sync-mitre.md](features/tickets/cve-sync-mitre.md#fetcher-definition) | Complete |
| `sync_mitre_cnas` | CVE Program CNA List | Daily at 07:00 UTC (`0 7 * * *`) | None | Unpublished GitHub limits for unauthenticated requests; one request per run | Organization names, CNA types, and plain-text scopes of the existing CNA rows, matched by short name | [cna.md](features/tickets/cna.md#fetcher-sync_mitre_cnas) | Complete |
| `sync_redhat_cves` | Red Hat Security Data | Daily at 03:00 UTC | None | Undocumented; Sentinel uses 2s delay between requests | CVSS Red Hat, CWE, references, package-name candidates | [cve-sync-redhat.md](features/tickets/cve-sync-redhat.md#fetcher-definition) | Complete |
| `sync_smelt_products` | SMELT | Daily at 01:00 UTC | None | N/A (internal) | Product catalog and repository mappings; dispatches active-ticket Product catalog backfill when Products become newly current | [product-catalog.md](features/packages/product-catalog.md#fetcher-sync_smelt_products) | Complete |
| `sync_smelt_packages` | SMELT | Daily at 00:00 UTC (`0 0 * * *`) | None | N/A (internal); sequential pages | The names of the source packages that SMELT maintains, as one complete snapshot from the maintained sweep | [maintained-package-names.md](features/packages/maintained-package-names.md#fetcher-sync_smelt_packages) | Complete |
| `sync_aimaas_lifecycle` | AIMAAS | Daily at 02:15 UTC | None | N/A (internal) | Product lifecycle dates via paginated list with `all_fields=true`; field-level clearing on null change; lifecycle dates retained on product disappearance | [product-catalog.md](features/packages/product-catalog.md#fetcher-sync_aimaas_lifecycle) | Complete |
| `sync_aimaas_thresholds` | AIMAAS | Daily at 02:45 UTC | None | N/A (internal) | CVSS thresholds per product via in-memory join (product list + threshold list); threshold clearing to NULL on disappearance with eligibility re-evaluation | [product-catalog.md](features/packages/product-catalog.md#fetcher-sync_aimaas_thresholds) | Complete |
| `detect_ibs_track_releases` | IBS | Daily at 02:00 UTC | SSH signature (dedicated IBS account) | N/A (internal) | Reconciles existing active-Ticket IBS tracks from targeted expanded source state; one successfully examined checkpoint per track | [ibs-track-release-detection.md](features/packages/ibs-track-release-detection.md#fetcher-detect_ibs_track_releases) | Complete |
| `detect_ibs_product_releases` | IBS Product repositories and IBS | Daily at 04:00 UTC | None for repository downloads; SSH signature (dedicated IBS account) for the IBS API | N/A (internal) | Records release evidence for occurrences below active-Ticket IBS tracks from bounded, integrity-validated stable security updateinfo advisories and exact source-package entries, then from track releases that reached the Product, the release builds that Product pools ship, and codestream GA projects | [ibs-product-release-detection.md](features/packages/ibs-product-release-detection.md#fetcher-detect_ibs_product_releases) | Complete |
| `evaluate_lifecycle_transitions` | Local (no external source) | Daily at 04:15 UTC | N/A | N/A | Reconciles automatic eligibility and Ticket gate state from derived Product lifecycle and package-tree actionability | [product-lifecycle-transitions.md](features/packages/product-lifecycle-transitions.md#fetcher-evaluate_lifecycle_transitions) | Complete |
| `sync_ibs_requests` | IBS | Daily at 02:30 UTC | SSH signature (dedicated IBS account) | N/A (internal) | Cursorless complete state scan of active-Ticket IBS tracks; reconciles normalized request actions, exact track correlations, provenance, and delivery, with generic package-add/Ticket-convergence catch-up and RabbitMQ request-number acceleration using the same boundary | [ibs-submission-tracking.md](features/packages/ibs-submission-tracking.md#fetcher-sync_ibs_requests) | Complete |
| `detect_git_track_releases` | git.suse.de (Gitea API at `src.suse.de`); SMELT for codestream locations | Daily at 03:30 UTC (`30 3 * * *`) | Access token (`SUSE_GIT_TOKEN`); SMELT is anonymous | None documented (internal) | Pull requests that carry the fix, delivery status, and `FIXED` of the Git tracks of active Tickets, from package changelogs and pull requests, with generic package-add and Ticket-convergence catch-up and RabbitMQ pull request acceleration using the same reconciliation | [git-track-release-detection.md](features/packages/git-track-release-detection.md#fetcher-detect_git_track_releases) | Complete |
| `detect_git_product_releases` | IBS Product repositories | Daily at 04:30 UTC (`30 4 * * *`) | None | None documented (internal) | Records release evidence for occurrences below active-Ticket Git tracks from bounded, integrity-validated stable security updateinfo advisories and exact source-package entries, then from the builds of the package or of its flavors that the Product's repositories ship and that an advisory of the Products of the track, or of a track that covers it, published no earlier than the first advisory of the fix, then from the changelogs, in their ranged and digest-verified package headers, of the builds that the first `SUSE:Products:` repository of the Product to ship any of them ships when every one names the CVE, with Ticket-convergence catch-up | [git-product-release-detection.md](features/packages/git-product-release-detection.md#fetcher-detect_git_product_releases) | Complete |
| `sync_cisa_kev` | CISA KEV | 4x daily (`0 4,10,18,22 * * *`) | None | None (single JSON file) | KEV date_added, reference_url, CWE classifications | [cve-sync-kev.md](features/tickets/cve-sync-kev.md#fetcher-definition) | Complete |
| `sync_epss_scores` | FIRST.org EPSS | Daily at 14:00 UTC | None | 1000 req/min (public) | EPSS score + percentile per CVE | [cve-sync-epss.md](features/tickets/cve-sync-epss.md#fetcher-definition) | Complete |
| `sync_ghsa_advisories` | GitHub Advisory DB | Every 3 hours (`0 */3 * * *`) | GitHub token (free) | 5,000 req/hour with token | CVSS GitHub (v3.x + v4.0, `provider_name = "GitHub"`), GHSA-ID (as CVEExternalIdentifier), CWE, affected versions (multi-ecosystem, `source_container = "ghsa"`), package-name candidates, references | [cve-sync-ghsa.md](features/tickets/cve-sync-ghsa.md#fetcher-definition) | Complete |
| `sync_kernel_cves` | Linux Kernel CNA | Every hour (`0 * * * *`) | None | None (bare clone + fetch) | The Linux kernel CNA as owner of each record, CVSS kernel (`provider_name = "Linux"`), fix/introduce commits (as CVEAffectedVersion with version_type=git), affected kernel versions (semver), programFiles, references. Sets `resolved_packages = ["kernel-source"]` as a package-name candidate. `source_container = "cna"` | [cve-sync-kernel.md](features/tickets/cve-sync-kernel.md#fetcher-definition) | Complete |
| `sync_osv_advisories` | OSV (osv.dev) | Daily at 05:00 UTC (`0 5 * * *`) | None | None (no rate limits) | GIT fix/introduce commits (CVEAffectedVersion), ecosystem affected versions (CVEAffectedVersion with ecosystem), references (TicketReference), external identifiers (GHSA/PYSEC/RUSTSEC), package-name candidates. `source_container = "osv"` | [cve-sync-osv.md](features/tickets/cve-sync-osv.md#fetcher-definition) | Complete |
| `sync_bugzilla_bugs` | SUSE Bugzilla | Every hour (`0 * * * *`) | None (anonymous) | Undocumented; Sentinel sends one request per page of 1000 bugs with a 1s delay | Link to the public bug that carries the CVE ID as alias (TicketReference, title from the bug summary) for existing CVEs whose bug changed since 12 hours before the last successful run | [cve-sync-bugzilla.md](features/tickets/cve-sync-bugzilla.md#fetcher-definition) | Complete |
| `evaluate_failed_cve_sources` | Local (no external source) | Daily at 06:00 UTC (`0 6 * * *`) | N/A | N/A | Dispatches retry for CVESource failure records with active tickets (within 30-day window) | [cve-source-failure-retry.md](features/platform/cve-source-failure-retry.md#fetcher-evaluate_failed_cve_sources) | Complete |
| `sync_slack_avatars` | Slack Web API | Daily at 06:30 UTC (`30 6 * * *`) | Slack bot token (`SLACK_BOT_TOKEN`); without it, the run clears every stored URL | Tier 3 (at least 50 req/min); Sentinel uses a 1.2s delay between requests | Picture URL of each active user who is not a bot account, looked up by email (`users.lookupByEmail`); pictures uploaded to Slack only | [user-avatars.md](features/identity/user-avatars.md#fetcher-sync_slack_avatars) | Complete |

Note: `IBSEventConsumer` provides IBS RabbitMQ acceleration for IBS track
release reconciliation, IBS request/submission reconciliation, and, from the
pull request events of `src.suse.de`, Git track release reconciliation. It is a
continuous service, not a `BaseFetcher` subclass. See
`docs/features/integrations/ibs-rabbitmq-integration.md`.

Note: the test-only system fetcher under `backend/tests/support/` is
intentionally excluded from this registry — see
`docs/features/platform/fetcher-infrastructure.md` (Registry
Maintenance).

### CVE Enrichment Data Structures

The following tables store CVE enrichment data from multiple sources.
All are linked to the `CVE` table via a `cve_id` foreign key. Full
schema details are in `docs/data-model.md`.

| Table | Summary | Populated By |
|-------|---------|--------------|
| `CVEAffectedVersion` | Affected product/version data from CVE JSON 5.x `affected[]` arrays. Also stores kernel fix/introduce commits (`version_type = "git"`). Supplied replacement entries may contribute CPE, vendor/product, or package-name values to the pure post-ingest candidate handoff; persistence does not resolve packages | `sync_mitre_cves`, `sync_ghsa_advisories`, `sync_kernel_cves`, `sync_osv_advisories` |
| `CVECWE` | CWE identifiers with multi-provider tracking | `sync_nvd_cves`, `sync_mitre_cves`, `sync_redhat_cves`, `sync_ghsa_advisories`, `sync_cisa_kev` |
| `CVESSVCAssessment` | CISA SSVC decision points (1:1 with CVE) | `sync_mitre_cves` (ADP block) |
| `CVEKEVEntry` | CISA KEV catalog data (1:1 with CVE) | `sync_cisa_kev`, `sync_mitre_cves` (ADP block) |
| `CVEEPSSScore` | FIRST EPSS score snapshot (1:1 with CVE, overwritten daily) | `sync_epss_scores` |
| `CVEExternalIdentifier` | External vulnerability identifiers (e.g., GHSA-ID, PYSEC-ID, RUSTSEC-ID) | `sync_ghsa_advisories`, `sync_osv_advisories` |
