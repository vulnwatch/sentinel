# IBS Product Release Detection

## Purpose

Detect when a security fix for an existing Ticket package occurrence has
reached an IBS Product. The detector records which evidence established the
release in `TicketPackageProduct.release_evidence` and, when the evidence has a
time, that UTC time in `TicketPackageProduct.released_at`. It accepts four
kinds of evidence ([Release Evidence](#release-evidence)): a validated stable
security advisory, a release of the package's IBS track that reached the
Product, a build of the track that the Product's own GA ships, and the track's
GA project.

This is Product-level factual reconciliation. It does not discover CVEs,
Tickets, packages, tracks, or Products, and it does not infer affectedness or
eligibility. It reads IBS evidence itself and never consumes track affectedness
or `delivery_status`. Track-level source reconciliation is defined in
`ibs-track-release-detection.md`.

## Scope

The reconciliation unit is one existing `TicketPackageProduct` occurrence. An
occurrence is selected when all of the following are true:

- `release_evidence IS NULL`;
- its parent `TicketPackageTrack.workflow_type` is `ibs`;
- its parent Ticket is active (`New`, `Analysis`, or `Analyzed`); and
- the Ticket has a CVE.

VA exclusion, Product lifecycle, EOL, eligibility, track affectedness, and
delivery status do not narrow this factual-observation scope. A catalog Product
below both IBS and Git tracks produces distinct occurrences; only the occurrence
below the IBS track is eligible. Tickets without a CVE cannot be matched and are
not selected.

Completion is per occurrence, not per Product, repository, package name, or
Ticket. A match for one occurrence never suppresses processing of another
unreleased occurrence, including a sibling package below the same Product.

## Release Evidence

The detector records exactly one kind of evidence for an occurrence:

| Evidence | `release_evidence` | `released_at` | Defined in |
|---|---|---|---|
| A validated stable security advisory in a repository of the Product names the Ticket CVE and the package; for a [multi-track occurrence](#advisory-attribution), also a source RPM of the package that the track's codestream released | `advisory` | Earliest matching advisory issued time | [Source Authority](#source-authority) to [Advisory Attribution](#advisory-attribution) |
| A release of the track whose source contains the Ticket CVE reached a repository of the Product, and the Product's last build from the track still carries the CVE | `track_release` | Acceptance time of the first release of the Product's latest unbroken run of such builds | [Track Release Evidence](#track-release-evidence) |
| A pool repository of the Product ships the build of a release of the track that carries the Ticket CVE, no release delivered that build to the Product's repositories, and every later build that the Product received from the track still carries it | `product_ga` | `NULL` | [Product GA Evidence](#product-ga-evidence) |
| The track's GA project contains the Ticket CVE, the Product received no build of the package from the track without it, and the Product has no pool build of the track ([Pool Builds](#pool-builds)) | `codestream_ga` | `NULL` | [Codestream GA Evidence](#codestream-ga-evidence) |

The advisory evidence is evaluated first. An occurrence reaches the IBS
evidence only after its advisory evidence completed without a match: every
current and historical repository produced a complete outcome. An occurrence
whose advisory evaluation is incomplete fails for the invocation and receives
no evaluation of its track and GA evidence, because a later IBS result could
record a later time than an advisory that the incomplete repository holds. An
advisory match takes precedence and keeps its issued time even when a track
release delivered the fix earlier. The advisory evidence of a multi-track
occurrence that has a candidate advisory completes only with its [Advisory
Attribution](#advisory-attribution), which needs IBS; every other occurrence
completes it without an IBS request. The track release, Product GA, and
codestream GA evidence share one decision ([Track Release
Decision](#track-release-decision)), which records `product_ga` or
`codestream_ga` rather than `track_release` when the Product has carried the
fix since its GA build.

`release_evidence IS NULL` means only that no evidence has been established.
It never proves that the Product lacks the fix: the Product may have received
it in a way that none of the four kinds observes
([Accepted Limitations](#accepted-limitations)).

## Source Authority

The advisory evidence uses the `ProductRepository` associations retained by
the Product catalog and the RPM `repomd.xml` and `updateinfo.xml.gz` resources
they identify; [Advisory Attribution](#advisory-attribution) also uses the
authenticated IBS API. The track and GA evidence use the authenticated IBS API
operations of [Track Release Evidence](#track-release-evidence) and the same
`ProductRepository` associations; the Product GA evidence also uses the RPM
`repomd.xml` and `primary.xml.gz` resources of the Product's pool repositories
([Product GA Evidence](#product-ga-evidence)). The detector does not query the
SMELT maintained-package endpoint during release detection. That endpoint
describes current package topology and could exclude a historical repository
that still contains the authoritative advisory.

An advisory release candidate is authoritative only when all of these
conditions hold:

1. the repository and metadata snapshot pass every path, HTTP, integrity,
   resource, gzip, and XML validation in this specification;
2. the advisory has exact, case-sensitive `type="security"` and
   `status="stable"` values;
3. it has a valid advisory ID and issued time;
4. it contains a structurally valid `reference` with exact
   `type="cve"` and an `id` equal to the existing Ticket CVE;
5. it has a non-empty package collection;
6. it contains an exact validated source-package entry matching the occurrence's
   `TicketPackage.package_name`; and
7. for a multi-track occurrence, it is attributed to the codestream of the
   occurrence's track ([Advisory Attribution](#advisory-attribution)).

The presence of a CVE reference alone is insufficient. Recommended, optional,
feature, and other non-security advisories do not establish release. Retracted
or otherwise non-stable advisories do not establish a new release.

## Download Origin and Repository Paths

### `IBS_DOWNLOAD_BASE_URL`

`IBS_DOWNLOAD_BASE_URL` is the configurable Product-repository front door. Its
default is `https://download.suse.de/ibs`. At application startup, Sentinel
parses and validates the value and refuses to start with an error naming the
setting unless all of the following hold:

- it is an absolute HTTPS URL with a non-empty hostname;
- it contains no user information, query, or fragment;
- its path is absolute, contains no empty, `.` or `..` segment, percent-encoded
  value, backslash, or control character, and may have at most one trailing
  slash; and
- every path segment is non-empty after removing that optional trailing slash.

A non-default port is permitted for an explicitly configured deployment. The
validated base is canonicalized by removing its trailing slash, if present.
Repository requests use the combined TLS trust store from `networking.md`.

Product-repository downloads are anonymous. The detector never sends
`IBS_USERNAME`, `IBS_SSH_PRIVATE_KEY`, a signature derived from it, an IBS API
session cookie, an `Authorization` header, or another credential to the
configured base or to a redirect target. Advisory Attribution and the track
and GA evidence use a separate `IBSClient` instance, which authenticates only
to the `IBS_API_URL` origin (`../integrations/ibs-integration.md`, Origins and
Authentication); the download client and the IBS API client share no
credential, cookie, or connection.

### Repository qualification and URL construction

The detector derives a repository root from an exact retained `repo_name` only
when all of the following hold:

- the name starts with `SUSE:Updates:`;
- every colon-separated segment is non-empty, is neither `.` nor `..`, and
  matches `[A-Za-z0-9._+-]+`;
- the terminal segment is not `debug` or `src`; and
- no segment identifies a Debian or Ubuntu target: exact `Debian` or `Ubuntu`,
  or a segment beginning with `Debian-` or `Ubuntu-`.

This exclusion is target-specific. A mixed family such as
`MultiLinuxManagerTools` is not excluded wholesale when its target is an RPM
SLE family. `SUSE:Products:*`, terminal debug/source companions, and known
Debian/Ubuntu targets are not candidates. An excluded or invalid repository
name is not requested. A `SUSE:Products:*` name is instead a candidate pool
repository of the Product GA evidence ([Pool Repositories](#pool-repositories)).

For a qualified name, replace each colon separator with `/`, append the result
and `/update` to the validated base, and append
`/repodata/repomd.xml` for the metadata request. Construction is from validated
segments; it never interpolates a raw URL, absolute path, query, or fragment.

### Artifact location

The `repomd.xml` updateinfo `location/@href` must be a relative path with these
properties:

- it begins with `repodata/` and contains at least one following segment;
- every segment is non-empty, is neither `.` nor `..`, and matches
  `[A-Za-z0-9._+-]+`;
- it contains no scheme, authority, leading slash, backslash, percent escape,
  query, fragment, control character, or duplicate separator; and
- resolving it against the repository root remains below that exact root.

Absolute URLs and normalized alternatives are rejected rather than repaired.

## Repository Traversal

For the advisory evidence of each occurrence, traverse eligible repositories
in two tiers:

1. associations whose `catalog_last_seen_at` belongs to the latest complete
   Product catalog snapshot; then
2. retained historical associations, only if the occurrence remains unresolved
   after every current association completes without a match.

SMELT repository-array order is not authoritative. Within each tier, order
candidates deterministically:

1. names without a recognized terminal architecture, in lexical repository-name
   order;
2. terminal `x86_64` repositories, in lexical repository-name order; then
3. other recognized terminal architectures in lexical architecture order,
   using repository name as the final tiebreaker.

Recognized architecture segments are `aarch64`, `i586`, `i686`, `ia64`,
`ppc64`, `ppc64le`, `s390x`, and `x86_64`. A name without one of these suffixes
is tried first as a traffic optimization; Sentinel does not claim that it is
multi-architecture merely because it lacks a recognized suffix.

One valid repository match is sufficient because release is tracked at
Product/package-occurrence grain, not per architecture. Stop traversal only for
that occurrence. In the first repository that matches it, inspect every valid
authoritative advisory before selecting the timestamp.

Repository outcomes affect traversal as follows:

| Outcome | Occurrence behavior |
|---|---|
| HTTP 404 for `repomd.xml` | Repository is a successful non-match; continue |
| Valid `repomd.xml` with no updateinfo entry | Repository is a successful non-match; continue |
| Valid updateinfo snapshot with no matching authoritative advisory | Continue |
| Valid match | Complete this occurrence with advisory evidence and stop its traversal |
| Transport failure, timeout, 403, other non-success response, unsafe redirect/path, malformed metadata, integrity failure, resource-limit failure, gzip failure, or XML failure | Mark the occurrence incomplete; do not treat a lower-priority repository as definitive, and do not evaluate its IBS evidence |

When every current and historical repository completes without a match, the
advisory evidence of the occurrence is a complete no-match and the occurrence
continues with [Track Release Evidence](#track-release-evidence).

For a [multi-track occurrence](#advisory-attribution), an advisory that names
the Ticket CVE and the package is only a **candidate advisory** until it is
attributed. A repository that holds candidate advisories therefore does not
stop the traversal: the candidates of every repository are collected, in
traversal order, up to the end of the traversal or the first incomplete
repository. An occurrence without a candidate has the outcome that the table
gives it. The outcome of one with candidates follows from
[Advisory Attribution](#advisory-attribution).

An absent repository or updateinfo entry is not interpreted as Product
lifecycle, deprecation, or access-policy evidence.

An incomplete repository stops traversal for that occurrence in the current
invocation; neither later repositories in the same tier nor the historical tier
may produce a mutation. A persistently failing higher-priority repository can
therefore defer the occurrence indefinitely until that repository produces a
complete outcome. This conservative availability trade-off is accepted because
recorded release evidence is irreversible. It is observable through occurrence
failures and `FetcherRun` history; there is no timeout-based downgrade,
operator override, or persisted failure counter.

## HTTP and Redirect Contract

Requests use `Accept-Encoding: identity` so HTTP content coding cannot hide the
bounded repository representation. A response that nevertheless declares a
content coding, as `networking.md` (HTTP Response Compression) defines one,
fails the repository as a content-type failure before its body is read. A
`repomd.xml` response must have base media
type `application/xml` or `text/xml`. An updateinfo or pool primary artifact
must have base media type `application/gzip` or `application/x-gzip` and gzip
magic bytes. Media-type parameters are permitted and ignored after syntactic
validation, which takes time linear in the header length. A compatible media
type never substitutes for structural, checksum, or size validation.

The shared no-redirect default remains in force. The detector may manually
accept at most one redirect for the updateinfo artifact, or for the primary
artifact of a pool repository, only when all of these conditions hold:

- the original request was constructed from the validated configured HTTPS
  base;
- the response has exact status 302 with a valid absolute `Location`;
- the target scheme is HTTPS and the exact hostname is `dist.suse.de`;
- the target has no explicit port;
- the target has no user information, query, or fragment;
- the complete target path is byte-for-byte identical to the expected source
  request path; and
- the target path independently passes the path-safety rules above.

Any redirect of `repomd.xml`, any other 3xx status or target, a second
redirect, an HTTP downgrade, a port or path change, a malformed location, or
path traversal fails the repository. Generic automatic redirect following is
not compliant with this contract. No credential is sent or forwarded on either
request.

## Repomd Contract

`repomd.xml` must be a complete XML document with root local name `repomd` in
the exact namespace `http://linux.duke.edu/metadata/repo`. Sentinel consumes
only `data` children in that namespace whose exact `type` is `updateinfo`.

- Zero updateinfo entries is a valid repository non-match.
- Exactly one entry supplies the artifact.
- More than one updateinfo entry is ambiguous and fails the repository.

The selected entry must contain exactly one each of `location`, `checksum`,
`open-checksum`, `size`, `open-size`, and `timestamp` in the repomd namespace.
The checksum elements each require one supported `type` and a lowercase or
uppercase hexadecimal value of the exact algorithm length. Size and timestamp
values are canonical unsigned decimal integers with no sign, fraction, or
whitespace. Sizes must satisfy the resource limits below, and the location must
satisfy the artifact-location contract. Missing, duplicate, empty, malformed,
unknown, or conflicting consumed fields fail the repository. Unknown
non-consumed elements or attributes do not change the result.

### Checksums

The accepted checksum names are:

| Repomd name | Algorithm | Use |
|---|---|---|
| `sha256` | SHA-256 | Normal current repositories |
| `sha` | SHA-1 | Verified reachable legacy repositories only |

MD5, missing or unknown algorithm names, malformed hexadecimal values, and
conflicting duplicates are rejected. Both compressed and open checksums are
required and must match the complete actual compressed and decompressed bytes.
SHA-1 here is a transfer/snapshot consistency check under authenticated TLS; it
is not treated as collision-resistant artifact authenticity.

## Resource and XML Safety

The following limits are fixed engineering constants, not environment variables
or fetcher settings:

| Resource | Limit |
|---|---:|
| `repomd.xml` transfer | 64 KiB |
| `repomd.xml` XML depth | 16 |
| `repomd.xml` total elements | 10,000 |
| Compressed updateinfo | 32 MiB |
| Open updateinfo | 256 MiB |
| Compression ratio | 100:1 |
| Updateinfo XML depth | 32 |
| Updateinfo total elements | 1,000,000 |
| Updateinfo `update` elements | 50,000 |
| Updateinfo `package` elements | 500,000 |
| Compressed pool primary | 32 MiB |
| Open pool primary | 256 MiB |
| Pool primary XML depth | 16 |
| Pool primary total elements | 2,000,000 |
| Pool primary `package` elements | 100,000 |

For either response, one non-negative decimal `Content-Length` is accepted when
present. Duplicate, signed, non-decimal, or conflicting values fail the
repository. Reject before body consumption if the value exceeds the applicable
transfer limit or, for updateinfo, disagrees with the repomd compressed size.
When it is absent, stream the body and abort on the first byte over the limit.
After reading, actual bytes must equal `Content-Length` when present. The
updateinfo compressed and open byte counts must also equal the respective
repomd declarations.

Before decompression, reject a declared open size over 256 MiB, a compressed
size over 32 MiB, or a declared open-to-compressed ratio over 100:1. Enforce the
same absolute and ratio limits incrementally while decompressing. A zero-byte
compressed artifact is invalid.

The updateinfo representation must contain exactly one complete gzip member
with a valid header, trailer, CRC, and ISIZE. Decompression must reach end of
stream and consume all compressed bytes. Concatenated members and any trailing
data, including zero padding, fail the repository. Truncation or an interrupted
stream never yields candidates.

Both XML documents are parsed incrementally. DTDs and entity declarations are
rejected; only predefined XML character entities are accepted. No external
entity, schema, XInclude, XSLT, file, or network resolver is installed. Depth
and element counts are enforced while parsing, and the parser must finalize the
complete document. An overflow, malformed document, unsupported construct, or
partial parse is a repository data failure, never a successful non-match.

The pool primary limits apply to the primary artifact of a pool repository
([Pool Examination](#pool-examination)), with the same 100:1 compression
ratio. They exceed the largest gzip primary measured on 2026-12-16 (External
Contract Verification Status) about tenfold in size and fivefold in elements.

## Snapshot Consistency

One repository examination uses this bounded consistency protocol:

1. Fetch and validate `repomd.xml` as R1.
2. Fetch, decompress, checksum, and completely parse the exact updateinfo
   artifact declared by R1.
3. Fetch and validate `repomd.xml` again as R2 before applying any mutation.
4. Accept candidates only when R1 and R2 have the same updateinfo identity
   tuple: location, compressed checksum name/value, open checksum name/value,
   compressed size, open size, and timestamp.
5. If the tuple changed or disappeared, discard all candidates and restart the
   repository once using R2 as the new first metadata snapshot.
6. If the tuple changes or disappears again, mark the repository incomplete for
   this invocation.

Changes to unrelated repodata entries do not invalidate the updateinfo
snapshot. A consistency restart is the only permitted second artifact
download for that repository in one invocation.

## Updateinfo and Advisory Validation

The decompressed document must have root local name `updates` and no namespace.
An `update` element is an advisory. Sentinel permits unknown non-consumed
elements and attributes but applies the following contract to every advisory
considered for a mutation:

- `status` and `type` attributes are required non-empty strings;
- exactly one non-empty `id` child is required. The ID must be 1-255 ASCII
  characters, start with an alphanumeric character, contain only
  alphanumerics, `.`, `_`, `:`, `+`, or `-`, and contain no whitespace or
  control character;
- exactly one `issued` child with one non-empty `date` attribute is required;
- exactly one `references` child and one `pkglist` child are required;
- `references` must contain at least one `reference`, and every `reference`
  requires non-empty `type` and `id` attributes;
- `pkglist` must contain at least one `collection`, and the combined collection
  must contain at least one `package`; and
- source entries follow the exact contract below.

A malformed advisory is ignored as a whole without invalidating structurally
valid sibling advisories. A malformed XML document or a document-level resource
violation still fails the complete repository.

Exact duplicate references and package entries collapse before matching. An
advisory ID repeated with identical consumed content collapses to one advisory.
If variants with one ID disagree in any consumed status, type, issued,
reference, or package content, every variant under that ID is invalid. Duplicate
evidence never multiplies mutations or metrics.

### Issued time

`issued/@date` is canonical unsigned decimal Unix seconds: ASCII digits only,
with no sign, fraction, whitespace, timezone text, or fixed digit-count
assumption. It must be non-negative, representable as a UTC datetime, and no
later than the updateinfo `timestamp` from the accepted repomd snapshot.
Malformed or out-of-range issued time invalidates that advisory only.

For one occurrence in the first successfully matching repository, select the
earliest issued time among all matching authoritative advisories; for a
multi-track occurrence, only an attributed advisory matches. If more than one
advisory has that time, use the lexically smallest advisory ID as the audit
context. The selected value is deterministic within the accepted repository
snapshot. It is not claimed to be the globally earliest publication across
repositories not scanned after the occurrence matched.

## Exact Source-Package Match

Only advisory `package` entries whose exact `arch` is `src` or `nosrc` can
establish source-package identity. Binary entries are not joined through
`primary.xml` and do not participate in matching.

Each source entry requires non-empty `name`, `epoch`, `version`, `release`,
`arch`, and `src` attributes. `epoch` must be canonical unsigned decimal. The
other identity values must be ASCII, contain no whitespace or control
characters, and contain no `/`, `\\`, `%`, `?`, or `#`. `name` must also match
`[A-Za-z0-9][A-Za-z0-9._+-]{0,254}` so it fits the persisted package identity.

After those checks, the exact `src` value must be:

```text
src/{name}-{version}-{release}.src.rpm
```

for `arch="src"`, or:

```text
nosrc/{name}-{version}-{release}.nosrc.rpm
```

for `arch="nosrc"`. No leading slash, extra segment, encoding, normalized
alternative, or filename parsing fallback is accepted. Cross-validating the
separate attributes with the conventional path avoids ambiguous parsing when
names, versions, or releases contain hyphens.

After validation, `package/@name` is the source package identity. Compare it by
exact, case-sensitive equality with the occurrence's
`TicketPackage.package_name`. Missing, malformed, path-unsafe, unsupported, or
ambiguous source metadata invalidates that advisory and produces no mutation.

One advisory may match multiple represented source-package occurrences, and
each is evaluated independently. Several source entries of one source name are
one source-name match; [Advisory Attribution](#advisory-attribution) compares
the file name of each of them. Title matching, binary-prefix matching,
longest-name selection, and `primary.xml` fallback are not used. The contract
intentionally prefers a visible, retryable false negative over an irreversible
false-positive release mutation.

## Advisory Attribution

A Product can ship two versions of one source package at the same time, each
built from its own IBS codestream and each delivering different RPMs. Its
repositories then hold separate advisories for the two versions, which can
name the same CVE at different times, or only one of which names it. The
source package name does not tell them apart; the source RPM does, because the
codestream that built it released it.

An occurrence is a **multi-track occurrence** when its `TicketPackage` has
another track with `workflow_type = ibs` that has an occurrence of the same
Product. Every such sibling counts, whatever its exclusion, affectedness,
delivery status, Product lifecycle, or release evidence. A sibling below a Git
track does not count.

Only the candidate advisories of a multi-track occurrence ([Repository
Traversal](#repository-traversal)) are attributed. The name match decides
every other occurrence without an IBS request: with one track there is one
version to release, and an advisory of an earlier codestream is still the fix
that the Product received (Accepted Limitations, Moved package).

Each source entry of an advisory whose `name` is the package has a **source RPM
file name**: its validated `src` value without the `src/` or `nosrc/` prefix. A
candidate advisory is **attributed** to the codestream `C` of the occurrence's
track when at least one of these file names is, by exact, case-sensitive
equality, one of the source RPMs of the release revisions of the package in `C`
([Release Revisions](#release-revisions)). File names are compared whole; the
version and release are never parsed or compared separately, and the codestream
is never inferred from a release number. An advisory that names source RPMs of
both codestreams is attributed to both.

1. The attribution belongs to the IBS evaluation of the occurrence's track
   source, at the place that [Track Source](#track-source), steps 3 and 4,
   gives it: before the test for the Ticket CVE in the current source, because
   an attributed advisory is evidence even when that source does not reference
   the CVE.
2. In the first repository, in traversal order, that holds an attributed
   candidate advisory, the occurrence records `advisory` evidence from the
   attributed ones under [Issued time](#issued-time). An incomplete repository
   later in the traversal order does not matter.
3. When no candidate is attributed and an incomplete repository stopped the
   traversal, the occurrence fails with the reason category of that repository,
   without an evaluation of its track and GA evidence.
4. When no candidate is attributed and the traversal was complete, the advisory
   evidence is a complete no-match, and the occurrence continues with
   [Track Source](#track-source) like any other.

An incomplete IBS result that the attribution requires fails the occurrence
for this invocation with the reason category of that result, also when an
incomplete repository stopped its traversal. The package name alone never
replaces it, because recorded evidence is irreversible.

## Track Release Evidence

A release of an IBS codestream package publishes the update of its incident to
the repositories that the release request names, and each release contains
every earlier fix of the package. A Product whose repositories received a build
that carries the Ticket CVE therefore holds the fix even when no advisory in
those repositories names the CVE: an advisory names only the CVEs of its own
incident, and a release can skip a Product, which then receives the fix with a
later release.

### Applicability

The track and GA evidence apply only to an occurrence whose advisory evidence
completed without a match (Release Evidence). The detector groups these
occurrences, and the multi-track occurrences whose candidate advisories are to
be attributed ([Advisory Attribution](#advisory-attribution)), by **track
source**: the IBS project of the parent `TicketPackageTrack.reference` (the
codestream, `C` below) and the parent `TicketPackage.package_name` (the
logical package, `L`). Occurrences of several Tickets and Products can share
one track source and its IBS evidence; each keeps its own Ticket CVE (`X`),
Product, and outcome.

The **Product repositories** of an occurrence are the qualified names
(Repository qualification and URL construction) of every current and retained
historical `ProductRepository` association of its Product. Tiering does not
apply: a release that reached any of them reached the Product. A Product
without a qualified repository has no Product repository, so no release
reaches it.

A CVE is **present** in a source state when the issue set of the expanded
source diff from the empty tree (`orev=0`) to that state contains an issue with
`tracker="cve"`, `state` `added` or `changed`, and canonical `label` equal to
`X`, under the issue rules of `ibs-track-release-detection.md` (Authoritative
IBS Evidence). With `orev=0`, every reference of the state is `added`.

### IBS Operations

Advisory Attribution and the track and GA evidence use these read-only
`IBSClient` operations (`../integrations/ibs-integration.md`, Key API
Operations), each authenticated to `IBS_API_URL`:

| Operation | Purpose | Reused within one invocation per |
|---|---|---|
| Project Source Info of `C` | Current expanded `srcmd5` of `L`, and whether `L` is a package of `C` or inherited through its project link | `C`; one request may name every `L` of the invocation |
| Source Diff with Issue Extraction, from `orev=0` | The CVEs present in one source state | Project, package, and source checksum |
| Package Source History of `L` in `C` | Every revision of `L` in `C`, with its checksum and request number | Track source |
| Release Request Collection Search | The accepted release requests of `L` into `C`, with their actions | Track source |
| Request Point Detail | A request of the history that the collection does not contain | Request number |
| Project Metadata | The GA project of a codestream, and whether a project is locked | Project |
| Project Source Info of the GA project | Whether `L` is a self-contained package of the GA project | GA project |
| Build Result Source Packages of the release packages of `L` in `C` | The source RPMs of every release revision, for [Product GA Evidence](#product-ga-evidence) and [Advisory Attribution](#advisory-attribution) | Track source |

The implementation may partition the source-info request of a codestream into
several requests, because IBS rejects an overlong request URL with HTTP 414
(`../integrations/ibs-integration.md`, Product-Release Contract Verification
Status). Each `L` is still requested once per invocation, and partitioning does
not change per-package validation or outcomes; a failed request fails only the
track sources whose packages it names. For the same reason, one build-result
request names at most 100 distinct release packages, and a track source with
more release packages uses several requests. IBS answers HTTP 404 for the
complete request when it no longer knows one of the release packages that the
request names, so a request that names several release packages and answers
HTTP 404 is repeated once for each of its release packages alone, each a
separate request under [Request Delay](#request-delay). A release package
whose single-package request answers HTTP 404 is one that IBS no longer knows
([Release Revisions](#release-revisions)); that request is not repeated. Every
other failed request, including a single-package request that fails otherwise
than with HTTP 404, makes the source RPMs of the complete track source
incomplete.

### Track Source

1. When `C` does not start with `SUSE:`, every occurrence of the track source
   fails with the bounded reason category `outside_suse_namespace`, and when
   `C` or `L` is not an IBS name (`../integrations/ibs-integration.md`,
   Request Point Detail), with `invalid_identity`, before any IBS request, as
   in submission tracking (`ibs-submission-tracking.md`, Required Roots and
   Structured Logs).
2. Read the source info of `L` in `C`. A failed package result fails every
   occurrence of the track source.
3. When the valid result has an origin project, `L` is not a package of `C`:
   `C` inherits it through its project link and has made no release of it, so
   no candidate advisory is attributed ([Advisory
   Attribution](#advisory-attribution), steps 3 and 4). For the occurrences
   that continue: if the origin project is the GA project of `C` (Codestream
   GA Evidence), each occurrence is decided by Codestream GA Evidence alone;
   otherwise each completes without evidence.
4. Otherwise `L` is a package of `C`. When an occurrence has candidate
   advisories, read the complete source history of `L` in `C`, the release
   request collection, and the source RPMs of every release revision, and apply
   [Advisory Attribution](#advisory-attribution). Of the occurrences that
   continue, one whose `X` is not present in the current expanded `srcmd5` of
   `L` completes without evidence: the track does not contain the fix now.
5. For every other occurrence, read the complete source history of `L` in `C`
   and the release request collection of the track source, determine the
   pool builds of each occurrence whose Product has a pool repository
   ([Product GA Evidence](#product-ga-evidence)), and apply the Track Release
   Decision.

### Release Revisions

A history revision of `L` in `C` is a **release revision** when its request is
`accepted` and has a `maintenance_release` action that is **matching** for the
logical package `L` and the codestream `C` under `ibs-submission-tracking.md`
(Package and Codestream Identity): its source project is exactly
`SUSE:Maintenance:{n}` and its target is exactly `{L}.{n}` in `C`. The detail
of the request comes from the complete collection; a revision whose request
number the collection does not contain is point-fetched
(`../integrations/ibs-integration.md`, Request Point Detail), because a
missing entry does not prove that no release exists. A revision is not a
release revision when it has no request number, when the complete detail of
its request is `declined`, `revoked`, `superseded`, or `deleted`, or when it is
`accepted` without a matching action: it delivered no build, as a commit left
by a failed acceptance and the revision that reverts it show
(`../integrations/ibs-integration.md`, Package Source History). A request in
`new` or `review` is an acceptance in progress: IBS writes the codestream
revision before the request becomes `accepted`, so the evaluation is
incomplete and a later run decides. A request with an **unresolved** action
for `L` in `C` under the same section, or whose point detail is incomplete,
also makes the evaluation incomplete. Classifying `J` needs every revision
that carries a request number, and attributing an advisory every release
package, so such an incomplete result fails every occurrence of the track
source that reaches the Track Release Decision or has candidate advisories.
Several revisions can carry one request number; each is a release revision of
that request.

The **reach** of a release revision is the set of target projects of every
`maintenance_release` action of its request. A release publishes its update to
each of them, and a target repository of a Product that ships `L` from `C`, as
package resolution placed it, receives the build of `L` that `C` received. One
request can also release other packages or other codestreams with the same
targets (Accepted Limitations). A target project is compared with the Product
repositories by exact, case-sensitive equality. The **acceptance time** of a
release revision is the current-state time of its accepted request
(`state/@when`), the time at which IBS executed the release; an accepted
request never changes state again.

The **release package** of a release revision is the target package `{L}.{n}`
of its matching action, the package whose build the release published. Its
**source RPMs** are the source RPM file names that the build results of the
release package and of its multibuild flavors list in the `standard`
repository of `C` (`../integrations/ibs-integration.md`, Build Result Source
Packages): one file per build, named with the build's version and release, for
example `fictional-package-1.2.3-150400.3.7.1.src.rpm`. Revisions that carry
one request number share its release package. A release package that IBS no
longer knows, or whose build results list no source RPM, has no source RPMs,
so no pool or advisory can be matched with its build. A source RPM file name
that the build results list for two release packages is a source RPM of
neither. Only [Product GA Evidence](#product-ga-evidence) and
[Advisory Attribution](#advisory-attribution) read the source RPMs.

### Track Release Decision

For one occurrence, let `J` be the release revisions whose reach contains one
of its Product repositories: the builds of `L` from `C` that the Product
received through its repositories. Let `G` be its pool builds
([Product GA Evidence](#product-ga-evidence)): the release revisions whose
build a pool repository of the Product ships. Let `B` be the union of `J` and
`G` in ascending revision order: the builds of `L` from `C` that the Product
has held.

1. If `B` is empty, the occurrence records `codestream_ga` when Codestream GA
   Evidence holds and otherwise completes without evidence.
2. Otherwise let `m` be the last revision of `B`, the latest build that the
   Product has held. If `X` is not present in `m`, the occurrence completes
   without evidence.
3. Otherwise let `k` be the earliest revision of `B` such that `X` is present
   in `k` and in every later revision of `B`: the start of the Product's latest
   unbroken run of builds that carry the fix.
   - When `k` is a revision of `G` and not of `J`, the occurrence records
     `product_ga`, with the request number of `k` as audit context: the
     Product has carried the fix since its GA, which shipped the build of `k`,
     and no release delivered that build to its repositories.
   - When `G` is empty, `k` is the first revision of `B`, and Codestream GA
     Evidence holds, the occurrence records `codestream_ga`: the Product has
     carried the fix since its GA build.
   - Otherwise it records `track_release`, with `released_at` equal to the
     acceptance time of `k` and the request number of `k` as audit context.

Presence is evaluated only in revisions of `B`. A release that skipped the
Product does not change the build that the Product holds, so a Product whose
last build carries the fix is released even when a later release that it did
not receive removed the reference, provided that a still later release
restored it (Track Source, step 4). A pool build identifies the Product's GA
build, so Codestream GA Evidence, which assumes that the Product's first build
is the GA build of `C`, applies only when `G` is empty, and a pool build that
a release also delivered to the Product's repositories records the time of
that release. When the pool builds of the occurrence are incomplete, the
occurrence fails, because every step depends on `B`. When a GA evaluation that
step 3 needs is incomplete, the occurrence fails: recording `track_release`
could record a time that the GA evidence precedes.

### Codestream GA Evidence

The **GA project** of `C` is the project to which the project metadata of `C`
links. For an `:Update` codestream it is its GA project, and for a product
update project the product's base project. GA evidence holds for `L` and `X`
only when all of the following hold:

1. the project metadata of `C` has exactly one link, and it names a `SUSE:`
   project; zero or several links, or a link to any other project, mean that
   `C` has no GA project;
2. the project metadata of the GA project declares it locked, so that its
   sources no longer change;
3. the source info of `L` in the GA project is a valid result without an origin
   project, a local link checksum (`lsrcmd5`), or a linked package: `L` is a
   self-contained package of the GA project rather than one inherited from, or
   linked to, a project that still changes; and
4. `X` is present in the expanded `srcmd5` of that result.

An unmet condition is a complete negative. An error-bearing source-info entry
for `L` in the GA project is a negative too: it occurs for a package that the
GA project neither contains nor inherits, and a self-contained package of a
locked project has no link whose expansion could fail. A failed metadata,
source-info, or diff request, a missing, duplicate, or otherwise invalid
source-info entry, and a document-level failure make the GA evaluation
incomplete.

### Product GA Evidence

The pool repositories of a Product hold the packages of its first customer
shipment, its GA. A Product can ship in its GA the build of a release of an
older codestream that no release request delivered to its own repositories,
for example a module of a later service pack that ships a package of the
codestream of an earlier one. A pool that ships the build of a release
revision of `C` therefore identifies that revision as a build that the Product
has held.

#### Pool Repositories

The **pool repositories** of an occurrence are the current and retained
historical `ProductRepository` associations of its Product whose exact
`repo_name` starts with `SUSE:Products:` and otherwise qualifies under
[Repository qualification and URL
construction](#repository-qualification-and-url-construction): every segment
is valid, the terminal segment is not `debug` or `src`, and no segment
identifies a Debian or Ubuntu target. For a qualified pool name, replace each
colon separator with `/`, append the result and `/product` to the validated
base, and append `/repodata/repomd.xml` for the metadata request; for example
`SUSE:Products:SLE-Module-Basesystem:15-SP7:x86_64` has the root
`{base}/SUSE/Products/SLE-Module-Basesystem/15-SP7/x86_64/product`.
Construction is from validated segments, as for update repositories. A
Product without a qualified pool name has no pool repository.

#### Pool Examination

One pool examination applies the contracts of the advisory evidence, with
these differences:

- **Metadata.** The [Repomd Contract](#repomd-contract) applies to the `data`
  entry whose exact `type` is `primary` instead of `updateinfo`. HTTP 404 for
  `repomd.xml` is a complete pool that ships nothing. A valid `repomd.xml`
  without a `primary` entry, or with more than one, fails the pool. When the
  `primary` entry has exactly one `location` whose `href` passes [Artifact
  location](#artifact-location) and does not end with `.gz`, for example a
  zstd-compressed `primary.xml.zst`, the pool is also complete and ships
  nothing: its primary artifact is not requested, and the other fields of the
  entry are not validated.
- **Artifact.** The primary artifact follows [Artifact
  location](#artifact-location), the [HTTP and Redirect
  Contract](#http-and-redirect-contract), including its one permitted
  redirect, [Checksums](#checksums), and every rule of [Resource and XML
  Safety](#resource-and-xml-safety) for the updateinfo artifact: the
  `Content-Length`, declared and actual compressed and open sizes, ratio,
  gzip media-type, magic, and single-member rules.
- **Limits.** The primary rows of [Resource and XML
  Safety](#resource-and-xml-safety) apply instead of the updateinfo rows.
- **Snapshot.** [Snapshot Consistency](#snapshot-consistency) compares the
  identity tuple of the `primary` entry.
- **Document.** The decompressed document must have root local name
  `metadata` in the exact namespace `http://linux.duke.edu/metadata/common`
  (`common` below). Each of its `package` children in `common` has exactly one
  `arch` child in `common`. When the `arch` text is `src` or `nosrc`, the
  entry is a source package and is not consumed. Otherwise the entry has
  exactly one `format` child in `common`, which has exactly one `sourcerpm`
  child in the namespace `http://linux.duke.edu/metadata/rpm`, whose text is a
  **source RPM file name**: 1 to 255 ASCII characters matching
  `[A-Za-z0-9][A-Za-z0-9._+~^-]*\.(src|nosrc)\.rpm`. Unknown non-consumed
  elements and attributes do not change the result.

A violation of any rule fails the complete pool; no entry is skipped, because
a skipped entry could hide the build that the Product shipped. A complete
examination yields the set of source RPM file names that the pool ships, the
**pool contents**. Pool contents are reused within one invocation by exact
repository identity, for every occurrence and track source, as repository
results are (Reconciliation Boundary).

#### Pool Builds

The **pool builds** of an occurrence, `G` in the [Track Release
Decision](#track-release-decision), are determined only when the occurrence
reaches step 5 of [Track Source](#track-source) and its Product has a pool
repository; otherwise `G` is empty. When `C` has no release revision of `L`,
`G` is empty without a pool examination or a build-result request.

1. Examine the pool repositories of the occurrence in the order of
   [Repository Traversal](#repository-traversal): current associations, then
   retained historical ones, each tier in its deterministic order.
2. At the first pool whose examination completes with non-empty contents,
   obtain `R`, the source RPMs of every release revision of `C` ([Release
   Revisions](#release-revisions)), once for the track source, with the
   build-result requests of [IBS Operations](#ibs-operations).
3. Stop at the first pool whose contents contain a source RPM file name of
   `R`, by exact, case-sensitive equality. `G` is the release revisions of
   which that pool ships at least one source RPM: a pool ships the main build
   of a release package and need not ship its multibuild flavors.
4. When every pool completes without such a name, including when every
   `repomd.xml` answers HTTP 404, `G` is empty.
5. When `G` is not empty and a release revision later than every revision of
   `J` and `G` has no source RPMs, or lost one to a source RPM file name that
   the build results list for two release packages, `G` is empty: the pool
   could ship the build of that revision, which would then be the latest build
   that the Product has held.

A failed pool examination before the stopping point, or incomplete source
RPMs of the track source when step 2 needs them, makes the pool builds of the
occurrence incomplete: as in Repository Traversal, a later pool is never
treated as definitive, and a pool that fails persistently defers its
occurrences on every run, also those that the releases that reached the
Product would decide. A source RPM file name is compared whole; its name,
version, and release are never parsed or compared separately, and the
changelog of a pool package is never read. The presence of `X` in a pool
build is the presence in its release revision (Applicability).

A pool examination, complete or failed, is reused for the rest of the
invocation by every occurrence and track source that needs it, and is never
repeated within the invocation. A failed pool is logged once, with
`ibs_product_release_repository_failed`, when its examination fails; its
`affected_occurrence_count` counts the occurrences of the track source being
evaluated that the failure fails. An occurrence of a later track source that
the same failure fails logs only `ibs_product_release_occurrence_failed`. A
pool failure never emits `ibs_product_release_track_source_failed`.

### IBS Evidence Outcomes

| IBS result | Effect |
|---|---|
| Every result that the attribution of its advisories or the decision of an occurrence requires is complete | The occurrence records its evidence or completes without evidence as above |
| A required result is incomplete: a transport failure, timeout, HTTP error, `IBSResponseDataError`, incomplete `RequestEvidenceResult`, `IBSCredentialsNotConfiguredError`, or `IBSAuthenticationError`, except a build-result HTTP 404, which [IBS Operations](#ibs-operations) resolves per release package | The occurrence fails for this invocation; no other evidence replaces the missing result |
| A required pool examination fails ([Pool Examination](#pool-examination)) with any repository failure of [Repository Traversal](#repository-traversal) | The occurrence fails for this invocation with the repository's reason category; no other evidence replaces the missing result |
| The track source is outside the `SUSE:` namespace or not a valid identity (Track Source, step 1) | The occurrence fails for this invocation without an IBS request |

A result fails only the occurrences whose decision requires it. A failed IBS
result of one track source never fails another track source, while a failed
pool fails every occurrence that needs it ([Pool Builds](#pool-builds)), and an
occurrence that completed without evidence before the failed result was needed
keeps its successful outcome.

### Reuse and Cost

Each IBS result is obtained at most once per reuse key within one invocation
and reused by every occurrence that needs it. One track source with at least
one remaining occurrence costs one source-history request and one collection
request, its share of the source-info requests of its codestream, one
issue-set request for the current state, and one for each distinct last build
`m`. A revision whose request the collection lacks adds one point detail. A GA
evaluation adds at most one metadata request per project and one source-info
and one issue-set request per GA project and package. Each pool repository
that a pool-build evaluation reaches adds one examination per invocation: two
`repomd.xml` requests and one primary download, at most about 2.4 MB
compressed in the measured pools; a pool whose `repomd.xml` answers HTTP 404
or whose primary artifact is not gzip-compressed costs only its first
`repomd.xml` request. A track source with an occurrence that reaches step 2 of
[Pool Builds](#pool-builds) adds one build-result request per 100 release
packages, and one more request per release package of a request that names
several release packages and answered HTTP 404, on every run. Only an
occurrence that reaches step 3 of the Track Release Decision examines the
earlier revisions of its `B`. An occurrence that records evidence then leaves
the scope, while one that fails in step 3 repeats that examination on every
run until it records evidence. A track source whose occurrences complete
without evidence repeats only its constant cost on later runs.

A track source with an occurrence that has candidate advisories costs its
source-history, collection, and build-result requests on every run until that
occurrence records evidence, also when the current source does not contain the
Ticket CVE. By the request times of two complete detector runs on 2026-12-23,
that is about 2 to 4 seconds per track source, most of it for the build
results. A multi-track occurrence can also need the repositories after the
first one that names its package, where the traversal of another occurrence
stops; each is still examined once per invocation. No other occurrence adds a
request for its advisories.

No IBS response, parsed document, or result is retained across invocations.

### Accepted Limitations

- **Fix through other repositories only.** A Product that received the fix only
  through repositories that the Product catalog does not associate with it, such
  as the module repositories of its General Support period, and no later build
  of `L` from `C` in its own repositories, has no evidence. Its occurrence stays
  without evidence and keeps the Ticket below `Resolved`. This includes a
  Product whose GA ships `L` from the pools of other Products: many LTSS
  Products have no pool association, and the pools of Product variants hold
  only their own release packages, while the packages ship in the pools of the
  base Product's modules.
- **Inherited packages.** When `C` inherits `L` through its project link from
  a project other than its GA project, such as the codestream of the preceding
  service pack, the track source has no evidence, although releases of that
  other codestream may reach the Product.
- **Removed reference.** When the current source of `L` in `C` no longer
  contains the Ticket CVE, the track source has no track or GA evidence,
  although a Product's last build may still carry the fix.
- **Package topology.** The track evidence relies on package resolution, which
  placed the Product below `C` (`package-model.md`, SMELT Query for Package
  Resolution): the build of `L` that a release of `C` publishes to the
  Product's repositories is the build that the Product ships. A release
  request that also releases another codestream or package publishes one
  update to the union of their target repositories; a Product that the
  catalog places below `C` and below another of those codestreams for `L` is
  counted as receiving the build of `C`. A pool build is identified by its
  source RPM file name alone, which the release number of the build makes
  distinct in practice; a build of another project with the same file name
  would be counted as the build of `C`.
- **Reference evidence.** Presence is the CVE reference of the package's
  changes file, the evidence of track release detection.
- **Advisory precedence per observation.** An advisory evaluated as a
  complete no-match, for example because its repository metadata was not yet
  published when the run read it, does not prevent track release or GA
  evidence in the same run; an advisory published later never replaces the
  recorded evidence.
- **GA window.** Codestream GA Evidence does not examine the revisions of `C`
  that did not reach the Product. A Product without a pool build whose first
  build of `L` was made from a revision of `C` that had dropped the reference,
  and that received no later build, is treated as carrying the fix of the GA
  project.
- **GA builds outside the releases of `C`.** Product GA Evidence recognizes
  only the build of a release revision of `C` whose source RPMs IBS still
  lists. A pool that ships the GA build of `C`, a build of another project, or
  the build of a release package that IBS no longer knows or whose build
  results list no source RPM, yields no pool build, and the decision treats
  the Product as one without that pool build: without any, Codestream GA
  Evidence assumes that its first build is the GA build of `C`. When such a
  release package is later than every build that the decision sees, the pool
  builds are ignored (Pool Builds, step 5). A codestream
  without a `standard` repository answers HTTP 404 for every release package,
  so its pool builds are always empty.
- **Other compressions.** A pool whose primary artifact is not
  gzip-compressed, such as the zstd-compressed pools of SLE 16, SL Micro 6,
  and some Multi-Linux Manager client tools, ships nothing to the detector:
  unless another pool of the Product ships a release build of `C`, the Product
  is decided as one without a pool build.
- **Pool contents.** The detector reads the current metadata of a pool and
  does not consult the Product's lifecycle. A pool read before the Product's
  first customer shipment, or republished with other builds after it, is
  treated as the Product's GA. The first pool in traversal order that ships a
  build of `R` decides `G`; pools of other architectures are not compared with
  it.
- **Unavailable history.** When IBS no longer serves a revision that a decision
  requires, for example because it deleted the release package of a build, or
  the request detail that a revision names, the occurrences that need it fail
  on every run until the evidence returns. The build results of a release
  package are an exception: a release package that IBS no longer knows, or
  whose build results list no source RPM, contributes no source RPM (GA builds
  outside the releases of `C`).
- **Moved package.** SMELT can move a package of a Product to another
  codestream, for example with a version bump, so that the Product has one
  track, of the new codestream, while its repositories keep the advisories of
  the earlier one. Such an occurrence is not a multi-track occurrence: it
  records the earlier codestream's advisory and its time, because the Product
  has had the fix since then. When the Product has occurrences below the
  tracks of both codestreams, because its package was resolved before and
  after the move, each records only its own advisories; the occurrence of the
  new codestream goes on to the IBS evidence and may record a later time or
  none.
- **Advisory of neither track.** An advisory whose source RPM no codestream of
  a multi-track occurrence released, because a third codestream built it, or
  whose release package has no source RPMs ([Release
  Revisions](#release-revisions)), is attributed to none of its tracks. The
  occurrences go on to the IBS evidence and may record a later time or none.
- **Sibling added later.** Recorded evidence is never reconsidered. An
  occurrence that recorded an advisory of the other version while it was the
  only one of its Product, before package resolution added the sibling
  occurrence, keeps it.
- **Time.** A `track_release` time is the acceptance time of the release that
  delivered the fix to the Product's own repositories. The Product may have had
  the fix earlier through other repositories. `product_ga` and `codestream_ga`
  have no time.

## Reconciliation Boundary

Periodic execution and per-Ticket catch-up apply the same system-only,
idempotent reconciliation behavior to a collection of existing occurrence IDs.
Duplicate IDs are processed once; an empty collection returns without HTTP or
mutation work. The boundary returns one terminal outcome per selected
occurrence:

| Outcome | Meaning |
|---|---|
| `updated` | This invocation recorded release evidence, changing `release_evidence` from NULL |
| `no_op` | The occurrence completed without mutation: every applicable evidence completed without establishing the release, or concurrent work had already recorded it |
| `failed` | Repository reconciliation, a required IBS result, or a pre-finalization local operation did not complete. Commit exception/ambiguity is a whole-invocation failure, not this outcome |

The result ordering is not significant and is not persisted or exposed by an
API. Repository results, parsed updateinfo documents, and pool contents are
deduplicated by exact repository identity within one invocation and reused for
all dependent occurrences, and IBS results by the reuse keys of
[IBS Operations](#ibs-operations). The required R1/R2 consistency fetches and
one permitted restart do not violate this rule. No response body, parsed
document, validator, cursor, or no-match result is retained across invocations
in PostgreSQL, Redis, or the local filesystem.

Candidate selection also retains the expected Ticket, package occurrence, and
track occurrence for each Product occurrence. Together these values form the
semantic locator passed to the package mutation boundary after I/O. Its concrete
in-memory representation is an implementation choice.

Known repository, advisory, IBS, scope-race, and pre-finalization
per-occurrence database failures are converted to per-occurrence outcomes so
siblings continue. Commit exception/ambiguity is excluded from this conversion.
`SoftTimeLimitExceeded`, `MemoryError`, failure to enumerate a trustworthy
candidate set, and unexpected failures that prevent trustworthy outcomes
propagate to the workflow owner.

### Local mutation and concurrency

External I/O never runs while a Ticket lock is held. One invocation has two
evaluation stages:

1. **Advisory stage.** The repository I/O, decompression, parsing, and
   candidate selection of every selected occurrence complete before any Ticket
   lock. Each occurrence with an advisory match is then an independent
   transaction. A multi-track occurrence with candidate advisories has no
   match yet and goes on to the IBS stage with them.
2. **IBS stage.** The occurrences whose advisory evidence completed without a
   match, and the multi-track occurrences with candidate advisories, are
   evaluated one track source at a time, in ascending code-point order of
   codestream and then package name. The IBS I/O and pool examinations of one
   track source, including the attribution of advisories, complete before the
   transactions of its occurrences that established evidence, and those
   transactions complete before the IBS I/O of the next track source begins.

The outcomes of one track source therefore persist even when a later track
source fails or the run ends at its time limit (Fetcher: Algorithm). Each
occurrence that established evidence is an independent caller-owned
transaction:

1. reload the occurrence and lock its parent Ticket;
2. verify its Ticket, CVE, package, Product, and IBS workflow scope still match
   the selected evidence;
3. if `release_evidence` is already non-NULL, return a concurrent/idempotent
   no-op; otherwise, for `advisory` evidence that was not attributed, verify
   that the occurrence is still not a multi-track occurrence: a sibling
   occurrence below another IBS track added since the selection changes the
   scope ([Advisory Attribution](#advisory-attribution));
4. otherwise call `package_service.record_product_release()` with the complete
   semantic locator and the evidence: for `advisory`, the selected UTC issued
   time and advisory ID; for `track_release`, the acceptance time and request
   number of the selected release; for `product_ga`, the request number of
   the release whose build the pool ships; and for `codestream_ga`, the GA
   project; and
5. flush the complete occurrence, commit once, and close the session.

`package_service` is the only owner of the mutation, Ticket reconciliation, and
the atomic `product_released` event. A pre-finalization database, audit, or
reconciliation failure rolls back the complete occurrence transaction. If the
Ticket moved to `Ignored` or `Duplicated`, or the occurrence/CVE/workflow
identity changed, the occurrence returns a successful stale/inapplicable no-op
without mutation and emits one `ibs_product_release_occurrence_stale` warning.
An in-flight occurrence selected while active may complete after the Ticket
becomes `Resolved`, consistent with the operable-Ticket factual-update
contract.

Concurrent periodic, catch-up, or retry invocations serialize on the Ticket
lock. Only the first effective recording of release evidence mutates or emits
an event; later invocations receive the package service's `no_op` result and
preserve the first committed evidence and time. Irreversibility means that
contemporaneous snapshots cannot replace the committed values.

After a successful commit, periodic execution records the occurrence's terminal
and update metrics immediately, before any awaitable post-commit action;
catch-up has no `FetcherRun` metric. The detector then closes the session,
detaches, and attempts any Ticket convergence effect registered by
`record_product_release()` before it begins the next occurrence. A
`kombu.exceptions.OperationalError` follows the shared automatic best-effort
policy in `ticket-service.md`: it is logged once and absorbed without changing
the committed occurrence outcome or metrics.
Every other post-commit publication exception propagates without rollback or
reclassification. Any commit exception or ambiguous commit outcome publishes
nothing, records no terminal or update metric for that occurrence, and
terminates the complete invocation rather than becoming a per-occurrence
failure. After the database outcome is established, use the explicit complete
Ticket rerun when the commit succeeded and publication was lost; a detector
retry cannot republish an occurrence whose release evidence is already
committed.

## Irreversibility, Audit, and Observability

The irreversibility of `release_evidence` and `released_at` is defined by
`package_service.record_product_release()`. The detector never attempts to
clear or replace a committed value, and a later kind of evidence never replaces
an earlier one. Current non-stable advisories are ignored for new mutations.

An effective mutation emits exactly one system-attributed `product_released`
event through `package_service`, with the evidence, its time when it has one,
and its audit context (advisory ID, release request number, or GA project)
defined in `ticket-audit-log.md`. No-match, an evaluation without evidence,
malformed or retracted advisory, repository or IBS failure, duplicate evidence,
and idempotent/concurrent no-op outcomes create no Ticket audit event and no
durable state. Audit history is never used as current release state.

Operational logging is structured and bounded:

| Event | Level | Frequency and fields |
|---|---|---|
| `ibs_product_release_repository_failed` | WARNING | Once per failed repository validation per invocation; `repository`, `affected_occurrence_count`, `reason_category`, optional `http_status` |
| `ibs_product_release_advisories_ignored` | WARNING | At most once per repository and reason category per invocation; `repository`, `reason_category`, `advisory_count` |
| `ibs_product_release_track_source_failed` | WARNING | Once per track source and reason category per invocation whose IBS evaluation failed for at least one occurrence; `codestream` (only when it is a `SUSE:` project), `package_name`, `affected_occurrence_count`, `reason_category` |
| `ibs_product_release_occurrence_failed` | WARNING | At most once per selected failed occurrence per invocation; `ticket_package_product_id`, `ticket_id`, `fetcher_name`, `repository` (the failed repository, or `null` for an IBS failure), `reason_category` |
| `ibs_product_release_occurrence_stale` | WARNING | At most once per selected occurrence per invocation whose local transaction found the Ticket non-operable or the selected scope changed; `ticket_package_product_id`, `ticket_id`, `reason_category` |
| `ibs_product_release_run_completed` | INFO | Once per periodic invocation, including an empty run, and once per catch-up invocation that selects at least one occurrence; selected, updated, no-match/no-op, and failed occurrence counts |

`reason_category` is a bounded internal value. It distinguishes at least
transport, timeout, HTTP status, redirect, unsafe path, content type, size,
checksum, gzip, XML structure, resource limit, snapshot changed, malformed
advisory, IBS credentials not configured, IBS authentication, IBS response
data, incomplete IBS evidence, a track source outside the `SUSE:` namespace
(`outside_suse_namespace`) or with an invalid identity (`invalid_identity`),
scope changed, Ticket not operable, and database/audit failure. Logs never
include raw response bodies, XML text, advisory titles, unsafe source values,
URLs containing configuration, credentials, request creators or other actor
data, or personal identifiers. Advisory IDs, release request numbers, and GA
projects are included only in the service-owned audit event after full
validation.

## Fetcher: `detect_ibs_product_releases`

| Property | Value |
|---|---|
| Fetcher name | `detect_ibs_product_releases` |
| Class name | `DetectIbsProductReleases` |
| Base class | `BaseFetcher` |
| Description | Reconcile unreleased active-Ticket IBS Product occurrences against validated updateinfo advisories, track releases, Product pool builds, and codestream GA projects |
| Schedule | Daily at 04:00 UTC (`0 4 * * *`) |
| Source | Anonymous IBS Product download infrastructure (`IBS_DOWNLOAD_BASE_URL`) and the IBS API (`IBS_API_URL`) |
| Scope | Product occurrences without release evidence below IBS tracks of active Tickets with a CVE; exclusion, eligibility, affectedness, delivery, EOL, and actionability do not narrow scope |
| Auth | None for repository downloads; SSH signature (dedicated IBS account) for the IBS API |
| `participates_in_catch_up` | `True` — custom per-Ticket catch-up |
| Custom settings | None |
| HTTP read timeout | 120 seconds per repository download request; IBS API requests use the `IBSClient` timeouts (`../integrations/ibs-integration.md`, Service Layer) |
| `default_request_delay` | 0 s — no rate limit is documented for the download front door or the IBS API (`docs/data-sources.md`, Fetcher Registry); see [Request Delay](#request-delay) |

### Algorithm

`DetectIbsProductReleases.execute()`:

1. Select and snapshot the occurrence IDs and source identities in [Scope](#scope).
2. Build current and historical repository tiers and deterministic order for
   every occurrence.
3. Advisory stage: reconcile occurrences under the shared repository,
   metadata, advisory, source-match, and per-occurrence transaction contracts
   above, reusing each validated repository result within the invocation.
   Commit or roll back each matching occurrence independently, and collect the
   candidate advisories of multi-track occurrences.
4. IBS stage: create one `IBSClient` for the invocation and evaluate the
   occurrences whose advisory evidence completed without a match, and the
   multi-track occurrences with candidate advisories, one track source at a
   time ([Local mutation and concurrency](#local-mutation-and-concurrency)),
   under [Advisory Attribution](#advisory-attribution) and
   [Track Release Evidence](#track-release-evidence). Pool examinations use
   the anonymous repository download boundary of the advisory stage, never the
   `IBSClient`. Commit or roll back each occurrence that established evidence
   independently. Close the client before the invocation ends, on every
   outcome.
5. Continue after known pre-finalization per-occurrence failures; never mutate
   from a partial repository parse or an incomplete IBS result. A commit
   exception/ambiguity or non-operational post-commit publication exception
   terminates the invocation under the local mutation contract above.
6. Return normally after mixed outcomes. Periodic metrics were recorded per
   unit immediately after each successful commit or pre-finalization terminal
   failure. A whole-run failure that prevents trustworthy candidate enumeration
   or outcomes escapes to `BaseFetcher`.

This state-based complete scan is also first-run, re-enable, and long-gap
recovery. It has no distinct backfill mode, cursor, temporal window, or
persistent cache.

A first run over many Tickets, such as after a bulk import, can need more IBS
requests than one run's time limit allows. A run that reaches its soft time
limit is finalized as `failure` with the sanitized timeout message of
`docs/features/platform/fetcher-infrastructure.md` (`SoftTimeLimitExceeded`
handling convention), and keeps every outcome committed before it: the
advisory matches and the evidence of each completed track source, which then
leave the scope. Every run repeats the complete advisory stage and the IBS
stage from its first track source, and the track sources whose occurrences
remain without evidence or fail are evaluated again in every run
([Reuse and Cost](#reuse-and-cost)). A later run therefore reaches further
only while that recurring work fits within the time limit; otherwise the
track sources after the point where runs stop are reached only once an
administrator raises `FetcherConfig.run_timeout` of this fetcher. Repeated
soft-time-limit failures of this fetcher are the signal to do so. The detector
does not rotate or budget its track sources.

### Request Delay

The detector spaces every repository HTTP request under the generic
request-delay contract ([fetcher-infrastructure.md, Request
Delay](../platform/fetcher-infrastructure.md#request-delay)): each
`repomd.xml` request, the updateinfo artifact request, its permitted redirect,
and the requests of a consistency restart, and the same requests of a pool
examination ([Pool Examination](#pool-examination)). It spaces every IBS API
request of the IBS stage under the same contract; one IBS operation, including
its unsigned and signed attempts
([ibs-integration.md, Request
Authentication](../integrations/ibs-integration.md#request-authentication)), is
one request. Catch-up also applies the delay, with the class
`default_request_delay`. A request starts only after the preceding
per-occurrence transaction has closed, so no wait occurs while a Ticket lock is
held.

### Catch-Up

`DetectIbsProductReleases.catch_up(ticket_id, session)` is a custom non-CVE
catch-up under `fetcher-infrastructure.md`. The supplied session is used only
to verify the Ticket and enumerate its Product occurrence IDs without release
evidence after package-tree re-resolution. Selection applies the complete
[Scope](#scope), including the active-Ticket condition. A missing Ticket, a
Ticket that is not active when catch-up starts, a Ticket without a CVE, or no
relevant occurrence returns silently. A `Resolved` Ticket needs no catch-up: a
later regression to an active status registers Ticket convergence, which runs
catch-up again.

Catch-up applies the same current/historical repository tiers, complete
validation, timestamp selection, advisory and IBS stages, per-invocation
deduplication, and independent per-occurrence transactions as periodic
execution, with its own `IBSClient`, and separates consecutive repository and
IBS requests by the class `default_request_delay`
([Request Delay](#request-delay)). Advisories and track releases that predate
the Ticket or Ticket convergence remain discoverable and retain their original
times. Pre-finalization per-occurrence failures are logged and siblings
continue. Partial success returns normally; when every selected occurrence
fails, catch-up propagates according to the shared non-CVE `run_catch_up`
contract by raising `FetcherError` with the sanitized message
`"All {failed} IBS Product release occurrences failed"`. That exception is not
retryable under `run_catch_up`: repository and IBS failures, including missing
credentials and rejected authentication, have already been classified per
occurrence, and the daily fetcher retries every occurrence still without
release evidence.
Commit exception/ambiguity and non-operational post-commit publication failure
instead terminate the invocation under the local mutation contract. Concurrent
catch-up and periodic execution are idempotent under the local mutation rules.

The daily fetcher retries every failed occurrence still without release
evidence. An administrator can accelerate a complete retry with the existing
generic manual fetcher trigger. No detector-specific endpoint or durable
catch-up progress state is introduced.

### Error Handling

Shared transport retries apply before the detector classifies a request. Known
repository, IBS, and local failures produce the terminal occurrence behavior
defined above. A failure in one shared repository, including a pool
repository, is logged once at repository level with
`ibs_product_release_repository_failed`, and a failure of the IBS evaluation
of one track source once at track source level; each counts each dependent
selected occurrence at most once, regardless of HTTP retry count, validation
stage, or how many of its repositories or IBS requests were attempted. An
occurrence that fails because of a pool examination logs
`ibs_product_release_occurrence_failed` with that pool as its `repository`.
A failed update repository counts a multi-track occurrence whose traversal it
stopped even when an attributed advisory of an earlier repository then decides
that occurrence, because the repository event precedes the attribution.

`IBSCredentialsNotConfiguredError` and `IBSAuthenticationError` are failures
of the IBS result that raised them: they fail the occurrences whose decision
requires that result, with the bounded reason categories `ibs_credentials` and
the authentication reason (`unsupported_challenge` or `signature_rejected`).
They never fail an occurrence that the advisory stage already decided, and
they are not negative observations; a multi-track occurrence with candidate
advisories is decided only by its attribution. When the IBS API credentials
are not configured, every occurrence that reaches the IBS stage fails without
an HTTP request until an operator configures them (`docs/configuration.md`,
IBS).

If candidate enumeration fails, the fetcher raises `FetcherError` with the
sanitized public message `"Failed to enumerate IBS Product release candidates"`.
Unexpected escaping exceptions use the shared `BaseFetcher` sanitization. Raw
upstream data and internal URLs never enter the public `FetcherRun.error_message`.

### Metrics and Run Status

The work unit is one distinct existing `TicketPackageProduct` occurrence
selected by [Scope](#scope). Repository reuse does not combine dependent
occurrences into one unit.

| Mapping | Exact behavior |
|---|---|
| Selected | Each distinct Product occurrence without release evidence below an IBS track of an active Ticket with a CVE, once. |
| Succeeded | `record_succeeded()` once for every terminal `updated` or `no_op` outcome. Successful no-ops include a complete evaluation without evidence, an already-released concurrent race, duplicate evidence that changes no result, repeated idempotent work, and a stale/inapplicable scope race accepted by the local mutation contract. |
| Failed | `record_failed()` once for every terminal `failed` occurrence whose repository reconciliation, required IBS result, or pre-finalization local operation did not complete. One shared repository or track-source failure counts each dependent selected occurrence at most once. Commit exception/ambiguity produces no terminal metric. |
| Created | Never; the detector creates no domain record. |
| Updated | `record_updated()` once only for an occurrence whose release evidence this invocation effectively recorded, whatever its kind. |
| Excluded before selection | Occurrences with release evidence, occurrences below non-IBS tracks, occurrences below inactive Tickets, and occurrences whose Ticket has no CVE do not enter the work scope. VA exclusion, Product lifecycle, EOL, eligibility, track affectedness, delivery, and actionability never exclude an otherwise selected occurrence. |

Each selected occurrence with a terminal outcome records exactly one of
succeeded or failed. Fetcher status follows the shared `BaseFetcher` precedence
from those outcomes: mixed outcomes produce `partial`, all failed outcomes
produce `failure`, and no failures produce `success`, including an empty run.

## Testing Requirements

Implementation tests must cover:

- exact active-Ticket, Ticket-CVE, without-release-evidence, and IBS-workflow
  selection, including excluded, EOL, ineligible, and final-track occurrences;
- the evidence order: an advisory match of an occurrence that is not a
  multi-track occurrence without IBS requests, IBS evaluation only after a
  complete advisory no-match, no evaluation of the track and GA evidence after
  an incomplete repository, and advisory precedence over an earlier track
  release;
- current-first and historical-fallback traversal, deterministic suffixless and
  architecture ordering, lexical tiebreakers, and per-occurrence stop behavior;
- one advisory matching multiple represented source packages without sibling
  suppression;
- the multi-track condition: a sibling below another IBS track, also an
  excluded or released one, a sibling below a Git track, another Product, and
  another package or Ticket;
- advisory attribution: one repository with advisories of two source RPMs of
  one package name, in both publication orders, with equal issued times, and
  with only one of them naming the CVE; one advisory that names both source
  RPMs; an advisory of neither codestream; a `nosrc` source RPM; attribution in
  a later or historical repository; the earliest attributed advisory of the
  first repository that has one; an attributed advisory whose CVE the current
  source does not contain; a package inherited through the project link; an
  unattributed occurrence that continues with the track and GA evidence; an
  incomplete repository before and after an attributed advisory; every
  incomplete IBS result that the attribution requires failing the occurrence
  without evidence; and a release package without source RPMs;
- a Product whose package moved to another codestream, with one track that
  records the earlier codestream's advisory without an IBS request;
- 404, no-updateinfo, no-match, 403, transport, timeout, and lower-priority
  suppression after an incomplete higher-priority repository;
- base URL, repository name, artifact path, and the exact one-redirect policy,
  including credential absence on every request;
- repomd namespace/cardinality, checksum algorithms, declared and actual sizes,
  R1/R2 equality, one restart, and repeated snapshot change;
- every resource ceiling, `Content-Length` shape, declared content coding,
  media type, magic, gzip CRC, truncation, concatenated members, trailing
  bytes, ratio overflow, DTD/entity, depth/count overflow, parser
  finalization, and interrupted body;
- a long media-type header that cannot match, rejected in time linear in its
  length;
- stable security, non-security with CVE, retracted, malformed, empty-package,
  duplicate-ID, conflicting-ID, duplicate-reference, and duplicate-package
  advisories;
- canonical issued seconds, epoch boundary, out-of-range and post-metadata
  values, multiple matching advisories, equal-time ID tiebreaking, and UTC
  persistence;
- exact `src` and `nosrc` entry paths with hyphenated names, multiple NVRs,
  binary-entry exclusion, malformed attributes, path traversal, and exact
  case-sensitive package matching;
- the track source: a codestream outside the `SUSE:` namespace and an invalid
  identity failing without an IBS request, a package inherited through the
  project link (GA only when the origin is the GA project), a current state
  without the Ticket CVE, and a failed source-info result;
- release revisions: exact incident, codestream, and `{package}.{incident}`
  matching, revisions without a request number, a request absent from the
  collection resolved by point detail as accepted, in progress (`new` or
  `review`), closed without release, or incomplete, an unresolved action,
  several revisions of one request, an incomplete collection, and an
  incomplete or non-ascending history;
- the reach: exact repository-name equality, current and historical
  associations, a Product without a qualified repository, and a request that
  reached only other Products;
- the decision: no release revision with and without GA evidence, a last
  build without the CVE, a reference removed and added again inside and outside
  the Product's releases, a skipped release, the start of the unbroken run, GA
  evidence when the run starts at the first build, an incomplete GA evaluation
  in step 3, and the acceptance time and request number recorded;
- the decision with pool builds: `product_ga` when `J` is empty and the pool
  build carries the CVE, and when `J` is not empty and the unbroken run starts
  at a pool build that no release delivered; `track_release` when the run
  starts at a revision of `J`, including a pool build that a release also
  delivered; no evidence when the pool build is the last build and lacks the
  CVE; a pool build earlier and later than revisions of `J`; Codestream GA
  Evidence never evaluated when `G` is not empty; incomplete pool builds
  failing the occurrence; and the request number of `k` recorded for
  `product_ga`;
- pool repositories: `SUSE:Products:` qualification with invalid segments,
  debug/source companions, and Debian/Ubuntu targets, the `/product` URL,
  current and historical associations, a Product without a pool, and a pool
  shared by several Products examined once per invocation;
- the pool examination: repomd 404 as a pool that ships nothing, a repomd
  without or with several `primary` entries, a `primary` location that does
  not end with `.gz`, such as zstd, as a pool that ships nothing without an
  artifact request, the redirect, checksum, size, gzip, snapshot, and resource
  rules with the pool primary limits, the `metadata` namespace, source and
  binary entries, a missing, duplicate, empty, or malformed `sourcerpm`, a
  failed pool before the stopping point failing the occurrence while a failed
  pool after it does not, and one examination and one repository-level log per
  failed pool and invocation, without a track-source-level log;
- pool builds: exact whole-name matching of source RPM file names, the first
  matching pool in traversal order deciding `G`, a pool that ships only the
  main build of a release package with a multibuild flavor, several revisions
  of one request, a source RPM listed for two release packages matching
  neither, `G` emptied by a later release revision without source RPMs or
  that lost one to that rule and kept by an earlier one, Codestream GA
  Evidence evaluated after `G` is emptied, no pool examination, and no
  build-result request for pool builds, for a track source without a
  pool-bearing Product or without a release revision, and no build-result
  request for the pool builds of one whose pools ship nothing;
- the build results: more than 100 release packages in several requests, a
  request naming several release packages and answering HTTP 404 repeated
  once per release package as separate delayed requests, a single-package
  request answering HTTP 404 not repeated, a release package whose own request
  answers HTTP 404 and one whose build results list no source RPM contributing
  nothing, every other failed request, including a single-package request
  that fails otherwise than with HTTP 404, failing the pool builds of the
  track source, and the input checks and incomplete shapes of the operation
  (another root, project, or repository, an unrequested package, and a
  malformed source RPM file name);
- GA evidence: zero, one, and several project links, a link outside the
  `SUSE:` namespace, a locked and an unlocked GA project, a self-contained
  package, a package inherited or linked through the GA project, link context
  that is present but malformed, an error-bearing entry, and a missing CVE;
- every IBS failure (transport, HTTP status, response data, incomplete result,
  missing credentials, and rejected authentication) failing only the
  occurrences that need the result, and one track source failure leaving other
  track sources unaffected;
- per-track-source transactions: committed outcomes surviving a later failure
  or soft time limit, no IBS request while a Ticket lock is held, and one
  `IBSClient` per invocation closed on every outcome;
- one independent transaction per occurrence, mutation/audit/reconciliation
  atomicity, rollback for pre-finalization failures, active-to-inactive races,
  a sibling occurrence added between selection and the Ticket lock, and
  concurrent first-write idempotency for every kind of evidence;
- flush before commit; commit exception/ambiguity as a whole-invocation failure
  with no terminal/effect metric for that occurrence; and post-commit
  convergence publication with broker-operational absorption and
  non-operational propagation without reclassification;
- per-invocation repository, pool, and IBS result reuse without cross-run
  cache, cursor, Redis, or filesystem state;
- the request delay: no wait before the first repository request, the run's
  `request_delay` before every later repository, pool, or IBS request of a
  periodic run, including a redirect and a consistency restart, the class
  `default_request_delay` in catch-up, no wait for a zero delay, and no wait
  while a Ticket lock is held;
- periodic and catch-up partial/all-failed outcomes, exact metrics and inherited
  run statuses, including a run that reaches its soft time limit during the
  IBS stage;
- updated, no-match, concurrent already-released, stale/inapplicable, failed,
  and empty-run outcomes with exact succeeded, failed, created, and updated
  counters; and
- bounded logs, sanitized public errors, exactly one service-owned positive
  audit event, and no event for every non-mutating outcome.

Contract tests use sanitized representative fixtures captured from a live
verification of current, historical, suffixless, architecture-specific, LTSS,
ESPOS, source/debug, non-RPM, absent, and no-updateinfo repositories, and of
the IBS project metadata, source info, source history, historical issue sets,
release request collections, and build-result source packages of the track
evidence, and of the `repomd.xml` and primary artifacts of pool repositories
(see External Contract Verification Status for re-verification). Hostile
malformed upstream payloads, and any specified failure shape that no live
fixture represents, are exercised through synthetic fixtures.

## External Contract Verification Status

Sanitized read-only verification on 2026-09-03 covered current, historical,
suffixless, architecture-specific, module, LTSS, ESPOS, extended-security,
debug/source, Debian/Ubuntu, missing, and no-updateinfo repository families.
Across representative updateinfo documents, verification observed stable and
retracted security advisories, non-security advisories containing CVEs,
duplicate CVEs across advisories, `src` and `nosrc` source entries, multiple
source packages in one advisory, unsigned Unix issued seconds, and both current
SHA-256 and reachable legacy SHA-1 repomd checksums.

Representative live HTTP responses established anonymous access, direct
`repomd.xml` retrieval as `application/xml`, `updateinfo.xml.gz` as
`application/x-gzip`, and a single same-path HTTP 302 from
`download.suse.de` to `dist.suse.de`. Downloaded compressed/open bytes matched
repomd sizes and checksums. Measured samples remained within the fixed limits
above; the largest measured updateinfo was 4,817,145 compressed bytes,
37,369,379 open bytes, depth 6, 221,719 total elements, 2,697 advisories, and
75,558 package entries.

A broader sanitized read-only sample on 2026-10-12 confirmed these shapes and
observed further ones that the contract above already classifies: an
anonymous HTTP 403 for some Red Hat-derived repository metadata; Red
Hat-derived updateinfo artifacts redirected to `dist.suse.de` with a
different path, or containing only advisories with `status="final"`; legacy
repositories whose updateinfo entry has no `open-size`; stable security
advisories with an empty `references`; and conflicting duplicate advisory IDs
in legacy repositories. Each yields the repository failure, non-match, or
ignored-advisory outcome defined above.

Sanitized read-only verification on 2026-12-14, against the IBS API, the
download front door, SMELT, and the SUSE CSAF VEX documents, established the
track and GA evidence. Request numbers, checksums, and actor fields were not
recorded in the repository.

- **Missing advisories.** After the end of General Support, SMELT lists only
  the LTSS and SAP Products as targets of a service-pack codestream, and their
  repositories hold no advisory for the fixes released during General Support.
  A codestream's GA project can already contain a fix that no advisory of its
  Products names. A release of lower severity can skip the LTSS Products, which
  then receive the fix with a later release whose advisory does not name it; the
  changelog of the RPM delivered to such a Product contains the fix while the
  CSAF VEX documents list the Product as affected.
- **IBS operations.** The shapes of the project metadata, source-info link
  context, release request collection, and historical issue sets are recorded
  in `../integrations/ibs-integration.md` (Product-Release Contract
  Verification Status). Within one codestream history, a CVE reference was
  removed and added again in a later release, and a few release requests
  released several packages or codestreams to one set of target repositories.
- **Validation.** For every Product of three packages of one SLE 15 SP4
  codestream, the decision of [Track Release Decision](#track-release-decision)
  agreed with the changelog of the newest RPM delivered to the Product wherever
  that changelog covered the CVE: 1,212 Product and CVE pairs holding the fix,
  of which advisory evidence alone recognized 1,014, and 14 pairs without it,
  none released. The RPM changelog of the kernel covers too short a period to
  serve as this check. For one 2020 kernel CVE, all 34 Products of the 11
  tracks whose source contains it were released, through the GA project or the
  first release that reached their LTSS repositories.

Sanitized read-only verification on 2026-12-16, against SMELT, the download
front door, and the IBS API, established the Product GA evidence:

- **Missing evidence.** A module of a later service pack shipped, in its pool,
  the build of a release of an older codestream that carries a CVE, and no
  release of that codestream reached the module's update repositories; the GA
  project of the module's service pack contains the package only through
  project links, and its build results list no binary of it.
- **Pool repositories.** 464 of 560 catalog Products had 1,333 `SUSE:Products:`
  associations, 1,242 distinct names, each of five segments ending in an
  architecture; 77 pools were shared by several Products, and no name was a
  debug, source, or Debian/Ubuntu target. Of their `repomd.xml` requests, 1,068
  answered HTTP 200 as `application/xml`, with a `name` parameter, or
  `text/xml`, and 174 answered HTTP 404, 120 of them SLE 11 pools. Each
  reachable `repomd.xml` had exactly one `primary` entry with an `open-size`;
  961 primaries were gzip with `sha256` or `sha` checksums, and 107 were zstd
  with `sha512` or `sha256` checksums, all of them pools of 26 Products of SLE
  16, SL Micro 6, and related Products. The complete SMELT maintained-package
  listing placed 55,744 targets of those Products below Git/SLFO codestreams
  and 40 below IBS codestreams, 5 packages each for the Multi-Linux Manager
  client tools for EL 10 and their beta. 79 pools of that family also had
  updateinfo. The sampled pools of Product variants held only their release
  packages, and many LTSS Products had no pool association.
- **Pool documents.** Primary artifacts answered one same-path 302 to
  `dist.suse.de` and `application/x-gzip`; the largest gzip primary had
  2,355,044 compressed and 23,639,382 open bytes, and the largest ratio was
  about 11.5:1. Six parsed primaries had the `metadata` root in the `common`
  namespace, a `packages` count equal to their `package` entries, depth 5, at
  most 411,637 elements and 5,861 packages, and a non-empty `sourcerpm` on
  every binary entry, with `.src.rpm` and a few `.nosrc.rpm` names. The
  metadata timestamps of the sampled pools lay at their Products' first
  customer shipment. Across the four architecture pools of one module, source
  RPMs differed only where one pool held several builds of one name from
  different codestreams.
- **Pool builds.** Of 70 sampled source RPMs of three pools, each of a package
  that SMELT places below exactly one IBS codestream for the Product, 41
  matched the source RPM of exactly one release package of that codestream, 29
  matched none (GA builds of that codestream or of an earlier project), and
  none matched several. For the matched builds checked, the `disturl` of the
  codestream's binaries named the incident of the matched release package.
- **Release package builds.** Every release package of the release requests
  sampled in five codestreams, from 2019 to 2026, listed exactly one source
  RPM in `standard`, and no source RPM belonged to two release packages; every
  codestream sampled had a `standard` repository. Of the release packages
  sampled in three older codestreams, SLE 11 SP3, SLE 12, and SLE 12 SP2, one
  of 2014 in SLE 12 and one of 2018 in SLE 12 SP2, each of an accepted release
  request, were unknown to IBS, so the build-result request that named the
  release packages of their package answered HTTP 404; every other release
  package of these packages listed its source RPM. The operation's shapes are
  recorded in `../integrations/ibs-integration.md` (Product-Release Contract
  Verification Status).

A further sanitized read-only check on 2026-12-16, while implementing the
Product GA evidence, examined every gzip pool of the catalog, 961 of its 1,242
pool names, as [Pool Examination](#pool-examination) defines: each answered
`application/x-gzip`, 324 after one same-path 302 to `dist.suse.de`, and each
primary was one complete gzip member with the `metadata` root in the `common`
namespace, exactly one `arch` per package, and exactly one valid `sourcerpm`
in one `format` per binary package. The largest had 411,796 elements, 5,861
packages, and depth 5, and the largest ratio was about 11.5:1. Contract
fixtures of the pool `repomd.xml` (gzip with `sha256` or `sha`, and zstd), of
a reduced pool primary, and of the build results of release packages were
retained.

Sanitized read-only verification on 2026-12-23, against SMELT, the download
front door, and the IBS API, established Advisory Attribution:

- **Two versions of one package.** The SMELT maintained-package listing placed
  3,652 pairs of a package and a Product below two or three IBS codestreams:
  811 packages and 29 Products, most of them LTSS, SAP, Teradata, and Public
  Cloud Products. No pair was below an IBS and a Git/SLFO codestream.
- **Name match.** For 79 of these packages, in one repository of each of 27
  Products, 3,930 combinations of a CVE, a Product, and a track had an
  advisory that names the CVE and the package. The earliest one was of the
  other codestream in 1,947: for 965 the track's codestream had no advisory of
  its own that names the CVE, for 982 a later one.
- **Source RPM.** Of 946 pairs of an advisory and a package, the source RPM of
  937 was one of a release package of exactly one of the Product's
  codestreams, and none of several. The other 9 were built by a codestream
  that no longer delivers the package to the Product. The current source of
  the codestream lacked the CVE that its own advisory names in 138 of 2,925
  combinations.
- **Detector.** With live advisories and IBS documents, the detector's code
  attributed each advisory of three packages, each shipped in two versions by
  one Product, to the codestream that built the source RPM it names, and
  recorded nothing for the version whose advisories do not name the CVE.
  Contract fixtures of the two advisories of one such Product and of the build
  results of the two release packages were retained. The dedicated IBS account
  was not used in this verification.

No hostile upstream document was observed. Hostile documents are defined
failure shapes, not claims about current repository policy. A change to a
consumer of these responses freshly verifies representative live responses and
retains sanitized fixtures as required by `docs/conventions.md` (External
Integration Contract Verification). A live response that contradicts a consumed
field is a specification gap, resolved in this specification before the
consumer changes; it does not authorize fallback behavior.

## Cross-references

- `docs/features/packages/package-model.md` — release dimension, IBS scope, and
  active-Ticket convergence
- `docs/features/packages/product-catalog.md` — ProductRepository current and
  historical associations
- `docs/features/packages/package-service.md` — sole release mutation and audit
  owner
- `docs/features/integrations/ibs-integration.md` — anonymous Product repository
  download boundary, IBS API authentication, and the IBS operations of the
  track and GA evidence
- `docs/features/packages/ibs-track-release-detection.md` — CVE issue evidence
  rules
- `docs/features/packages/ibs-submission-tracking.md` — package and codestream
  identity of release actions
- `docs/features/platform/networking.md` — shared HTTP/TLS defaults and narrow
  redirect exception
- `docs/features/platform/fetcher-infrastructure.md` — BaseFetcher lifecycle,
  metrics, status, and catch-up
- `docs/features/tickets/ticket-audit-log.md` — `product_released` event payload
- `docs/data-model.md` — `TicketPackageProduct.release_evidence` and
  `released_at`
- `docs/data-sources.md` — IBS source and fetcher registry
- `docs/configuration.md` — `IBS_DOWNLOAD_BASE_URL` and IBS API credential
  operator reference
