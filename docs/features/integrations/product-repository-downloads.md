# Product Repository Downloads

## Purpose

SUSE publishes the RPM repositories of its Products, with their metadata,
through an anonymous download front door. This specification defines how
Sentinel addresses one of these repositories and reads its metadata: the
download origin, the request and redirect rules, the integrity, resource, and
XML safety rules, and the structure of the `updateinfo` and `primary`
documents.

It defines no release evidence. A consumer decides which repositories it
reads, which document it reads from them, and what a result means.

## Scope

In scope:

- the download origin `IBS_DOWNLOAD_BASE_URL`, repository roots, artifact
  locations, and the absence of credentials;
- the HTTP request, representation, and redirect rules;
- the `repomd.xml` contract, checksums, compression, resource limits, and safe
  XML parsing;
- the consistency of one repository snapshot;
- the outcomes of one examination; and
- the structure of the `updateinfo` and `primary` documents.

Out of scope, and defined by each consumer:

- which repository names are read and how their segments are derived;
- the order in which repositories are read, and how an outcome affects the
  consumer's own work;
- what HTTP 404 for `repomd.xml`, and zero entries of the data type that the
  consumer reads, mean, and any outcome that it decides from the artifact
  location alone ([Repomd Contract](#repomd-contract));
- which advisories or packages are considered, and what a match means;
- reuse of an examination across a consumer's work, request spacing, timeouts,
  logging, and metrics.

### Terms

- A **repository** is one published RPM repository below the download origin.
  Its metadata is `repodata/repomd.xml` below its **root**.
- An **artifact** is a compressed repodata file that a `data` entry of
  `repomd.xml` names, such as the `updateinfo` or `primary` document.
- An **examination** reads one repository for one data type: its `repomd.xml`
  and, when the consumer reads it, the artifact of that type ([Snapshot
  Consistency](#snapshot-consistency)). It ends with one outcome ([Examination
  Outcomes](#examination-outcomes)).

### Consumers

| Consumer | Data types |
|---|---|
| `docs/features/packages/ibs-product-release-detection.md` | `updateinfo`, `primary` |
| `docs/features/packages/git-product-release-detection.md` | `updateinfo`, `primary` |

A rule of this specification applies to every consumer. A consumer that needs
a rule that differs from it changes this specification. Only the data types
that this specification defines, with their own rows in Resource and XML
Safety and their own document section, are read; reading another data type
changes this specification.

## Download Origin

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
Repository requests use the combined TLS trust store from
`docs/features/platform/networking.md`.

### Anonymous requests

Product-repository downloads are anonymous. A consumer never sends
`IBS_USERNAME`, `IBS_SSH_PRIVATE_KEY`, a signature derived from it, an IBS API
session cookie, an `Authorization` header, or another credential to the
configured base or to a redirect target. The download client shares no
credential, cookie, or connection with an authenticated client of the same
consumer.

### Repository root

A repository root is the validated base followed by `/` and the path segments
that the consumer derives from a validated repository name. Every segment is
non-empty, is neither `.` nor `..`, and matches `[A-Za-z0-9._+-]+`. The
metadata request appends `/repodata/repomd.xml` to the root. Construction is
from validated segments; it never interpolates a raw URL, absolute path,
query, or fragment.

### Artifact location

The `location/@href` of the selected `repomd.xml` entry must be a relative path
with these properties:

- it begins with `repodata/` and contains at least one following segment;
- every segment is non-empty, is neither `.` nor `..`, and matches
  `[A-Za-z0-9._+-]+`;
- it contains no scheme, authority, leading slash, backslash, percent escape,
  query, fragment, control character, or duplicate separator; and
- resolving it against the repository root remains below that exact root.

Absolute URLs and normalized alternatives are rejected rather than repaired.

## HTTP and Redirect Contract

Requests use `Accept-Encoding: identity` so HTTP content coding cannot hide the
bounded repository representation. A response that nevertheless declares a
content coding, as `networking.md` (HTTP Response Compression) defines one,
fails the examination as a content-type failure before its body is read. A
`repomd.xml` response must have base media type `application/xml` or
`text/xml`. An artifact must have a base media type and magic bytes of its
compression ([Compression](#compression)). Media-type parameters are permitted
and ignored after syntactic validation, which takes time linear in the header
length. A compatible media type never substitutes for structural, checksum, or
size validation.

The shared no-redirect default remains in force. A consumer may manually
accept at most one redirect for the artifact, only when all of these
conditions hold:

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
path traversal fails the examination. Generic automatic redirect following is
not compliant with this contract. No credential is sent or forwarded on either
request.

## Repomd Contract

`repomd.xml` must be a complete XML document with root local name `repomd` in
the exact namespace `http://linux.duke.edu/metadata/repo`. Sentinel consumes
only `data` children in that namespace whose exact `type` is the data type
that the consumer reads.

- More than one entry of that type is ambiguous and fails the examination.
- What zero entries mean is defined by the consumer.
- Exactly one entry supplies the artifact.

The selected entry must contain exactly one each of `location`, `checksum`,
`open-checksum`, `size`, `open-size`, and `timestamp` in the repomd namespace.
A consumer may define an outcome from the location alone. It then validates
the `location` first, under [Artifact location](#artifact-location), and,
when that outcome applies, does not request the artifact or validate the
other fields of the entry. Otherwise, the checksum elements
each require one supported `type` and a lowercase or uppercase hexadecimal
value of the exact algorithm length. Size and timestamp values are canonical
unsigned decimal integers with no sign, fraction, or whitespace. Sizes must
satisfy the resource limits below. Missing, duplicate, empty, malformed,
unknown, or conflicting consumed fields fail the examination. Unknown
non-consumed elements or attributes do not change the result.

### Checksums

The accepted checksum names are:

| Repomd name | Algorithm | Use |
|---|---|---|
| `sha512` | SHA-512 | Product repositories of SUSE Linux Enterprise 16, SUSE Linux Micro 6, and SUSE Multi-Linux Manager 5.1 and later |
| `sha256` | SHA-256 | Normal current repositories |
| `sha` | SHA-1 | Verified reachable legacy repositories only |

MD5, missing or unknown algorithm names, malformed hexadecimal values, and
conflicting duplicates are rejected. Both compressed and open checksums are
required and must match the complete actual compressed and decompressed bytes.
SHA-1 here is a transfer/snapshot consistency check under authenticated TLS; it
is not treated as collision-resistant artifact authenticity.

### Compression

The accepted artifact compressions are:

| Compression | Location suffix | Base media types | Magic bytes | Representation |
|---|---|---|---|---|
| gzip | `.gz` | `application/gzip`, `application/x-gzip` | `1f 8b` | Exactly one complete gzip member with a valid header, trailer, CRC, and ISIZE |
| zstd | `.zst` | `application/zstd`, `application/x-download`, `text/xml` | `28 b5 2f fd` | Exactly one complete Zstandard frame (RFC 8878) without a dictionary ID and within the Zstandard window size limit ([Resource and XML Safety](#resource-and-xml-safety)). A frame content size, when the frame declares one, equals the repomd open size, and a frame content checksum, when present, is verified |

The suffix of the last segment of the validated artifact location selects the
row. A location with another suffix fails the examination as a content-type
failure, unless the consumer decides from the location alone ([Repomd
Contract](#repomd-contract)). The base media type and the magic bytes of the
response must both belong to the selected row; otherwise the examination fails
as a content-type failure. The media type never selects the row: the download
front door serves a small zstd artifact itself with a generic media type, and
only its redirect target answers `application/zstd`. Magic bytes, sizes,
checksums, and the complete parse still validate the artifact.

Every consumer accepts every row. A consumer that reads only some
compressions decides that from the location alone, as the IBS pool
examination does (`docs/features/packages/ibs-product-release-detection.md`,
Pool Examination).

An artifact of any other compression fails the examination. Decompression
must reach end of stream and consume all compressed bytes. A second gzip
member, a second or skippable zstd frame, and any trailing data, including
zero padding, fail the examination. Truncation or an interrupted stream never
yields a result. A violation of a representation rule is a `gzip` or `zstd`
failure, the category of the selected row; a decompressed size or checksum
that differs from the repomd declaration remains a size or checksum failure,
and an oversized window a resource-limit failure.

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
| Updateinfo XML depth | 32 |
| Updateinfo total elements | 1,000,000 |
| Updateinfo `update` elements | 50,000 |
| Updateinfo `package` elements | 500,000 |
| Compressed primary | 32 MiB |
| Open primary | 512 MiB |
| Primary XML depth | 16 |
| Primary total elements | 8,000,000 |
| Primary `package` elements | 100,000 |
| Compression ratio of an artifact | 100:1 |
| Zstandard window size | 128 MiB |

For either response of an examination, `repomd.xml` or the artifact, one
non-negative decimal `Content-Length` is accepted when present. Duplicate,
signed, non-decimal, or conflicting values fail the examination. Reject before
body consumption if the value exceeds the applicable transfer limit or, for
the artifact, disagrees with the repomd compressed size. When it is absent,
stream the body and abort on the first byte over the limit. After reading,
actual bytes must equal `Content-Length` when present. The artifact's
compressed and open byte counts must also equal the respective repomd
declarations.

Before decompression, reject a declared open size or a compressed size over
the limits of the artifact's document type, or a declared open-to-compressed
ratio over 100:1. Enforce the same absolute and ratio limits incrementally
while decompressing. A zero-byte compressed artifact is invalid.

Every XML document, `repomd.xml` and the decompressed artifact, is parsed
incrementally. DTDs and entity declarations are rejected; only predefined XML
character entities are accepted. No external entity, schema, XInclude, XSLT,
file, or network resolver is installed. Depth and element counts are enforced
while parsing, and the parser must finalize the complete document. An
overflow, malformed document, unsupported construct, or partial parse is a
data failure of the examination, never a successful non-match.

A Zstandard frame whose window size exceeds its limit fails as a resource-limit
failure before decompression, so the memory of one decompression stays
bounded. The window size of a single-segment frame, which has no window
descriptor, is its frame content size (RFC 8878, Frame Header).

The primary of a Product repository of SUSE Linux Enterprise 16 holds every
build that the Product has received since its first customer shipment, so it
grows with each update. The largest one measured on 2026-12-29 had 292,022,422
open bytes and 3,490,876 elements (External Contract Verification Status); the
primary limits exceed it about 1.8-fold in size and 2.3-fold in elements, and
the largest gzip primary measured on 2026-12-16 about twentyfold. A primary
that outgrows them fails every examination as a resource-limit failure, which
each run logs, until the limits change. The limits stay this low because the
parser can buffer a whole unfinished token, whose size only the open-size
limit bounds.

## Snapshot Consistency

One examination uses this bounded consistency protocol:

1. Fetch and validate `repomd.xml` as R1.
2. Fetch, decompress, checksum, and completely parse the exact artifact
   declared by R1.
3. Fetch and validate `repomd.xml` again as R2 before the consumer uses the
   result.
4. Accept the result only when R1 and R2 have the same identity tuple for the
   selected entry: location, compressed checksum name/value, open checksum
   name/value, compressed size, open size, and timestamp.
5. If the tuple changed or disappeared, discard the result and restart the
   examination once using R2 as the new first metadata snapshot.
6. If the tuple changes or disappears again, the examination fails as a
   snapshot change.

Changes to unrelated repodata entries do not invalidate the snapshot. A
consistency restart is the only permitted second artifact download of one
examination. An examination that ends before it requests an artifact, because
`repomd.xml` answered HTTP 404, has no entry of the data type, or has an entry
from whose location the consumer decides alone, needs no R2.

## Examination Outcomes

An examination ends with exactly one of these outcomes:

| Outcome | Meaning |
|---|---|
| Metadata not found | `repomd.xml` answered HTTP 404; the consumer defines its meaning |
| No entry | A valid `repomd.xml` without an entry of the data type; the consumer defines its meaning |
| Decided from location | A valid `repomd.xml` whose entry has a location from which the consumer decides alone ([Repomd Contract](#repomd-contract)); the consumer defines its meaning |
| Complete | The validated snapshot and the complete parsed result of its artifact |
| Failed | Transport failure, timeout, HTTP 403, another non-success response, unsafe redirect or path, declared content coding or wrong media type, malformed metadata, integrity failure, resource-limit failure, decompression failure, XML failure, or a repeated snapshot change |

A failed examination is never a successful non-match and yields no partial
result. A consumer that defines one of the outcomes above as a failure names
its category. A failure carries one bounded failure category: transport,
timeout, HTTP status (with the status), redirect, unsafe path, content type,
size, checksum, gzip, zstd, XML structure, resource limit, or snapshot changed.
A failure category or a log never includes a response body, XML text, a URL
containing configuration, or a credential.

## Updateinfo Document

The decompressed `updateinfo` document must have root local name `updates` and
no namespace. An `update` element is an advisory. Sentinel permits unknown
non-consumed elements and attributes. The consumer names the advisories that it
considers; it applies the following contract to every one of them:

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
- source entries follow [Source package entries](#source-package-entries).

A malformed advisory is ignored as a whole without invalidating structurally
valid sibling advisories. A malformed XML document or a document-level resource
violation still fails the complete examination.

Exact duplicate references and package entries collapse before matching. An
advisory ID repeated with identical consumed content collapses to one advisory.
If variants with one ID disagree in any consumed status, type, issued,
reference, or package content, every variant under that ID is invalid. Every
`update` element with a valid ID takes part in this comparison, whether or not
the consumer considers it. Duplicate
evidence never multiplies a consumer's results.

### Issued time

`issued/@date` is canonical unsigned decimal Unix seconds: ASCII digits only,
with no sign, fraction, whitespace, timezone text, or fixed digit-count
assumption. It must be non-negative, representable as a UTC datetime, and no
later than the updateinfo `timestamp` from the accepted repomd snapshot.
Malformed or out-of-range issued time invalidates that advisory only.

### Source package entries

A `package` entry whose exact `arch` is `src` or `nosrc` is a **source entry**.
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

After validation, `package/@name` is the source package identity, and the
`src` value without its `src/` or `nosrc/` prefix is its **source RPM file
name**. Missing, malformed, path-unsafe, unsupported, or ambiguous source
metadata invalidates that advisory.

## Primary Document

The decompressed `primary` document must have root local name `metadata` in
the exact namespace `http://linux.duke.edu/metadata/common` (`common` below).
Each of its `package` children in `common` has exactly one `arch` child in
`common`. When the `arch` text is `src` or `nosrc`, the entry is a source
package and is not consumed. Otherwise the entry has exactly one `format`
child in `common`, which has exactly one `sourcerpm` child in the namespace
`http://linux.duke.edu/metadata/rpm`, whose text is a **source RPM file name**:
1 to 255 ASCII characters matching
`[A-Za-z0-9][A-Za-z0-9._+~^-]*\.(src|nosrc)\.rpm`. Unknown non-consumed
elements and attributes do not change the result.

A violation of any rule fails the complete examination; no entry is skipped,
because a skipped entry could hide a package that the repository ships. A
complete examination yields the set of source RPM file names of the binary
packages of the repository.

## Testing Requirements

Implementation tests of the readers must cover:

- the base URL, repository root, artifact path, and the exact one-redirect
  policy, including credential absence on every request;
- repomd namespace and cardinality, the location validated before the other
  fields where a consumer decides from it alone, checksum algorithms, declared
  and actual sizes, R1/R2 equality, one restart, and repeated snapshot change;
- every resource ceiling of each document type, `Content-Length` shape,
  declared content coding, media type, magic, gzip CRC, truncation,
  concatenated members, trailing bytes, ratio overflow, DTD/entity,
  depth/count overflow, parser finalization, and interrupted body;
- the compression row selected by the location suffix: a `.gz` and a `.zst`
  artifact with each accepted media type, a suffix of neither row, a media type
  or magic bytes of the other row, and an artifact whose media type alone
  would suggest another compression;
- Zstandard frames: one frame with and without a declared content size and a
  content checksum, a declared content size that differs from the open size, a
  wrong content checksum, a dictionary ID, a window size over the limit, also
  of a single-segment frame, a second frame, a skippable frame, trailing
  bytes, and truncation, each with its failure category;
- `sha512` checksums beside `sha256` and `sha`, including a value of another
  algorithm's length;
- a long media-type header that cannot match, rejected in time linear in its
  length;
- every outcome of [Examination Outcomes](#examination-outcomes) and its
  failure category;
- malformed, empty-package, duplicate-ID, conflicting-ID, duplicate-reference,
  and duplicate-package advisories, including a conflicting variant that the
  consumer does not consider;
- canonical issued seconds, epoch boundary, and out-of-range and post-metadata
  values;
- exact `src` and `nosrc` entry paths with hyphenated names, malformed
  attributes, and path traversal; and
- the `primary` document: the `metadata` namespace, source and binary entries,
  and a missing, duplicate, empty, or malformed `sourcerpm`.

Contract tests use sanitized representative fixtures of `repomd.xml`,
updateinfo, and primary documents captured from a live verification (External
Contract Verification Status). Hostile malformed upstream payloads, and any
specified failure shape that no live fixture represents, are exercised through
synthetic fixtures. A consumer's own specification defines the tests of its
repository selection and of the meaning of results.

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
in legacy repositories. Each yields the failed examination, the complete
examination, or the invalid advisory defined above.

Sanitized read-only verification on 2026-12-16 of `primary` documents:

- **Metadata.** `repomd.xml` answered HTTP 200 as `application/xml`, with a
  `name` parameter, or `text/xml`, or HTTP 404. Each reachable `repomd.xml`
  had exactly one `primary` entry with an `open-size`; gzip primaries had
  `sha256` or `sha` checksums, and zstd primaries `sha512` or `sha256`
  checksums.
- **Documents.** Sampled primary artifacts answered one same-path 302 to
  `dist.suse.de` and `application/x-gzip`; the largest gzip primary had
  2,355,044 compressed and 23,639,382 open bytes, and the largest ratio was
  about 11.5:1. Six parsed primaries had the `metadata` root in the `common`
  namespace, a `packages` count equal to their `package` entries, depth 5, at
  most 411,637 elements and 5,861 packages, and a non-empty `sourcerpm` on
  every binary entry, with `.src.rpm` and a few `.nosrc.rpm` names.
- **Every gzip primary.** A further check examined all 961 gzip primaries of
  the IBS Product pools under this contract: each answered
  `application/x-gzip`, 324 after one same-path 302 to `dist.suse.de`, and
  each was one complete gzip member with the `metadata` root in the `common`
  namespace, exactly one `arch` per package, and exactly one valid `sourcerpm`
  in one `format` per binary package. The largest had 411,796 elements, 5,861
  packages, and depth 5, and the largest ratio was about 11.5:1. Contract
  fixtures of `repomd.xml` (gzip with `sha256` or `sha`, and zstd) and of a
  reduced primary were retained.

Sanitized read-only verification on 2026-12-29 confirmed an update repository
of SLE 15 SP7 (`repomd.xml` as `application/xml` with a `name` parameter, a
gzip updateinfo with `sha256` checksums). The `product` repositories of SUSE
Linux Enterprise Server 16.0 and SUSE Linux Micro 6.2 hold both `primary` and
`updateinfo` entries, each a zstd artifact with `sha512` checksums; their
updateinfo artifact answers one same-path 302 to `dist.suse.de`, which serves
it as `application/zstd`.

A further sanitized read-only verification on 2026-12-29 examined the Product
repositories of SUSE Linux Enterprise 16, SUSE Linux Micro 6, and SUSE
Multi-Linux Manager 5.1 and later:

- **Metadata.** 99 `SUSE:Products:` repositories of 27 Products: 95 answered
  `repomd.xml` with HTTP 200 as `application/xml` with a `name` parameter, and
  the 4 of one beta Product HTTP 404. Each reachable `repomd.xml` had exactly
  one `primary` entry, a zstd artifact with `sha512` checksums; 79 had one
  `updateinfo` entry of the same form, and the others, of SUSE Linux
  Enterprise Base Container Images, SUSE Package Hub, and one beta Product,
  none. A zstd primary of a Multi-Linux Manager client-tools pool of an IBS
  Product had `sha256` checksums. Gzip update and pool repositories of IBS
  Products, also of SUSE Multi-Linux Manager 5.2, were unchanged.
- **Media types.** Large artifacts answered one same-path 302 to
  `dist.suse.de`, which served them as `application/zstd`. The download front
  door served small artifacts itself with HTTP 200, as
  `application/x-download` with a `name` parameter, or, for that client-tools
  primary, as `text/xml`; small gzip artifacts as `application/x-gzip` with a
  `name` parameter.
- **Frames.** The 17 zstd artifacts examined, primaries and updateinfo
  documents of nine repositories, started with `28 b5 2f fd` and a frame
  header without a dictionary ID, a declared content size, or a content
  checksum; the 13 whose window was decoded declared 4 MiB. The 13 artifacts
  of seven repositories that were decoded frame by frame were each one frame
  without trailing bytes. For nine artifacts of five repositories, the
  compressed and decompressed bytes matched the repomd sizes and `sha512`
  checksums.
- **Sizes.** The largest primary, of SUSE Linux Enterprise Server 16.0 for
  aarch64, had 7,847,615 compressed and 292,022,422 open bytes, depth 5,
  3,490,876 elements, and 17,455 packages; the highest ratio was 48.9:1. The
  largest updateinfo had 1,810,956 compressed and 16,934,432 open bytes,
  depth 6, 92,867 elements, 1,924 advisories, and 20,173 package entries.
- **Documents.** The primaries had the `metadata` root in the `common`
  namespace and one valid `sourcerpm` on every binary package. The
  updateinfo documents of four Products had no duplicate advisory ID, a
  canonical `src` path on every source entry, and issued times no later than
  their repomd timestamp; some advisories, also of type `security`, had an
  empty `references`, which makes them invalid.

No hostile upstream document was observed. Hostile documents are defined
failure shapes, not claims about current repository policy. A change to a
reader of these responses freshly verifies representative live responses and
retains sanitized fixtures as required by `docs/conventions.md` (External
Integration Contract Verification). A live response that contradicts a consumed
field is a specification gap, resolved in this specification before the
reader changes; it does not authorize fallback behavior.

## Cross-references

- `docs/features/packages/ibs-product-release-detection.md` — the repositories
  read for IBS Products and the meaning of their results
- `docs/features/packages/git-product-release-detection.md` — the repositories
  read for the Products of Git tracks and the meaning of their results
- `docs/features/integrations/ibs-integration.md` — overview of the
  anonymous download boundary beside the authenticated IBS API
- `docs/features/platform/networking.md` — shared HTTP/TLS defaults, response
  content coding, and the narrow redirect exception
- `docs/configuration.md` — `IBS_DOWNLOAD_BASE_URL` operator reference
- `docs/data-sources.md` — the IBS source entry and its download front door
- `docs/conventions.md` — External Integration Contract Verification
