# Git Track-Level Release Detection

## Purpose

Observe how the fix of a Ticket's CVE progresses in the Git tracks of the
Ticket. One detector reads the package sources and the pull requests on
`src.suse.de` and establishes three facts for each track:

- the pull requests that carry the fix;
- `TicketPackageTrack.delivery_status`; and
- `TicketPackageTrack.status = FIXED`.

For IBS tracks, `ibs-submission-tracking.md` and
`ibs-track-release-detection.md` establish the same facts from separate
sources. For Git tracks one source proves both dimensions, so one document and
one detector own them. Each dimension is still derived by its own rule and is
never an input to the other.

The detector does not observe whether a Product ships the fix. That is the
subject of `git-product-release-detection.md`: a track can be `RELEASED` for
some days while its Products still wait for publication.

## Scope

The detector selects every `TicketPackageTrack` that satisfies all of these
conditions:

- `workflow_type = git`;
- the parent Ticket is active (`New`, `Analysis`, or `Analyzed`) and has a CVE;
  and
- the track is not settled.

A track is **settled** when its `delivery_status` is `RELEASED`, its `status`
is neither `ANALYSIS` nor `AFFECTED`, and none of its pull requests is `open`.
Nothing that the detector could observe would change its delivery or its
affectedness.

The restriction to active Tickets, the omission of settled tracks, and the
observation of excluded, ineligible, and non-actionable records follow the
shared rules of `package-model.md` ([Strict workflow
applicability](package-model.md#strict-workflow-applicability)). No codestream
is named in code or configuration. A codestream that SMELT returns for the
first time is observed like every other one.

The detector never creates a CVE, a Ticket, a package, a track, or a Product
occurrence, and never changes Product release evidence.

## How a Fix Reaches a Codestream

1. The maintainer opens a **package pull request** in the repository of the
   package, for example `pool/curl`. Its base branch has the name of the
   codestream branch, for example `slfo-1.2`.
2. The maintenance update team opens a **codestream pull request** in the
   repository of the codestream, for example `products/SLFO`, with the same base
   branch. It moves the package submodule to the new commit, and its body names
   each package pull request on a line `PR: pool/curl!27`.
3. Both merge, normally within seconds. The codestream branch now contains the
   fix.

A codestream repository can also hold its packages as ordinary directories
instead of submodules. A fix then needs only a pull request in the codestream
repository.

## Sources of a Track

### Codestream Location

`TicketPackageTrack.reference` is the codestream name that SMELT returned, for
example `SUSE:SLFO:1.2`. Its repository and branch are not stored: every
invocation reads them from SMELT ([External Contract](#external-contract),
Codestream lookup), so a changed location takes effect at the next run.

SMELT returns the location as
`https://src.suse.de/{owner}/{repository}#{branch}`. Sentinel accepts exactly
this form: the scheme `https`, the host `src.suse.de` without a port or user
information, two non-empty path segments, no query, and a non-empty fragment.
Each path segment consists of ASCII letters, digits, `_`, `.`, and `-` and is
neither `.` nor `..`, as `src.suse.de` names its owners and repositories. The
fragment is printable ASCII without whitespace or `#` and is neither `.` nor
`..`. The restriction also guarantees that the access token never reaches
another host.

The commit that the branch points to is read once per codestream and
invocation. Every later read of that codestream uses this commit, so all tracks
of one invocation see the same state.

### Package Location

The entry named exactly `TicketPackage.package_name` at the root of the
codestream repository decides where the sources of the package are:

| Entry | Package repository | Commit | Directory |
|---|---|---|---|
| Submodule | The submodule address, resolved against the address of the codestream repository | The commit of the submodule | Repository root |
| Directory | The codestream repository itself | The codestream commit | The directory |

The submodule address is authoritative, because a repository name can differ
from the package name: the package `libxml++` is in `pool/libxml__`. A resolved
address must again have the host `src.suse.de` and exactly an owner and a
repository, under the same segment rules; a `.git` suffix is removed. A
relative address is resolved as Git resolves it: `../../pool/curl` in
`products/SLFO` is `pool/curl`.

### Changelog Entries

The changelog of a package at one commit consists of every file in the package
directory whose name ends in `.changes`. Files with the same content are read
once: a kernel source holds the same changelog under 12 names.

A line of at least 60 hyphens separates two **entries**. An entry is the text
between two separators, or between a separator and the start or end of the
file, without surrounding whitespace; empty text is no entry, and equal entries
count once. An entry **names** a CVE when it contains the canonical CVE ID, in
upper case and not followed by another digit. Text that is not valid UTF-8 is
decoded with replacement characters, because old entries use other encodings
and a CVE ID is ASCII.

The **entry count** of a CVE in one package state is the number of entries that
name it.

### Tracks That Serve the Same Products

Two Git tracks of one package can serve the same Product. SUSE Linux Micro 6.0
receives most packages from `SUSE:SLFO:1.0` and, for older updates, from
`SUSE:ALP:Source:Standard:Core:1.0`; the kernel fixes of SUSE Linux Micro 6.0
and 6.1 land only in `SUSE:SLFO:Kernel:1.0`, although SMELT also lists the
kernel under two other codestreams.

Another Git track of the same `TicketPackage` **covers** a track when its set
of Products contains every Product of that track. Both sets come from the
persisted `TicketPackageProduct` rows, whatever their exclusion markers.

The **sources** of a track are its own codestream and the codestreams of all
tracks that cover it. A fix in any source counts for the track, because every
Product of the track receives the package from that source too. Two tracks with
the same Products cover each other. For the same reason, the Products of the
covering tracks are sibling Products of the track's Product occurrences in
`git-product-release-detection.md` (Track Advisories).

### Source Results

Each source of a track has one result:

| Result | Condition |
|---|---|
| Observed | The package location was resolved, and its changelog was read |
| Unobservable | SMELT does not know the codestream (`codestream_unknown`); its location is missing, or the location, a submodule address, or the type of the package entry has another form than the accepted ones (`unsupported_repository`); the codestream does not contain the package (`package_absent`); or the package has no `.changes` file (`changelog_absent`) |
| Failed | A request failed, or a response did not satisfy the [External Contract](#external-contract) |

An unobservable source is a stable property of the upstream data and not an
error. It is logged once per codestream and package in every invocation.

The reasons differ in what they prove. With `package_absent` and
`changelog_absent`, the source certainly holds no evidence. With
`codestream_unknown` and `unsupported_repository`, Sentinel cannot tell; such a
source is an **unknown source**.

## Evidence

### Fix in the Codestream

The Ticket CVE is **fixed in a source** when its entry count at the codestream
commit is at least 1.

The changelog is the evidence, not the `_patchinfo` file of an update. Most
fixes of a new codestream have no `_patchinfo`, because the fix was already in
the sources from which the codestream was created. A `_patchinfo` also names
its CVEs for the complete update, not for each of its packages.

The **fix count** of a track is the highest entry count among its observed
sources. The counts are not added: two branches can describe the same fix in
different entries.

### Pull Requests

Pull requests are identified by their repository and number.

A pull request **addresses** the Ticket CVE when the entry count at its head
commit is higher than at its merge base. The comparison uses the package
directory of the source. A second fix for the same CVE therefore also counts,
and a pull request that only carries older entries does not.

The detector determines the pull requests of the track over all its observed
sources together:

1. **Open pull requests.** In each source, every open pull request of the
   package repository whose base branch is the codestream branch, and that
   addresses the CVE. A draft counts like any other open pull request.
2. **Merged pull requests.** Only when this observation changes the track to
   `RELEASED` or `FIXED`: in each source, among the 50 most recently updated
   closed pull requests with that base branch, every one that merged since the
   track was created and addresses the CVE. This finds a pull request that
   opened and merged between two runs.
3. **Stored pull requests.** Every pull request that is stored for the track as
   `open`, and that step 1 found in no source, is read again. When it is now
   merged or closed, its state is updated. When it no longer exists, or when it
   is still open, its row is deleted: it no longer addresses the CVE, has
   another base branch, or belongs to a codestream that is no longer a source of
   the track. In two cases the row of an open pull request is kept: when the
   comparison is not possible (below); and when the track has an unknown source,
   and the repository and base branch of the pull request belong to no observed
   source, because it can then belong to the unknown one.
4. **Codestream pull requests.** Only for a package that is a submodule: the
   pull requests of the codestream repository that have the codestream branch as
   base branch and name an open or merged package pull request of the track on a
   `PR: {repository}!{number}` line. An open or merged one is recorded; a closed
   one only updates an existing row. Step 3 then applies to the stored ones that
   this step did not find.

Steps 1 to 3 find package pull requests. When the package is a directory, they
find codestream pull requests, and step 4 does not apply.

When `src.suse.de` no longer serves the head commit or the merge base of a pull
request that step 1 or 2 compares (HTTP 404), the comparison is not possible:
no new row is created for it, and the track does not fail. The same applies
when the package is a directory, and the package entry at the head commit or
the merge base is absent or is not a directory, for example because the pull
request turns the directory into a submodule. The package entry at each commit
is read with the same request as the package files.

## Data Model

### GitTrackPullRequest

One pull request that addresses, or addressed when it was last observed, the
CVE of one track.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | UUID | PK | Local identifier (UUIDv7) |
| `ticket_package_track_id` | UUID | FK(`ticket_package_track.id`) ON DELETE RESTRICT, NOT NULL | The track |
| `pull_request_type` | VARCHAR(20) | NOT NULL | `package` or `codestream`; `GitPullRequestType` |
| `repository` | VARCHAR(255) | NOT NULL | Owner and repository, as `src.suse.de` returns them, for example `pool/curl` |
| `number` | INTEGER | NOT NULL, positive | Number of the pull request in its repository |
| `state` | VARCHAR(20) | NOT NULL, CHECK | `open`, `merged`, or `closed`, which means closed without a merge; `GitPullRequestState` |
| `upstream_created_at` | TIMESTAMPTZ | NOT NULL | When the pull request was opened |
| `upstream_closed_at` | TIMESTAMPTZ | nullable | When it was merged or closed; `NULL` exactly while it is `open` |
| `created_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Local row creation time |
| `updated_at` | TIMESTAMPTZ | NOT NULL, DEFAULT | Local row update time |

The combination `(ticket_package_track_id, repository, number)` is unique.

A row belongs to one track. One pull request can therefore have several rows,
for the tracks of several Tickets or for two tracks with the same Products.
Each row is written only under the lock of its own Ticket, so no transaction
depends on a row of another Ticket.

Only `open` rows are ever deleted, by step 3 of [Pull
Requests](#pull-requests). Merged and closed rows are kept. A closed pull
request can be reopened; its row becomes `open` again as long as the track is
in scope. No author, reviewer, title, body, branch name, or commit is stored.

### Fix Evidence Count

`TicketPackageTrack.fix_evidence_count` is the highest fix count that the
detector observed while the track was `FIXED`, whoever had set that status, and
`NULL` when there was none. It is operational state: only the detector writes
it, it appears in no API response, and it creates no audit event.

It preserves the correction of an analyst. When an analyst finds that a fix is
incomplete and returns the track from `FIXED` to `AFFECTED`, the changelog still
names the CVE. Without the stored count, the next run would undo the correction.
With it, the detector sets `FIXED` again only when the fix count has become
higher, which normally means that a later changelog entry names the CVE.

The count is not stored for `NOT_AFFECTED` and `WONT_FIX`. An analyst who
returns such a track to `AFFECTED` has not judged the fix, so the evidence still
applies.

## Derivation

A **complete** observation of a track has no failed source and at least one
observed source. It derives two independent results.

**Delivery**, in this order:

1. `RELEASED`, when the fix count is at least 1.
2. `IN_PROGRESS`, when a pull request of the track is `open` or `merged`. A
   merged one whose fix the codestream does not contain yet is still on its way.
3. `PENDING` otherwise.

**Affectedness**: request `FIXED` when the fix count is higher than
`fix_evidence_count`, where `NULL` counts as 0. No other status is ever
requested.

The transitions follow `package-model.md`
([Automatic Transitions](package-model.md#automatic-transitions)): `RELEASED`
is irreversible, `FIXED` replaces only `ANALYSIS` and `AFFECTED`, and
`PENDING` replaces `IN_PROGRESS` only after a complete observation. A pull
request that is closed without a merge therefore returns the track to
`PENDING`, unless another one establishes progress.

An observation that is not complete changes nothing:

| Observation | Condition | Effect |
|---|---|---|
| Unobservable | Every source is unobservable | None. The track keeps its state, and an analyst decides it |
| Failed | At least one source failed | None. A later run observes the track again |

## Shared Reconciliation

Every trigger uses the same operation, limited to the tracks that the trigger
concerns:

```python
async def reconcile_git_track_releases(
    track_ids: Collection[UUID],
) -> Sequence[GitTrackReleaseOutcome]:
```

It accepts any set of tracks, applies [Scope](#scope) to them, and returns for
each selected track exactly one result: `created`, `updated`, `no_op`, or
`failed`. Its remaining parameters, such as the HTTP client and the metric
hooks, are implementation choices.

### Algorithm

1. In one read-only transaction, select the tracks and read their **snapshot**:
   the Ticket CVE, the package name, the reference, `created_at`, `status`,
   `delivery_status`, `fix_evidence_count`, the pull request rows, and the
   sources of each track. Close the transaction before the first request.
2. For each track, read its sources ([Sources of a Track](#sources-of-a-track))
   and its pull requests ([Pull Requests](#pull-requests)). Within one
   invocation, each location, package state, pull request list, and pull request
   is read at most once and is used for every track that needs it. A failed read
   fails every track that needs it.
3. When the observation is complete, apply it in one transaction for the track
   ([Local Outcome](#local-outcome)).

No network request, Redis command, or task publication occurs while a Ticket
lock is held. Each track has its own transaction, so a failed track never rolls
back another one.

### Local Outcome

1. Lock the parent Ticket and reload the track with its pull request rows.
2. When the Ticket is no longer active, or the track is no longer a Git track of
   the same package, codestream, and CVE, roll back. This is a successful stale
   no-op.
3. When `delivery_status`, `fix_evidence_count`, or the pull request rows
   differ from the snapshot, another invocation has observed the track in the
   meantime. When the stored state already equals the result of this
   observation, the track is a `no_op`. Otherwise roll back and fail it with
   `concurrent_update`, because this observation can be the older one.
4. Insert, update, and delete the pull request rows, so that they equal the
   result of [Pull Requests](#pull-requests).
5. Request the derived delivery through
   `package_service.set_track_delivery_status()`. `RELEASED` from `PENDING`
   applies both forward transitions. When the persisted value is `RELEASED`,
   request nothing.
6. When the affectedness rule requests `FIXED`, call
   `package_service.set_track_status()` with `FIXED` and
   `acting_user_id = None`. A track that has become final in the meantime is a
   protected no-op.
7. When the track is now `FIXED` and the fix count is higher than
   `fix_evidence_count`, store it.
8. Flush, and commit once. Record the result and the metrics of the track after
   the commit.

All writes of a track commit or roll back together. There is no post-commit
effect: `set_track_status()` registers a Ticket convergence only for a Ticket
that leaves `Resolved`, and step 2 admits only an active Ticket.

A commit that the database definitely rejected fails the track. An ambiguous
commit, whose outcome is unknown, ends the invocation; the track receives no
result.

### Trusted Observation Application

`apply_git_track_observation()` applies one complete observation that its
caller supplies, without a network request. Its only caller is the example
dataset loader (`docs/features/platform/example-dataset.md`), and a structural
test verifies it.

```python
async def apply_git_track_observation(
    db: AsyncSession,
    *,
    track_id: UUID,
    observation: GitTrackObservation,
) -> Literal["created", "updated", "no_op"]:
```

`observation` holds the fix count and the complete set of pull requests of the
track after the observation, with their stored fields; a stored `open` row that
the set does not contain is deleted. In the caller's transaction, the function
locks the Ticket, reloads the track, applies the guards below, derives the
results ([Derivation](#derivation)), performs steps 4 to 7 of
[Local Outcome](#local-outcome), and flushes. It never commits or rolls back.

It returns `created` when it inserted a pull request row; `updated` when it
inserted none, but changed or deleted one, or changed `delivery_status` or
`status`; and otherwise `no_op`. The same observation applied again returns
`no_op`.

It raises `ValueError` before any write when the track does not exist, its
workflow is not `git`, its Ticket is not active or has no CVE, the fix count is
negative, a pull request violates the constraints of
[GitTrackPullRequest](#gittrackpullrequest), or the set lacks a stored `merged`
or `closed` row. Database exceptions propagate, and the caller rolls back. It
creates no audit event of its own.

## Triggers

| Trigger | Tracks |
|---|---|
| Nightly run of `detect_git_track_releases` | All tracks in [Scope](#scope). It is the permanent recovery owner |
| Ticket convergence, automatic or through `POST /api/v1/tickets/{ticket_id}/rerun-reactivation` | The Git tracks of that Ticket, through `catch_up()` |
| Package addition that creates at least one Git track | The Git tracks of that Ticket, through `catch_up()` |
| Pull request event on the RabbitMQ bus | The tracks that the event selects ([RabbitMQ Pull Request Acceleration](#rabbitmq-pull-request-acceleration)) |

A fix that merged before the Ticket existed is found by the first observation,
because the current changelog names it.

After `add_package_to_ticket()` commits at least one new Git track, it
registers one best-effort post-commit invocation of
`run_catch_up("detect_git_track_releases", ticket_id)`. A failed publication is
logged and does not roll back the addition; the nightly run recovers it. A
package unit of Ticket convergence registers none, because the convergence
publishes the complete catch-up roster after all its package units
(`package-service.md`, `run_ticket_convergence()` workflow).

`catch_up(ticket_id, session)` follows the shared contract for a fetcher that
is not a CVE fetcher (`docs/features/platform/fetcher-infrastructure.md`,
Per-Ticket Catch-Up). It returns silently when the Ticket does not exist or no
track is in scope. When every selected track fails, it raises `FetcherError`
with the message `"All {failed} Git track release checks failed"`.

### RabbitMQ Pull Request Acceleration

`src.suse.de` publishes its pull request events on the RabbitMQ bus of IBS. The
IBS RabbitMQ consumer receives those of the bound organizations and validates
them (`../integrations/ibs-rabbitmq-integration.md`, Pull Request Events),
which also owns acknowledgment, failure accounting, and the consumer
lifecycle. An event is a wake-up hint, not evidence. Its validated **event
identity** is:

- the pull request: the repository `{owner}/{name}` and the number;
- the base branch; and
- the **named repositories**: the repositories of the `PR:` lines of the body
  ([External Contract](#external-contract), Search) that the consumer
  accepts.

Nothing else of the event is used. In particular, its state, its merge
fields, and its commits are never compared with stored state: the
reconciliation reads the current state of every pull request from
`src.suse.de`.

**Selection.** A repository **matches** a package when its name, the part after
the owner, equals the package name with every `+` replaced by `_`, without
regard to letter case, as `src.suse.de` names package repositories
([Package Location](#package-location)).
In one read-only transaction, the handler selects the tracks in
[Scope](#scope) that satisfy at least one condition, and closes the
transaction before the first request:

1. **Stored pull request**: a row of the track has the repository of the
   event, without regard to letter case, and its number.
2. **Package pull request**: the event repository matches the package of the
   track.
3. **Codestream pull request**: a named repository matches the package of the
   track.

A track that condition 1 selects is kept whatever the base branch, so a
retargeted, closed, or merged pull request updates its rows. A track that only
condition 2 or 3 selects is a **candidate**. For every source of every
candidate, the handler reads the codestream location from SMELT
([External Contract](#external-contract), Codestream lookup), at most once per
codestream during the selection and only when candidates exist; the
reconciliation then reads the locations again, like every invocation. It keeps
a candidate when one of its sources has an accepted location whose branch
equals the base branch exactly, and, when only condition 3 selected the
candidate, whose repository also equals the event repository without regard
to letter case. A source without a location keeps no candidate. A failed
lookup fails the selection, and no reconciliation runs, not even for the
tracks of condition 1. Selection makes no request to `src.suse.de`.

The conditions decide only which tracks are observed again. A wrong match, for
example of a repository that is not the package's submodule, costs one
observation and changes nothing that the current state does not prove.

**Reconciliation.** An empty selection makes the event irrelevant. Otherwise
the handler invokes the [Shared Reconciliation](#shared-reconciliation) for the
selected tracks, inline in the consumer process:

- with the consumer's process-wide HTTP client and `SUSE_GIT_TOKEN`;
- with no request delay, no metric hook, and no fetcher name; and
- with the HTTP 401 policy of a catch-up: the current and all remaining tracks
  fail without further requests.

A selected track that has left Scope when the reconciliation reads its
snapshot, for example because its Ticket was resolved in the meantime,
receives no result; it is neither a success nor a failure of the event.

The consumer never publishes a task, and it needs no restricted mode, because
the reconciliation registers no post-commit effect ([Local
Outcome](#local-outcome)). Every result is exactly what the nightly run would
produce from the same upstream state, so a duplicate, late, or out-of-order
event is an idempotent observation, and a lost or failed event leaves its
tracks to the nightly run, which stays the permanent recovery owner
(`package-model.md`, Acceleration and permanent recovery ownership).

## External Contract

All `src.suse.de` requests are `GET` requests to the Gitea API below
`https://src.suse.de/api/v1`. This origin is a constant, not a setting. The
header `Authorization: token {SUSE_GIT_TOKEN}` authenticates them, because the
API refuses anonymous reads. The token needs only read access to repositories
and issues. The SMELT request is anonymous.

Requests use the shared HTTP client with its defaults
(`docs/features/platform/networking.md`): transport retries, no redirects, and
the shared trust store. The `Authorization` header is set on each
`src.suse.de` request and never as a default of the client, because the same
client sends the anonymous SMELT requests.

| Operation | Request | Consumed |
|---|---|---|
| Codestream lookup (SMELT) | `{SMELT_API_URL}/experimental/v2/maintained/?codestream_name={reference}&include_reactive_ltss=true&include_eol=true&page=1&page_size=1` | `status`, `data.results[].codestream.name`, `.type`, `.url` |
| Branch | `/repos/{owner}/{repository}/branches/{branch}` | `commit.id` |
| Package entry | `/repos/{owner}/{repository}/contents/{package}?ref={commit}` | Submodule: an object with `type` = `submodule`, `sha`, `submodule_git_url`. Directory: a list, as in the next row |
| Package files | `/repos/{owner}/{repository}/contents?ref={commit}` | `[].type`, `[].name`, `[].path`, `[].sha` |
| Changelog file | `/repos/{owner}/{repository}/raw/{path}?ref={commit}` | The file content |
| Pull request list | `/repos/{owner}/{repository}/pulls?state={open\|closed}&base_branch={branch}&sort=recentupdate&limit=50&page={n}` | The fields of the next row in each item, and the header `X-Total-Count` |
| Pull request | `/repos/{owner}/{repository}/pulls/{number}` | `number`, `state`, `merged`, `created_at`, `closed_at`, `merge_base`, `head.sha`, `base.ref`, `base.repo.full_name` |
| Codestream pull request search | `/repos/issues/search?type=pulls&owner={codestream owner}&state=all&q={repository}!{number}&limit=50&page={n}` | `[].number`, `[].body`, `[].repository.full_name`, and the header `X-Total-Count` |

Rules for the responses:

- **Values.** Every path segment and query value is percent-encoded. A commit is
  40 or 64 lowercase hexadecimal characters, because a repository uses SHA-1 or
  SHA-256. The only exception is `merge_base` of a pull request that was closed
  without a merge: it can be empty, and it is then not used, because such a
  pull request is never compared. Times carry an offset and are converted to
  UTC. A pull request with `state = closed` is `merged` when `merged` is true,
  and `closed` otherwise.
- **Codestream lookup.** The result must name the requested codestream with the
  type `SLFO`. An empty result means that SMELT does not know the codestream. A
  missing, null, or empty `url` is a missing location
  ([Source Results](#source-results)) and not an invalid response.
- **Lists.** Open pull requests and search results are read page by page until
  the number of items reaches `X-Total-Count`. A list that changes while it is
  read is a failure: it ends earlier, for example because a pull request was
  closed between two pages; its `X-Total-Count` changes; or a pull request
  appears twice, because an update between two pages moved it. Of the closed
  pull requests, only the first page is read.
- **Search.** The search proposes candidates. A candidate counts only when its
  repository is the codestream repository, its body has the exact `PR:` line,
  and the pull request, read by number, has the codestream branch as base
  branch. Repository names are compared without regard to letter case, as
  `src.suse.de` treats them. A **`PR:` line** is a line of a body that,
  without surrounding whitespace, is exactly `PR: {repository}!{number}`,
  where `{repository}` contains no whitespace and no `!`, and `{number}` is a
  positive decimal integer without a leading zero; lines are separated by
  line feeds.
- **HTTP 404.** For the package entry, it means that the codestream does not
  contain the package. For a stored pull request, it means that the pull request
  no longer exists. A redirect means the same there: the repository was renamed,
  and step 1 finds the pull request under the new name. For the head commit or
  merge base of a pull request, see [Pull Requests](#pull-requests). For every
  other request, it is a failure.
- **Invalid responses.** A body that is not valid JSON, a missing or wrongly
  typed consumed field, a missing `X-Total-Count`, a number above 2147483647, a
  repository name longer than 255 characters, and an inadmissible character in
  a stored value (`docs/conventions.md`, External String Admissibility) are
  failures.

### Verification Status

Verified live and read-only on 2026-12-28, with Gitea 28.5.0 and SMELT
v3.103.1:

- every field, parameter, and header of the table, for submodules in SHA-1 and
  SHA-256 repositories and for package directories;
- the codestream lookup for all 21 Git codestreams of the maintained sweep,
  and an empty result for an unknown name;
- HTTP 404 for an unknown branch, commit, path, repository, and pull request,
  and HTTP 401 for an invalid token;
- the base branch of package pull requests, which equals the codestream branch
  in SLFO, SLFO Kernel, and Multi-Linux Manager, but not in
  `SUSE:ALP:Source:Standard:Core:1.0` ([Known Limitations](#known-limitations));
- the search, which found the right codestream pull request in 60 of 60 cases;
  and
- an empty `merge_base` in 2 pull requests that were closed without a merge,
  and in none of 195 open and 449 merged ones.

Not verified: the responses for a renamed repository and for a deleted pull
request.

An end-to-end run on 2026-12-30, against a throwaway database and read-only
toward every external source, with eight Tickets of released CVEs in the 11
Git codestreams whose packages carry CVE fixes, set `FIXED` and `RELEASED` on
every track whose sources' changelog names the CVE, on package addition and
without further changes. This included the
`SUSE:ALP:Source:Standard:Core:1.0` track of SUSE Linux Micro 6.0, whose own
changelog does not name the CVE, through the covering `SUSE:SLFO:1.0` track,
and a kernel track whose own codestream does not contain the package, through
`SUSE:SLFO:Kernel:1.0`. A second run changed nothing.

The evidence rules were checked against published data on the same day. Of
58,369 pairs of an update and a CVE in the `_patchinfo` files of six
codestreams, the changelogs of the updated packages did not name 140 (0.24%).
Of 2,506 random pairs of a package and a CVE that a changelog names, and for
which SUSE publishes a VEX status, 2,413 were fixed, 83 had a merged update
that was not published yet, 9 were not affected, and 1 was still affected
without a known update.

## Fetcher: detect_git_track_releases

### Properties

| Property | Value |
|---|---|
| Fetcher name | `detect_git_track_releases` |
| Class name | `DetectGitTrackReleases` |
| Base class | `BaseFetcher`. It clones no repository, so it needs neither the Git worker nor `BaseGitFetcher` |
| Description | Reconcile pull requests, delivery, and fixes of the Git tracks of active Tickets |
| Schedule | `30 3 * * *` (daily at 03:30 UTC) |
| Source | `src.suse.de` (Gitea API), and SMELT for the location of each codestream |
| Scope | Git tracks that are not settled, of active Tickets with a CVE |
| Auth | Access token (`SUSE_GIT_TOKEN`); a non-empty token that is not printable ASCII without whitespace fails application startup (`docs/conventions.md`, Secret Field Typing). SMELT is anonymous |
| `participates_in_catch_up` | `True` |
| Custom settings | No |
| Cursor | None |
| `default_request_delay` | 0 s; no rate limit is documented |

The request delay (`docs/features/platform/fetcher-infrastructure.md`, Request
Delay) separates all requests of an invocation, including those to SMELT. A
catch-up applies the class `default_request_delay`. The detector never waits
while it holds a Ticket lock.

### Execution

1. Raise `FetcherError("SUSE_GIT_TOKEN not configured")` when the token is empty
   or unset. A catch-up checks this only after it has found a track in scope.
2. Run the [Shared Reconciliation](#shared-reconciliation) for all tracks in
   [Scope](#scope).
3. Return normally after every track has been attempted. `BaseFetcher` derives
   the run status from the metrics.

A run stores no progress and has no first-run or long-gap behavior: every run
reads the current state.

**Run time (accepted limitation).** A pair of package and codestream needs at
least four requests, and every open pull request of the package up to four
more. On 2026-12-28 the median request took 0.16 seconds, so 2,000 pairs need
at least 21 minutes. An operator can raise `FetcherConfig.run_timeout`
(`docs/features/platform/fetcher-operations.md`). Tracks that were committed
before a timeout stay committed.

### Error Handling

| Failure | Behavior |
|---|---|
| `SUSE_GIT_TOKEN` is empty or unset | The run or the catch-up fails before the first request |
| HTTP 401 from `src.suse.de` | A run ends with `FetcherError("SUSE Git rejected the access token")`, because every later request would fail too. In a catch-up and on the event path, the current and all remaining tracks fail without further requests |
| Transport error, timeout, or another HTTP status after the shared retries, or an invalid response | Every track that needs the read fails |
| `concurrent_update`, a local transaction that failed or was rejected at commit, or any other exception before the commit | That track fails and is rolled back |
| Ambiguous commit, cancellation, `SoftTimeLimitExceeded`, or `MemoryError` | The exception ends the invocation, and the current track receives no result |
| The tracks cannot be selected | `FetcherError("Failed to enumerate Git track release candidates")` |

A failed track keeps its state, and the next nightly run observes it again. No
retry, checkpoint, or failure record is added for it.

### Metrics

The work unit is one selected track.

| Metric | Exact behavior |
|---|---|
| Selected | Each track in [Scope](#scope), once. Settled tracks, IBS tracks, and tracks of inactive or CVE-less Tickets are excluded before selection |
| Succeeded | `record_succeeded()` once for every `created`, `updated`, and `no_op` result, including an unobservable track, a stale no-op, and a change of only `fix_evidence_count` |
| Failed | `record_failed()` once for every `failed` result, however many reads failed |
| Created | `record_created()` once when the committed transaction inserted at least one pull request row |
| Updated | `record_updated()` once when it inserted none, but changed or deleted one, or changed `delivery_status` or `status` |

### Structured Logs

| Event | Level | Fields |
|---|---|---|
| `git_track_release_source_unobservable` | WARNING | `codestream`, `package_name`, `affected_track_count`, `reason_category` |
| `git_track_release_track_failed` | WARNING | `ticket_id`, `track_id`, `package_name`, `codestream`, `reason_category`; `fetcher_name` except on the event path; `http_status` when the reason is `http_status` |
| `git_track_release_track_stale` | INFO | `ticket_id`, `track_id`, `package_name`, `codestream` |
| `git_track_release_run_completed` | INFO | `selected`, `created`, `updated`, `no_op`, `failed`; `ticket_id` in a catch-up |
| `git_track_release_catch_up_dispatch_failed` | WARNING | `ticket_id`, `fetcher_name`, `cause` (the exception class name) |

`reason_category` of a failure is one of `transport`, `http_status`,
`unauthorized`, `invalid_response`, `concurrent_update`,
`invalid_delivery_transition`, `database`, and `unexpected`. The reasons of an
unobservable source are those of [Source Results](#source-results).

## Public API

### List Pull Requests

```http
GET /api/v1/tickets/{ticket_id}/pull-requests
```

**`Access: Authenticated`**

Returns the pull requests that carry the fix of the Ticket CVE in the Git
tracks of the Ticket. For its IBS tracks, the submission and release requests
have their own endpoints
([ibs-submission-tracking.md](ibs-submission-tracking.md#public-api)).

One item is one pull request of one track. A pull request that counts for two
tracks appears once for each of them. Items are returned whatever the status of
the Ticket and the affectedness, exclusion, or actionability of the track.

The service selects the rows through the parent Ticket, constrained by the
canonical visibility predicate of `docs/features/identity/rbac.md`, in the same
database view that supplies the items and `meta.total`. A missing and an
inaccessible Ticket both return `404 TICKET_NOT_FOUND`.

**Query parameters**: `page` (default 1) and `per_page` (default 20, maximum
100), and:

| Parameter | Type | Semantics |
|---|---|---|
| `package_name` | string | Exact, case-sensitive package name |
| `codestream_name` | string | Exact, case-sensitive track reference |
| `pull_request_type` | string | `package` or `codestream` |
| `state` | string | `open`, `merged`, or `closed` |
| `sort_by` | string | `upstream_created_at` (default) or `upstream_closed_at` |
| `sort_order` | string | `asc` or `desc` (default) |

All parameters are optional, and filters combine with AND. Invalid enum values
follow `docs/api-spec.md` (Enum Filter Validation). `upstream_closed_at` is
nullable (Nullable Sort Field Ordering there).

**Response: 200**

```json
{
  "data": [
    {
      "id": "00000000-0000-7000-8000-000000000201",
      "pull_request_type": "package",
      "package_name": "example-package",
      "codestream_name": "SUSE:SLFO:1.2",
      "repository": "pool/example-package",
      "number": 12,
      "state": "open",
      "url": "https://src.suse.de/pool/example-package/pulls/12",
      "upstream_created_at": "2026-12-10T09:15:00Z",
      "upstream_closed_at": null
    }
  ],
  "meta": {
    "total": 1,
    "page": 1,
    "per_page": 20
  }
}
```

| Field | Type | Contract |
|---|---|---|
| `id` | UUID | `GitTrackPullRequest.id` |
| `pull_request_type` | string | `package`: the maintainer submits the fix to the package repository. `codestream`: the fix enters the codestream |
| `package_name` | string | Package of the track |
| `codestream_name` | string | Reference of the track. The pull request can target another codestream that serves the same Products |
| `repository` | string | Owner and repository on `src.suse.de` |
| `number` | positive integer | Number of the pull request in its repository |
| `state` | string | `open`, `merged`, or `closed` (closed without a merge), at the last observation |
| `url` | string | Computed link: `https://src.suse.de/{repository}/pulls/{number}` |
| `upstream_created_at` | UTC datetime | When the pull request was opened |
| `upstream_closed_at` | UTC datetime or null | When it was merged or closed; null while it is `open` |

The endpoint defines no error of its own. No operation starts a detection for a
single track: a user can rerun the Ticket convergence, and an administrator can
trigger the fetcher.

## Known Limitations

- **A changelog can name a CVE without fixing it**, for example to state that
  the package is not affected. The track then becomes `FIXED` and `RELEASED`. An
  analyst can correct the affectedness, and the detector respects the
  correction; `RELEASED` stays.
- **A fix whose changelog does not name the CVE is not detected.** The track
  stays open until an administrator sets it to `FIXED` or an analyst decides
  it.
- **A track whose sources are all unobservable is never updated.** This happens,
  for example, when SMELT names a source package that the codestream does not
  contain. The track keeps its state, its submission can become overdue, and its
  Ticket cannot be resolved until an analyst excludes the track or decides its
  affectedness.
- **Pull requests from before the track are not listed**, unless they were still
  open when the track was first observed. The fix itself is found.
- **A merged pull request can be missing from the list** when more than 50
  closed pull requests were updated after it, when it created the package
  branch, so that its head equals its merge base, or when `src.suse.de` no
  longer serves its head commit or merge base. The state of the track is not
  affected.
- **A pull request that turns a package directory into a submodule is not
  recorded**, nor one that adds or removes the package directory. Its fix is
  found after its merge.
- **A correction by an analyst can be undone once**, when the detector sees the
  current fix count for the first time after the correction. Examples are an
  entry for the CVE that landed after the track was settled, a settled
  `NOT_AFFECTED` track that an administrator had set to `FIXED`, and a new
  track that covers the corrected one and has more entries for the CVE. A second
  correction is kept.
- **A new pull request of a settled track is not recorded**, for example a
  second fix that opens after the first one was released.
- **Two tracks with the same Products share every fix**, also one that landed
  only in the older codestream.
- **Pull requests of `SUSE:ALP:Source:Standard:Core:1.0` are not recognized**,
  because its codestream pull requests name no package pull request. A fix that
  lands there is found after its merge, by the nightly run: the consumer binds
  no event of its package organization.
- **A withdrawn update is not detected.** No case was found in the examined
  codestreams, and `RELEASED` is irreversible.
- **Events accelerate only part of the observation.** Between two runs, a
  track is updated only by a package addition, a Ticket convergence, or a pull
  request event that selects it. The nightly run alone observes:
  - every event that was lost while the consumer was stopped or disconnected,
    or whose processing failed;
  - a change of a codestream outside the bound organizations, or of a
    repository that publishes its events elsewhere, such as a private one;
  - a branch commit that moves without a pull request event, for example
    through a direct push;
  - a new pull request of a codestream that holds the package as a directory,
    until a later event of that pull request finds its stored row, because the
    event names no package; and
  - every Git track while `SUSE_GIT_TOKEN` is empty, because the consumer then
    binds no pull request event.
- **An event can fail a track of the nightly run.** The run reads its
  snapshot when it starts. When an event commits a newer observation of a
  track before the run reaches it, and the run's own result differs, the run
  fails that track with `concurrent_update` and ends `partial`; the reverse
  order fails the event. The older observation never overwrites the newer
  one, and the next trigger observes the track again.

## Audit

The detector causes only the Ticket audit events of
`package_service.set_track_status()`: one `track_status_changed` for an
effective change to `FIXED`, with `user_id = NULL`, followed by the system
`status_change` of the Ticket when the reconciliation changes its status. Pull
request rows, delivery changes,
`fix_evidence_count`, and observations without a status change create none
(`docs/features/tickets/ticket-audit-log.md`, Canonical Mutation and No-Event
Matrix). Audit history is never read as detector state.

## Security and Privacy

- `SUSE_GIT_TOKEN` is a secret (`docs/conventions.md`, Secret Field Typing). It
  is sent only to `https://src.suse.de`. Addresses from SMELT and from
  submodules are used only after their host has been checked, and redirects are
  not followed.
- Changelogs and pull requests contain names and email addresses. Sentinel
  reads them in memory only: it stores and logs no changelog text, author,
  title, body, or response content.
- Pull request events contain the same personal data and more, such as the
  sender and the reviewers. The event path uses only the
  [event identity](#rabbitmq-pull-request-acceleration), as values for
  comparison and selection; it stores none of them and logs only the
  repository and the number
  (`../integrations/ibs-rabbitmq-integration.md`, Correlation Scope).
- Logs contain codestream and package names, internal identifiers, HTTP status
  codes, and bounded reason categories.
- Pull requests are visible to every caller who can see their Ticket.
  Maintainers submit a fix only after its embargo has ended, so the sources
  contain no embargoed fix.

## Testing Requirements

Tests MUST cover:

1. **Selection**: active Tickets with a CVE only; settled tracks excluded for
   each of the three conditions; excluded, EOL, and ineligible records included;
   no IBS track.
2. **Codestream location**: an unknown codestream; a wrong name or type; every
   rejected address form (scheme, host, port, user information, query, missing
   branch, one or three path segments); a changed location between two
   invocations; and no request, with or without the token, to another host.
3. **Package location**: a submodule with a relative and an absolute address, a
   repository name that differs from the package name, a `.git` suffix, a
   directory, an absent package, another entry type, and SHA-1 and SHA-256
   commits.
4. **Entries**: several `.changes` files, equal files read once, equal entries
   counted once, no `.changes` file, a CVE ID that is a prefix of another one,
   several entries for one CVE, separators of 59 and 60 hyphens, and text that
   is not valid UTF-8.
5. **Coverage of Products**: a proper subset, equal sets, an overlap without
   containment, no covering track, an excluded covering track, a fix only in the
   covering codestream, and an own codestream without the package.
6. **Pull requests**: a track with two sources, where the pull request of one
   source is not deleted because of the other; one that adds an entry, one that
   only carries older entries, a second fix for the same CVE, a draft, another
   base branch, a pull request that merged between two runs, one that merged
   before the track was created, a new head commit that no longer names the
   CVE, a closed, a reopened, a retargeted, and a deleted one, an unreadable
   head commit of an open pull request with and without an existing row and of
   a merged one, a package directory that is absent, a submodule, or another
   entry type at the head commit or merge base, a codestream pull request that
   replaces a closed one, a body that names another pull request with a similar
   number or the repository in another letter case, a renamed repository, and a
   package in a directory.
7. **Lists**: several pages, an exact multiple of the page size, a list that
   ends before the total, a total that changes between pages, a pull request
   that appears twice, a missing `X-Total-Count`, and an empty `merge_base` of
   a closed, an open, and a merged pull request.
8. **Derivation**: every delivery result, a merged pull request whose fix the
   codestream does not contain yet, an unknown source beside an observed one
   (an open pull request of the unknown source keeps `IN_PROGRESS`, and one of
   the observed source that no longer names the CVE is deleted), an absent
   package beside an observed source, regression to `PENDING` only after a
   complete observation, `RELEASED` from `PENDING`, and irreversible
   `RELEASED`; every affectedness status with a fix, and unchanged affectedness
   for every final status.
9. **Correction by an analyst**: with an unchanged changelog, the correction is
   kept after a `FIXED` that the detector had set, and after one that an
   administrator had set and the detector had observed; a second entry that was
   observed while the track was `FIXED` does not undo it; a higher fix count
   sets `FIXED` again; a new covering codestream with the same or a lower count
   does not, and one with a higher count does; and a track returned from
   `NOT_AFFECTED` or `WONT_FIX` to `AFFECTED` becomes `FIXED`.
10. **Outcomes**: each unobservable reason, one failed and one successful
    source, a Ticket that became `Resolved`, `Ignored`, or `Duplicated`, a
    changed scope, and, with independent database sessions, a concurrent
    invocation with the same and with another result.
11. **Transactions**: rows, delivery, status, audit events, and
    `fix_evidence_count` commit and roll back together; `track_status_changed`
    precedes a resulting `status_change`; a failed sibling does not affect a
    committed track; no request and no wait while a Ticket lock is held; no
    registered post-commit effect; definite and ambiguous commit failures.
12. **Triggers**: the nightly run, Ticket convergence, a package addition with
    and without a new Git track, one publication per package addition, none
    from a convergence package unit, and an empty, a partial, and a completely
    failed catch-up.
13. **Reuse**: each upstream state is read once per invocation for several
    tracks, and one failed read fails each dependent track once.
14. **Fetcher**: exact metrics and run statuses; the token as a secret, its
    rejected values at startup, and the token guard; HTTP 401 in a run and in a
    catch-up after a committed track; a failed selection; cancellation,
    `SoftTimeLimitExceeded`, and `MemoryError` during a track without a recorded
    failure; no delay before the first request, the run's delay before every
    later request to SMELT and `src.suse.de`, a zero delay, and the class value
    in a catch-up; and every structured log event.
15. **Trusted observation**: each `ValueError`, the three results, idempotency,
    no network request, and the structural test for its only caller.
16. **API**: authentication, a confidential Ticket, identical `404` responses
    for a missing and an inaccessible Ticket, every filter alone and combined,
    invalid enum values, both sort fields with `null` last, stable pagination,
    a pull request of two tracks, and totals without inaccessible rows.
17. **Privacy**: no name, email address, title, body, changelog text, or token
    in rows, responses, logs, or fetcher errors.
18. **Event acceleration**: each selection condition alone; a repository that
    matches only in another letter case or through `+` and `_`; a stored row
    of another repository with the same number; a candidate kept by its own
    and by a covering codestream, and one dropped for another base branch, for
    another codestream repository (condition 3), or for a source without a
    location; a track that only condition 1 selects, with another base branch;
    no SMELT request when PostgreSQL selects no candidate, one lookup per
    codestream for several candidates, and a failed lookup; no request to
    `src.suse.de` before the reconciliation and none for an empty selection;
    settled tracks, IBS tracks, and tracks of inactive or CVE-less Tickets not
    selected; a body that names more repositories than the database driver
    binds as parameters of one statement, still selecting by condition 3;
    no request delay, no fetcher name, and the HTTP 401 policy; a
    duplicate and an out-of-order event as idempotent observations; and an
    event whose payload state contradicts the current state, which decides.

Contract tests load sanitized live fixtures for every operation of
[External Contract](#external-contract).

## Cross-references

- `package-model.md` — the three dimensions, automatic transitions, and Ticket
  convergence
- `package-service.md` — `set_track_status()`, `set_track_delivery_status()`,
  and `add_package_to_ticket()`
- `git-product-release-detection.md` — publication to the Products
- `ibs-submission-tracking.md` and `ibs-track-release-detection.md` — the IBS
  equivalents
- `../integrations/ibs-rabbitmq-integration.md` — the consumer of the pull
  request events
- `docs/api-spec.md` — envelopes, filtering, pagination, sorting, and derived
  responses
- `docs/data-model.md` — `GitTrackPullRequest` and `TicketPackageTrack`
- `docs/data-sources.md` — git.suse.de, SMELT, and the Fetcher Registry
- `docs/configuration.md` — `SUSE_GIT_TOKEN`
- `docs/features/identity/rbac.md` — Ticket visibility and the Endpoint
  Permission Map
- `docs/features/tickets/ticket-deadlines.md` — the `submission` and `um`
  milestones
- `docs/features/tickets/ticket-service.md` — publication of the Ticket
  convergence
- `docs/features/platform/fetcher-infrastructure.md` — `BaseFetcher`, catch-up,
  metrics, and request delay
- `docs/features/platform/networking.md` — the shared HTTP client
- `docs/features/platform/example-dataset.md` — fictional pull requests
