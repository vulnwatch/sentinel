# IBS RabbitMQ Integration

## Purpose

The IBS RabbitMQ consumer reduces the latency of three polling-owned
workflows:

- package-commit events accelerate IBS track-level release reconciliation;
- request events accelerate IBS submission and release-request
  reconciliation; and
- pull request events of `src.suse.de`, which its event forwarder publishes on
  the same message bus, accelerate Git track release reconciliation.

RabbitMQ is a wake-up transport, not a source of durable or ordered domain
state. The consumer obtains current authoritative state from the IBS REST API,
from SMELT and the Gitea API of `src.suse.de`, and from PostgreSQL before
applying an outcome. The periodic fetchers remain the correctness and recovery
owners for messages lost while the transient queue is absent, deliveries that
fail processing, request reopens, and other missed observations.

The consumer is a continuous event-driven integration, not a `BaseFetcher` and
not a Celery worker.

### Goals

- Reconcile represented IBS package tracks within seconds of a package commit.
- Reconcile relevant IBS requests within seconds of request creation or a
  conclusive state change.
- Reconcile represented Git tracks within seconds of a change of a pull
  request of their package or codestream.
- Preserve the same idempotency, transaction, and authority boundaries used by
  polling.
- Keep delivery failure bounded and observable without an unbounded AMQP
  redelivery loop.
- Expose process liveness and activity through an ephemeral Redis heartbeat and
  a status endpoint open to every authenticated user.

### Non-Goals

- Discovering CVEs, Tickets, packages, tracks, or Products from events.
- Treating event payload order, revision fields, action arrays, or AMQP
  metadata as authoritative domain state.
- Product-level release detection. Product repository reconciliation remains
  polling-only under
  `docs/features/packages/ibs-product-release-detection.md` and
  `docs/features/packages/git-product-release-detection.md`.
- Replacing any periodic recovery fetcher.
- Durable message storage, replay, dead-lettering, or an event inbox.
- Publishing Celery tasks or messages.

## Ownership Boundaries

The package-commit path selects existing represented tracks and delegates to
the reconciliation contract in
`docs/features/packages/ibs-track-release-detection.md`. It does not alter
delivery status or Product state.

The request paths point-fetch the request and delegate to the shared
authoritative request reconciliation in
`docs/features/packages/ibs-submission-tracking.md`. They do not infer request
state or action identity from the RabbitMQ event.

The pull request path selects existing represented Git tracks and delegates to
the shared reconciliation in
`docs/features/packages/git-track-release-detection.md` (RabbitMQ Pull Request
Acceleration), which owns the selection. It does not infer pull request state,
delivery, or affectedness from the event, and it changes no IBS track.

The periodic `detect_ibs_track_releases`, `sync_ibs_requests`, and
`detect_git_track_releases` fetchers use the same respective reconciliation
boundaries. Successful event processing is
therefore an idempotent no-op when polling has already accepted the current
state, and the next complete polling run can recover a missed or failed event
while sufficient upstream evidence remains available.

## AMQP Contract

### Connection and Topology

The consumer connects to the URL in `IBS_RABBITMQ_URL` over AMQPS. It uses the
combined trust store from `build_tls_context()` as specified in
`docs/features/platform/networking.md` and requests an AMQP heartbeat interval
of **60 seconds**.

After each connection, the consumer establishes exactly this topology:

| Resource | Required declaration |
|---|---|
| Exchange | Name `pubsub`, `passive=True`, with the expected type `topic` and `durable=True` as declaration arguments |
| Queue | Server-named (`name=""`), `exclusive=True`, `durable=False`, `auto_delete=True` |
| QoS | Per-consumer `prefetch_count=1` |

The exchange is IBS-managed. Sentinel must not create, modify, or publish to
it. A passive declaration verifies only that `pubsub` exists and is accessible:
RabbitMQ checks neither its type nor its durability (see
[Known Limitations](#known-limitations)). The server-named queue exists only
for the current AMQP connection. It is deleted when that connection ends, so
messages published while the queue is absent are not recoverable from
RabbitMQ.

The connection announces the fixed client connection name
`sentinel-ibs-consumer` so that broker operators can identify it. It is a
constant, not a setting.

The consumer creates these bindings, with no wildcards. The **IBS family**
is always bound:

1. `suse.obs.package.commit`
2. `suse.obs.request.create`
3. `suse.obs.request.state_change`

The **pull request family** is bound only when `SUSE_GIT_TOKEN` is non-empty,
because its handler reads `src.suse.de` with that token
([Pull Request Events](#pull-request-events)):

4. `suse.src.pool.pull_request.opened`
5. `suse.src.pool.pull_request.edited`
6. `suse.src.pool.pull_request.reopened`
7. `suse.src.pool.pull_request.closed`
8. `suse.src.pool.pull_request_sync`
9. `suse.src.products.pull_request.opened`
10. `suse.src.products.pull_request.edited`
11. `suse.src.products.pull_request.reopened`
12. `suse.src.products.pull_request.closed`
13. `suse.src.products.pull_request_sync`

Without a token, the consumer creates only the IBS family, because a pull
request delivery would fail at every attempt and `last_error` would hide IBS
failures. A token missing everywhere is reported by the nightly
`detect_git_track_releases` run, which fails at its own token guard; a token
missing only from the consumer is reported by its startup event
([Structured Logs](#structured-logs)).

The bindings are fixed production constants. They are not configurable. This
prevents accidental intake of unrelated, high-volume, personal-data-bearing,
or non-JSON event families. The pull request family names the two
organizations whose repositories the Git tracks read: SMELT places the
repository of every Git codestream in `products`, and its package submodules
in `pool`. The only other submodule organization, `ALP-pool`, belongs to a
codestream whose pull requests are not recognized
(`docs/features/packages/git-track-release-detection.md`, Known Limitations).
A codestream or package outside the two organizations receives no
acceleration and is observed by the nightly run. The pull request family does
not include `push`, reviews, comments, labels, status checks, or any other
event of the organizations, the events of personal namespaces, or the
`suse.src-test` family. The forwarder publishes the events of a private
repository to another exchange, `pubsub-private`, which Sentinel does not
bind; `pool` and `products` are public organizations.

`prefetch_count=1` and a single handler provide sequential processing for
both families. While a handler performs IBS, `src.suse.de`, SMELT, or
PostgreSQL I/O, later deliveries of either family remain queued by the broker
as long as the AMQP session and exclusive queue remain alive. No second
delivery is processed concurrently in the same consumer process.

### Message Encoding

Each family has one AMQP content type; the body of both is UTF-8 encoded
JSON:

| Family | Content type |
|---|---|
| IBS | `application/octet-stream` |
| Pull request | `application/json` |

The consumer:

1. verifies the routing key is one of the bindings that the current
   connection created;
2. requires the content type to equal the content type of the routing key's
   family exactly: case-sensitive and without parameters;
3. decodes the complete body as strict UTF-8;
4. parses exactly one complete JSON text under RFC 8259; and
5. requires the root value to be a JSON object.

An unsupported routing key, an absent or different content type, invalid
UTF-8, malformed JSON, or a non-object root is a malformed delivery. Neither
content type is an explicit upstream contract: `application/octet-stream` is
the IBS publisher's default for every event family, and `application/json` is
the constant of the `src.suse.de` event forwarder. A different, differently
cased, or parameterized value therefore identifies a different publisher, and
the consumer does not guess the encoding. AMQP `content_encoding` is ignored;
the forwarder sets it to `application/json` as well.

Malformed JSON includes an empty body, a byte order mark, trailing content
after the value, more than one value, the non-standard literals `NaN`,
`Infinity`, and `-Infinity` anywhere in the document, and a value the parser
cannot represent, such as nesting deeper than its limit or an integer with too
many digits (`docs/conventions.md`, External JSON Decoding). JSON whitespace
around the value is permitted. A duplicated
member name makes the delivery malformed only when the handler of its routing
key consumes that member, or an object that contains a consumed member, in the
object where it is duplicated; duplicated unconsumed members are accepted. No
size limit applies beyond the broker's own limits. Raw message bytes and
parsed payloads are never logged or persisted.

AMQP `message_id`, `correlation_id`, and timestamp are not required and are not
used. Delivery tags and `redelivered` are transport metadata only. They are not
deduplication keys, domain identifiers, checkpoints, or evidence of event
ordering.

## Consumed Events

### Package Commit

Routing key: `suse.obs.package.commit`.

The consumer validates and consumes only these payload fields:

| Field | Required value |
|---|---|
| `project` | Non-empty JSON string |
| `package` | Non-empty JSON string |

Whitespace-only values are invalid, and so is a value containing an
inadmissible character (U+0000 or a surrogate code point) under External
String Admissibility (`docs/conventions.md`), because both values are
exact-match query parameters. Either member appearing more than once in the
root object is invalid. An invalid value makes the delivery malformed. A
non-empty value with leading or trailing whitespace is not trimmed: it is
valid and matches no represented track exactly. Every other payload field is
ignored without validation, including its type, size, and characters. In
particular, `rev`, `requestid`, `srcmd5`, sender, user, comment, and file data
are neither consumed nor persisted.

`project` and `package` form a wake-up identity only. They do not prove a
source revision or release. For a valid event, the handler:

1. selects existing tracks that satisfy the scope in
   `ibs-track-release-detection.md` and whose IBS project and logical package
   exactly equal `project` and `package`;
2. treats an empty selection as irrelevant and performs no IBS HTTP request;
3. passes the selected track IDs to `reconcile_ibs_track_releases()` in its
   consumer mode, with the process-wide IBS client, no metric hook, no request
   delay, and no fetcher name; and
4. considers the delivery successful only when every selected track has an
   `updated` or `no_op` outcome.

A `failed` track outcome makes the delivery a terminal application failure,
even if sibling tracks committed successfully. Successfully committed sibling
outcomes are retained. The failed track keeps its prior checkpoint and is
recoverable through a later event or the polling owner, except a consumer-mode
failure, whose recovery owner is described below.

Consumer mode exists because the consumer never publishes Celery tasks
([Non-Goals](#non-goals)): a selected track whose local unit would register a
Ticket convergence effect is rolled back and reported `failed` instead of
committed. Its recovery owner is defined in `ibs-track-release-detection.md`
(Shared Reconciliation Boundary).

The handler performs no reverse-link fan-out. An event for an unrepresented
linked target, snapshot package, or related package is irrelevant. The
periodic track detector remains responsible for observing changed expanded
source state for represented logical packages.

### Request Create and State Change

Routing keys:

- `suse.obs.request.create`
- `suse.obs.request.state_change`

Both handlers validate and consume only `number`, the public request number,
which must be a JSON integer from 1 to 2,147,483,647 written without a fraction
or exponent. Boolean values, strings, null, zero, negative values, numbers with
a fraction or exponent (`400001.0`, `4e5`), and values above 2,147,483,647 are
invalid; a larger value cannot be represented in `IBSRequest.request_number`
(`docs/data-model.md`), so such an event is malformed and causes no IBS
request. `number` appearing more than once in the root object is invalid. An
invalid value makes the delivery malformed. All other event fields are ignored
without validation, including the event `id` (an internal identifier that
differs from the request number), state, timestamps, actor fields, action
arrays, action order, and event-only action IDs.

For a valid request number, the handler performs one inline application-level
reconciliation attempt:

1. point-fetch the current request detail from the IBS REST API by `number`;
2. validate the complete current REST representation under
   `docs/features/integrations/ibs-integration.md`; and
3. invoke the shared authoritative request reconciliation for the track scopes
   that the request selects, as defined in `ibs-submission-tracking.md`
   (RabbitMQ Request Wake-Ups).

A point lookup that fails or returns incomplete detail, including HTTP 404 for
a request that is not yet visible through REST, is a terminal application
failure of the delivery: no scope is selected and no reconciliation runs.

The shared HTTP transport applies its bounded timeout and retry policy before
an HTTP failure reaches this handler. The consumer does not add an outer retry,
an in-memory retry, or a Celery retry. Current REST and PostgreSQL state make a
duplicate or out-of-order request event an idempotent no-op. A request that has
no relevant represented active-Ticket IBS track is irrelevant.

Request-event handling is inline. It does not publish a correlation or
discovery task and does not depend on a Celery broker.

One request can select multiple track scopes. Any failed selected scope makes
the delivery a terminal application failure even when sibling scope
transactions committed successfully; committed siblings remain committed.

### Pull Request Events

Routing keys: the ten bindings of the pull request family
([Connection and Topology](#connection-and-topology)). `src.suse.de` publishes
a pull request event when a pull request is opened, edited, reopened, closed
(also by a merge), or receives new commits (`pull_request_sync`). The handler
treats all ten keys alike: the action in the routing key is not consumed.

The consumer validates and consumes only these payload fields:

| Field | Required value |
|---|---|
| `number` | JSON integer from 1 to 2,147,483,647, written without a fraction or exponent, as for a request event |
| `repository` | JSON object |
| `repository.full_name` | JSON string `{owner}/{name}` of at most 255 characters, whose two segments satisfy the segment rule of `src.suse.de` names (`docs/features/packages/git-track-release-detection.md`, Codestream Location) and whose owner equals the owner segment of the routing key exactly |
| `pull_request` | JSON object |
| `pull_request.base` | JSON object |
| `pull_request.base.ref` | Non-empty JSON string |
| `pull_request.body` | JSON string or `null`; an absent member counts as `null` |

A consumed member that appears more than once in its object is invalid, and
an invalid value makes the delivery malformed. The segment rule admits only
ASCII characters, so `repository.full_name`, which is a query parameter,
cannot contain an inadmissible character (`docs/conventions.md`, External
String Admissibility). `pull_request.base.ref` is compared only in memory and
is not trimmed: a value with surrounding whitespace is valid and matches no
branch.

Of the body, only the `PR:` lines (`git-track-release-detection.md`, External
Contract, Search) whose repository has the form `{owner}/{name}`, with both
segments satisfying the segment rule, are consumed; the segment rule makes
their repositories admissible as query parameters. Their repositories are the
named repositories of the event identity (`git-track-release-detection.md`,
RabbitMQ Pull Request Acceleration); their numbers are not used. Every other
line is ignored and makes nothing malformed, because the body is free text.

Every other payload field is ignored without validation, including its type,
size, and characters. In particular, the pull request `state`, `merged`,
`merged_at`, `merge_commit_sha`, `merge_base`, `head`, `closed_at`, `draft`,
and `title`, the top-level `action`, `commit_id`, `before`, and `after`, the
`sender`, every person, review, and label, and every other repository
attribute are neither consumed nor persisted.

For a valid event, the handler performs one inline application-level
attempt:

1. select the tracks of the event identity as
   `git-track-release-detection.md` (RabbitMQ Pull Request Acceleration)
   defines, with SMELT codestream lookups through the process-wide HTTP client
   and no request to `src.suse.de`;
2. treat an empty selection as irrelevant, with no further request;
3. pass the selected track IDs to `reconcile_git_track_releases()` with the
   process-wide HTTP client, `SUSE_GIT_TOKEN`, no metric hook, no request
   delay, no fetcher name, and the HTTP 401 policy of a catch-up; and
4. consider the delivery successful only when every outcome that the
   reconciliation returns is `created`, `updated`, or `no_op`. A selected
   track that has left the reconciliation's Scope receives no outcome and
   counts as neither.

A failed SMELT lookup or read-only selection, a `failed` track outcome, and an
`Exception` other than `MemoryError` that the reconciliation propagates make
the delivery a terminal application failure
([Fatal and Transient Failures](#fatal-and-transient-failures)). A failed
selection runs no reconciliation and uses the selection-failure reason
category without `http_status`. Committed sibling tracks remain committed.
The Git reconciliation registers no post-commit effect, so this path needs no
consumer mode. Its recovery owner is `detect_git_track_releases`.

## Per-Delivery Processing

### Correlation Scope

At the start of every delivered message, the consumer generates a new UUIDv7
and binds it to logging context as `ibs_event_id`. The ID is local diagnostic
metadata only. It is never persisted, returned by an API, sent upstream, or
used for deduplication.

The handler resets `ibs_event_id` in `finally` using the context-variable token
from the bind operation. Reset occurs after every outcome, including malformed
input, irrelevance, success, exception, cancellation, and shutdown. A delivery
can therefore never leak its correlation ID into the next delivery or into
connection-lifecycle logs.

Application log records produced while handling a delivery include
`ibs_event_id` in addition to the standard logging fields. Logs may contain a
validated request number, sanitized project/package identity, the validated
repository and number of a pull request event, internal track UUID, routing
key, and bounded reason category. They must not contain raw payloads,
credentials, actor fields, comments, descriptions, file lists, pull request
titles, bodies, or branch names, upstream exception text that can contain
response data, or another personal identifier. The repository of a pull
request event belongs to `pool` or `products`, whose owner the routing key
fixes, so it names a package or a codestream and not a person.

A package-commit `project` and `package` are a sanitized identity only when
`project` starts with `SUSE:`. A project outside the `SUSE:` namespace, such
as a personal `home:` project, is a personal identifier
(`ibs-submission-tracking.md`, Security and Privacy): neither it nor its
package is logged. A valid irrelevant delivery is logged at DEBUG only. The
consumer's events are listed in [Structured Logs](#structured-logs).

### One-Attempt Rule

Each delivery receives exactly one application-level attempt. Individual HTTP
operations inside that attempt retain the shared transport's bounded retries;
the AMQP handler adds no further attempt after those retries are exhausted.

Database work follows the owning reconciliation transaction contract. An
exception rolls back the incomplete local transaction. Independently committed
per-track outcomes remain committed. No IBS, `src.suse.de`, SMELT, Redis, or
AMQP operation occurs while a pessimistic PostgreSQL row lock is held.

### Settlement Policy

The consumer deliberately uses ACK-only terminal settlement. It never
intentionally issues `basic.nack`, `basic.reject`, or a requeue request.

When the channel remains live, the handler ACKs exactly once after any of these
terminal outcomes:

| Outcome | Counter effect | Settlement |
|---|---|---|
| Relevant processing succeeds | Increment `events_relevant` and `events_processed` | ACK |
| Relevant processing is an idempotent no-op | Increment `events_relevant` and `events_processed` | ACK |
| Event is valid but irrelevant | No relevant/processed/failed increment | ACK |
| Routing key or payload is malformed/unsupported | Log sanitized warning; no relevant/processed/failed increment | ACK |
| Application processing fails after the one attempt | Increment `events_relevant` and `processing_failed`, set `last_error`, log sanitized error | ACK |

`events_received` increments once when handling begins, before decoding. The
relevance rules govern successful outcomes: a request event is counted as
relevant only when its wake-up selects at least one represented track scope
from current REST detail and retained evidence
(`ibs-submission-tracking.md`, RabbitMQ Request Wake-Ups), a package event
is relevant only when its exact project/package identity selects at least one
eligible represented track, and a pull request event is relevant only when its
selection (`git-track-release-detection.md`, RabbitMQ Pull Request
Acceleration) selects at least one track. Every terminal application failure
([Fatal and Transient Failures](#fatal-and-transient-failures)) counts as
relevant and failed and sets `last_error`, including a lookup or selection
failure before any track scope is selected, so an IBS, `src.suse.de`, SMELT,
or PostgreSQL outage stays visible and `processing_failed` never exceeds
`events_relevant`.
The outcome counters are updated as soon as the application attempt ends,
before settlement.

ACK of a failed delivery means only that this transient delivery will not be
retried by RabbitMQ. It does not mark failed domain work complete. The owning
periodic fetcher supplies recovery. If that fetcher is disabled, lost and
terminally failed events, and request reopens, have no automatic recovery until
it is re-enabled.

This policy avoids an unbounded poison-message or infrastructure-failure loop.
No durable message ID, verified dead-letter exchange, inbox, or durable attempt
counter exists from which bounded redelivery could be implemented safely.

### Connection Loss and Consumer Cancellation

Connection loss, channel loss, heartbeat timeout, or broker-side consumer
cancellation invalidates the delivery channel. The consumer must:

1. stop accepting deliveries from that channel;
2. cancel the one in-flight handler and await its cleanup;
3. roll back any incomplete local transaction and close handler-owned
   resources;
4. reset `ibs_event_id` in the handler's `finally` block;
5. make no ACK, NACK, reject, or requeue call on the dead channel;
6. close remaining channel/connection resources best-effort; and
7. enter the reconnect loop and establish a new exclusive queue and bindings.

Any already committed PostgreSQL transaction remains authoritative. An
unsettled delivery and other messages held by the old exclusive queue may be
lost when that queue is deleted. Polling owns recovery; AMQP redelivery is not
assumed. If local work committed before the channel died, the process-scoped
counters retain that successful outcome even though no ACK can be sent.

## Process Lifecycle

### Runtime Independence

The consumer, implemented as `IBSEventConsumer`, runs as a standalone
long-lived process from the same Sentinel image as the other process roles. Its
entry module is `backend/app/ibs_consumer.py`, started as
`python -m app.ibs_consumer`; it runs one `asyncio.run()` for the process
lifetime and disposes the database engine before exiting. It is not a
`sentinel` CLI command: the CLI's minimal logging, signal handling, and exit
codes serve short-lived commands
(`docs/features/platform/cli-infrastructure.md`). The entrypoint imports only
the configuration, logging, database, Redis-heartbeat, AMQP, IBS-client,
shared HTTP client, and owning service boundaries it needs; the Git track
release reconciliation is such a service boundary, while the
`detect_git_track_releases` fetcher module is not.

The process must not import the Celery application, fetcher discovery for its
side effects, any concrete fetcher module, or any Celery task module, and it
never populates the fetcher registry. It does not consume or publish Celery
messages and has no runtime dependency on `CELERY_BROKER_URL`, a Celery result
backend, Redbeat, the fetcher registry, or broker publication. Celery timezone
and Redbeat lock-sentinel validation are not consumer startup steps.

PostgreSQL is required for authoritative selection and domain reconciliation.
Redis is not authoritative and is used only for best-effort process heartbeat
publication through `REDIS_URL`.

### Startup

The process performs these steps in order:

1. Load and validate the consumer, TLS, database, Redis, `SUSE_GIT_TOKEN`,
   `SMELT_API_URL`, and logging settings, then configure logging, so every
   later lifecycle event uses the structured pipeline. The CA file itself is
   read only when a TLS context is built (step 4 and every connection
   attempt); a corrupt or unparseable one is the fatal TLS configuration
   condition of
   [Fatal and Transient Failures](#fatal-and-transient-failures).
2. If `IBS_RABBITMQ_ENABLED=false`, log an INFO lifecycle event and exit with
   code 0. Do not connect to PostgreSQL, Redis, IBS, `src.suse.de`, SMELT, or
   RabbitMQ. This disables both families.
3. Initialize process-scoped heartbeat state and counters.
4. Verify PostgreSQL connectivity with a bounded `SELECT 1`. Failure is
   CRITICAL and terminates with a non-zero exit; the consumer cannot perform
   domain reconciliation without PostgreSQL. After a successful check, create
   the process-wide IBS client (`ibs-integration.md`, IBSClient) and, when
   `SUSE_GIT_TOKEN` is non-empty, the process-wide shared HTTP client of the
   pull request path (`docs/features/platform/networking.md`, Non-Fetcher
   Components). Both are shared by every connection and closed at shutdown.
   Then log the INFO startup event, which states whether the pull request
   family is bound.
5. Start the best-effort heartbeat loop. Initial RabbitMQ connection attempts
   are represented as `reconnecting`, so an unavailable broker is
   distinguishable from a dead consumer process.
6. Build a fresh TLS context and connect to RabbitMQ with the 60-second
   heartbeat.
7. Passively declare `pubsub`, declare the server-named queue, apply QoS, create
   the exact bindings of the IBS family and, with a token, of the pull request
   family, and begin sequential consumption.

Startup does not require a successful Redis `PING`. A Redis connection or write
failure logs a WARNING and leaves event processing enabled.

### Reconnection

Transient RabbitMQ failures use exponential backoff beginning at 5 seconds and
capped at 300 seconds (`IBS_RABBITMQ_RECONNECT_INITIAL` and
`IBS_RABBITMQ_RECONNECT_MAX`). The initial connection attempt starts without a
wait. After a failed attempt, or after the loss of an established connection,
channel, or broker consumer, the consumer waits the current delay before the
next attempt and then doubles the delay up to the cap. Once capped, attempts
continue at the cap until shutdown or successful connection. Each
attempt builds a fresh TLS context so a rotated CA file can be picked up
without process restart.

SIGTERM or SIGINT interrupts an in-progress reconnect backoff wait immediately;
shutdown never waits for the remaining delay.

The consumer writes `disconnected` immediately after an established
connection, its channel, or its broker consumer is lost
([Connection Loss and Consumer Cancellation](#connection-loss-and-consumer-cancellation)
treats the three identically). It writes `reconnecting` when reconnection
begins and while waiting or attempting. A successful connection, topology
setup, and consumer start changes the status to `connected` and resets the
delay to the initial delay. Process counters, including `reconnect_attempts`,
do not reset.

`reconnect_attempts` increments whenever a reconnect attempt starts after the
initial connection attempt has failed or an established connection, channel,
or broker consumer has been lost. The initial connection attempt itself is not
a reconnect attempt.

### Fatal and Transient Failures

Failure classification is explicit:

| Condition | Classification and behavior |
|---|---|
| Corrupt/unparseable local CA file or another local TLS-context configuration error | Fatal; log CRITICAL and exit non-zero |
| TLS certificate or hostname verification failure | Fatal; never disable verification or reconnect indefinitely |
| RabbitMQ authentication rejection or authorization refusal (`ACCESS_REFUSED`) | Fatal; log CRITICAL without credentials and exit non-zero |
| During topology setup, the passive `pubsub` declaration reports a missing exchange (a channel-level `NOT_FOUND`; the connection stays open) | Fatal topology error; exit non-zero |
| During topology setup, a queue, QoS, or binding precondition failure (`PRECONDITION_FAILED`) | Fatal topology error; exit non-zero |
| DNS, TCP, timeout, broker-unavailable, heartbeat-timeout, connection-reset, channel-loss (including a broker channel close after consumption started), broker cancellation, or a connection refusal the broker can lift by itself (`NOT_ALLOWED`, for example a reached connection limit or a virtual host that is down; `NOT_ALLOWED` does not distinguish a missing or refused virtual host, which therefore also retries at the cap) | Transient; clean up and reconnect with backoff |
| PostgreSQL unavailable during startup | Fatal startup failure; exit non-zero |
| PostgreSQL, IBS REST, `src.suse.de`, SMELT, validation, or local reconciliation failure for one live-channel delivery | Terminal application failure for that delivery; roll back incomplete work, ACK, and continue |
| Redis heartbeat write failure | Monitoring degradation; log WARNING and continue without pausing consumption |

A missing `SUSE_CA_CERT_PATH` retains the shared networking behavior: build a
system-only context and warn. A resulting certificate-verification failure is
fatal. Fatal errors rely on the deployment orchestrator to restart after an
operator or infrastructure correction; they do not enter the internal
reconnect loop.

Every `Exception` other than `MemoryError` raised by a delivery's application
processing — its decoding, the consumer's own selection and handler code, or a
shared reconciliation boundary, for example a definitely failed or ambiguous
commit, a rollback failure, or a PostgreSQL failure — is a terminal
application failure of that delivery: no further unit of the delivery runs,
the incomplete transaction is rolled back and its session closed, the delivery
is ACKed on a live channel with a bounded reason category, and consumption
continues. Units committed earlier remain committed. `MemoryError` during a
delivery, and an exception outside a delivery's application processing that
this table does not classify, are fatal: the consumer logs CRITICAL, makes no
settlement for an in-flight delivery, closes its resources best-effort, and
exits non-zero; an unsettled delivery is lost and polling recovers it.
Cancellation follows
[Connection Loss and Consumer Cancellation](#connection-loss-and-consumer-cancellation)
and [Graceful Shutdown](#graceful-shutdown); any other `BaseException`
propagates and ends the process.

### Graceful Shutdown

On SIGTERM or SIGINT, the consumer:

1. stops requesting or accepting new deliveries;
2. cancels the broker consumer while keeping the live channel available for the
   current handler;
3. gives the single in-flight handler at most **30 seconds** to complete its
   normal transaction and settlement;
4. if the deadline expires, cancels the handler, rolls back incomplete local
   work, resets its correlation context, and makes no deliberate NACK/requeue;
5. stops the heartbeat loop without a final write, so the last written value
   expires through its TTL and the status API then reports `unreachable`; and
6. closes the queue channel and AMQP connection best-effort.

If the in-flight handler finishes within the deadline, it applies the ordinary
ACK policy. If the channel dies during shutdown, the dead-channel rule applies:
no settlement is attempted. Shutdown does not wait for queued deliveries in the
exclusive queue and must complete after the fixed handler deadline plus
best-effort resource closure, which also closes the process-wide IBS and HTTP
clients and disposes the database engine. A graceful shutdown exits with code
0, also when the deadline cancelled the handler. A signal received during a
connection attempt or topology setup interrupts it immediately; one received
during the bounded startup PostgreSQL check takes effect when the check ends. A
repeated signal during shutdown is ignored. Every connection handshake, channel
open, topology operation, and closure step is bounded by a fixed integration
constant, so the orchestrator's stop grace period can exceed the handler
deadline plus that closure (`docs/deployment.md`, Singleton Processes). The
cleanup of a handler cancelled at the deadline (step 4) is best-effort and not
covered by these bounds: if it hangs, the orchestrator ends the process after
its stop grace period, committed work remains, and polling recovers the rest.

## Configuration

| Variable | Type | Default | Contract |
|---|---|---|---|
| `IBS_RABBITMQ_URL` | credential-bearing URL | `amqps://suse:suse@rabbit.suse.de` | RabbitMQ connection URL; excluded from settings representations and never logged |
| `IBS_RABBITMQ_ENABLED` | boolean | `true` | Enables the standalone consumer process and controls the API-synthesized `disabled` status |
| `IBS_RABBITMQ_RECONNECT_INITIAL` | positive integer seconds | `5` | Initial transient reconnect delay |
| `IBS_RABBITMQ_RECONNECT_MAX` | positive integer seconds | `300` | Reconnect delay cap; must be greater than or equal to the initial delay |

`IBS_RABBITMQ_URL` must use the `amqps` scheme, name a non-empty host, and
contain no query or fragment, so that URL parameters cannot override the fixed
constants below; user information and a virtual host path are permitted, and
whitespace, control characters, and an invalid port are rejected. An invalid
URL, a non-positive reconnect delay, or a cap below the initial delay fails
startup of every process role that loads the shared settings — API, workers,
Beat, and the consumer — even when `IBS_RABBITMQ_ENABLED=false`, so a bad
value never stays latent until the consumer is enabled. The error names only
the variable and never contains its value.

The user information of the default is the shared account of the IBS message
bus (`docs/data-sources.md`, IBS/OBS RabbitMQ Event Bus), not a secret of a
Sentinel deployment, so committing it does not breach the secrets constraint
of `docs/architecture.md` (Design Constraints). The variable is nevertheless
handled as a credential, because a deployment can configure a dedicated
account in its place.

`DATABASE_URL`, `REDIS_URL`, and `SUSE_CA_CERT_PATH` retain their cross-cutting
contracts. `REDIS_URL` is the only Redis URL used by the heartbeat. The
consumer does not read `CELERY_BROKER_URL`.

The pull request path reads `SUSE_GIT_TOKEN` and `SMELT_API_URL` under their
contracts in `docs/configuration.md`. An empty or unset `SUSE_GIT_TOKEN`
leaves the pull request family unbound
([Connection and Topology](#connection-and-topology)); no separate setting
enables or disables a family.

The exchange name, exchange type, queue properties, routing keys of both
families,
60-second AMQP heartbeat, prefetch count, client connection name, and
30-second shutdown deadline are fixed integration constants, not environment
variables.

## Monitoring and Observability

### Heartbeat Storage

The consumer writes the application-owned Redis key
`sentinel:ibs_consumer_status` through `REDIS_URL`.

Each heartbeat is one atomic Redis `SET` of the complete JSON document with an
expiry of **60 seconds**. The consumer refreshes it every **30 seconds** and
also writes immediately after every change of `status`, `reconnect_attempts`,
or `next_retry_seconds`; delivery counters and a delivery `last_error` are
published by the next write. It never updates individual fields or extends the
TTL separately from writing the complete value. Writes run beside connection
handling and delivery processing and never delay them: a value superseded
before its write starts is published only through its successor.

The JSON value has this exact schema:

| Field | Type | Contract |
|---|---|---|
| `status` | string | One of `connected`, `disconnected`, `reconnecting` |
| `heartbeat_at` | UTC datetime | Time this complete value was written |
| `process_started_at` | UTC datetime | Consumer process start time; constant for the process |
| `status_since` | UTC datetime | Time the current `status` began |
| `events_received` | non-negative integer | Deliveries whose handlers started |
| `events_relevant` | non-negative integer | Successful deliveries that selected at least one authoritative represented track scope, plus every delivery with a terminal application failure |
| `events_processed` | non-negative integer | Relevant deliveries completed successfully, including idempotent no-ops |
| `processing_failed` | non-negative integer | Deliveries with a terminal application failure, including a failure before any track scope was selected |
| `reconnect_attempts` | non-negative integer | Reconnect attempts started after the initial connection attempt |
| `next_retry_seconds` | non-negative integer or null | Current scheduled reconnect delay; null when connected or no retry wait is scheduled |
| `last_error` | string or null | Most recent bounded error category from the table below |
| `last_error_at` | UTC datetime or null | Time `last_error` was recorded; null exactly when `last_error` is null |

A UTC datetime is an RFC 3339 date-time with an uppercase `T`, at most six
fractional-second digits, and the offset `Z` or `+00:00`; the consumer writes
whole seconds with `Z`.

Allowed `last_error` categories are:

- `rabbitmq_connection_failed`: a transient failure of the initial or a
  reconnect attempt;
- `rabbitmq_connection_lost`: the loss of an established connection, its
  channel, or its broker consumer;
- `package_reconciliation_failed`: a terminal application failure of a
  package-commit delivery;
- `request_reconciliation_failed`: a terminal application failure of a
  request-event delivery; and
- `git_reconciliation_failed`: a terminal application failure of a pull
  request delivery.

The category and timestamp retain the latest process-lifetime failure until a
later failure replaces them or the process restarts. They are not cleared by a
successful message or reconnect. Raw exception text is never stored in Redis.
PostgreSQL failures during delivery processing use the package, request, or
Git reconciliation category for the path that failed; the heartbeat does not
expose a second overlapping database-specific category. The counters include
the deliveries of both families; they are not split by family.
Fatal startup failures may terminate before a heartbeat can report them and
remain observable through process exit and CRITICAL logs.

All counters start at zero once per process start and are monotonically
non-decreasing for that process. They do not reset on reconnect. They are
ephemeral diagnostics, not durable domain metrics, and disappear with the
heartbeat after process death or prolonged Redis unavailability.

Example connected heartbeat:

```json
{
  "status": "connected",
  "heartbeat_at": "2026-09-08T15:42:30Z",
  "process_started_at": "2026-09-08T14:00:00Z",
  "status_since": "2026-09-08T15:40:12Z",
  "events_received": 12847,
  "events_relevant": 342,
  "events_processed": 338,
  "processing_failed": 4,
  "reconnect_attempts": 2,
  "next_retry_seconds": null,
  "last_error": "request_reconciliation_failed",
  "last_error_at": "2026-09-08T15:31:04Z"
}
```

Every Redis operation catches `RedisError`. A failed write, including one that
exceeds its fixed time bound, logs one bounded WARNING
(`ibs_consumer_heartbeat_write_failed`) and leaves the in-memory status and
counters available for the next scheduled write. Redis unavailability never
changes domain processing or AMQP settlement.

### Consumer States

| Status | Producer | Meaning |
|---|---|---|
| `connected` | Consumer | Connection, topology, and broker consumer are active |
| `disconnected` | Consumer | An established connection, channel, or broker consumer was just lost and cleanup precedes reconnect |
| `reconnecting` | Consumer | Initial connection recovery or a reconnect attempt/wait is active |
| `disabled` | Status API | `IBS_RABBITMQ_ENABLED=false`; no consumer is expected to run |
| `unreachable` | Status API | Consumer liveness cannot be established from a valid fresh heartbeat |

`disabled` and `unreachable` are never written by the consumer.

## Status API

### Get IBS Consumer Status

**`GET /api/v1/ibs-consumer/status`**

**`Access: Authenticated`**

The endpoint has no query parameters. It returns the standard single-resource
envelope and HTTP 200 for every operational status.

#### Behavior

1. If `IBS_RABBITMQ_ENABLED=false`, return `disabled` without reading Redis.
   This rule ignores any stale key left by a previously enabled process.
2. Otherwise, read `sentinel:ibs_consumer_status` through `REDIS_URL`.
3. Return `unreachable` when Redis raises any `RedisError`, the key is absent,
   the value is not a JSON object matching the complete heartbeat schema, a
   timestamp is invalid or in the future, timestamp ordering is invalid, or
   `heartbeat_at` is more than 60 seconds old.
4. For a valid fresh heartbeat, return its consumer-written status and fields.

Valid timestamp ordering requires
`process_started_at <= status_since <= heartbeat_at`. Counters must satisfy the
non-negative integer types above; a JSON boolean or a number with a fraction
or exponent is not an integer. `events_processed` and `processing_failed`
must each be no greater than `events_relevant`, and `events_relevant` must be no
greater than `events_received`. `next_retry_seconds` must be null when `status`
is `connected`, and `last_error_at` must be null exactly when `last_error` is
null. Unknown status or error-category values make the heartbeat invalid.
Additional JSON fields are ignored; missing required fields are invalid.

The endpoint does not return `REDIS_UNAVAILABLE`: inability to read Redis is a
successful observation that consumer liveness cannot be confirmed, as allowed
by the status-reporting exception in `docs/api-spec.md`.

#### Response Schema

| Field | Type | `disabled` / `unreachable` | Consumer-written states |
|---|---|---|---|
| `status` | string | Required | Required |
| `heartbeat_at` | datetime or null | `null` | Heartbeat value |
| `process_started_at` | datetime or null | `null` | Heartbeat value |
| `status_since` | datetime or null | `null` | Heartbeat value |
| `events_received` | integer or null | `null` | Heartbeat value |
| `events_relevant` | integer or null | `null` | Heartbeat value |
| `events_processed` | integer or null | `null` | Heartbeat value |
| `processing_failed` | integer or null | `null` | Heartbeat value |
| `reconnect_attempts` | integer or null | `null` | Heartbeat value |
| `next_retry_seconds` | integer or null | `null` | Heartbeat value or `null` |
| `last_error` | string or null | `null` | Heartbeat value or `null` |
| `last_error_at` | datetime or null | `null` | Heartbeat value or `null` |

The API never returns stale or partially valid heartbeat fields alongside
`unreachable`. This prevents clients from mistaking expired process counters
for current observations.

Connected response example:

```json
{
  "data": {
    "status": "connected",
    "heartbeat_at": "2026-09-08T15:42:30Z",
    "process_started_at": "2026-09-08T14:00:00Z",
    "status_since": "2026-09-08T15:40:12Z",
    "events_received": 12847,
    "events_relevant": 342,
    "events_processed": 338,
    "processing_failed": 4,
    "reconnect_attempts": 2,
    "next_retry_seconds": null,
    "last_error": "request_reconciliation_failed",
    "last_error_at": "2026-09-08T15:31:04Z"
  }
}
```

Disabled response example:

```json
{
  "data": {
    "status": "disabled",
    "heartbeat_at": null,
    "process_started_at": null,
    "status_since": null,
    "events_received": null,
    "events_relevant": null,
    "events_processed": null,
    "processing_failed": null,
    "reconnect_attempts": null,
    "next_retry_seconds": null,
    "last_error": null,
    "last_error_at": null
  }
}
```

The `unreachable` response has the same null field values as `disabled`, with
`"status": "unreachable"`.

## Error and Recovery Summary

| Condition | Immediate outcome | Recovery owner |
|---|---|---|
| Malformed or unsupported delivery | Sanitized warning and ACK | None required; poison input is discarded |
| Valid irrelevant delivery | ACK | None required |
| Duplicate or out-of-order delivery | Current-state no-op and ACK | None required |
| IBS HTTP failure after shared retries, incomplete request point detail (including HTTP 404 before REST visibility), or an IBS API credentials-not-configured or authentication failure | Roll back incomplete work, count failure, ACK | Corresponding periodic fetcher or later event |
| PostgreSQL failure during delivery | Roll back, count failure, ACK | Corresponding periodic fetcher or later event |
| Partial per-track package reconciliation | Keep committed siblings, count delivery failure, ACK | Track fetcher or later event for failed tracks; for a consumer-mode convergence failure, the owner in `ibs-track-release-detection.md` (Shared Reconciliation Boundary) |
| Partial per-track request reconciliation | Keep committed siblings, count delivery failure, ACK | Request fetcher or later event for failed tracks |
| SMELT or `src.suse.de` failure after shared retries, including HTTP 401 for `SUSE_GIT_TOKEN`, during a pull request delivery | Roll back incomplete work, count failure, ACK | `detect_git_track_releases` or later event |
| Partial per-track Git reconciliation | Keep committed siblings, count delivery failure, ACK | `detect_git_track_releases` or later event for failed tracks |
| `SUSE_GIT_TOKEN` empty or unset | Pull request family not bound | `detect_git_track_releases`, which fails at its token guard until the token is supplied |
| Connection loss or broker cancellation | Cancel handler, no dead-channel settlement, reconnect with a new queue | Corresponding periodic fetcher for lost messages |
| Redis unavailable | Continue consumption; heartbeat/status degrades | Next heartbeat write after Redis recovers |
| Fatal TLS, RabbitMQ authentication, exchange, or topology condition | Exit non-zero | Operator correction and orchestrator restart |
| `MemoryError`, or an unclassified exception outside a delivery's application processing | CRITICAL; no settlement; best-effort closure; exit non-zero | Orchestrator restart; corresponding periodic fetcher for the lost delivery |
| Consumer or corresponding fetcher disabled | No event acceleration or polling recovery from that component | Operator re-enables the component |

### Structured Logs

Consumer logs use these event names and fields. Standard correlation fields
are added by the logging infrastructure and are not repeated here; delivery
events carry `ibs_event_id`, lifecycle events never do.

| Event | Level | Required fields | Optional fields |
|---|---|---|---|
| `ibs_consumer_disabled` | INFO | — | — |
| `ibs_consumer_started` | INFO | `pull_request_events` | — |
| `ibs_consumer_startup_failed` | CRITICAL | `reason_category` | — |
| `ibs_consumer_connected` | INFO | — | — |
| `ibs_consumer_connection_failed` | WARNING | `reason_category` | — |
| `ibs_consumer_connection_lost` | WARNING | `reason_category` | — |
| `ibs_consumer_reconnect_scheduled` | INFO | `delay_seconds` | — |
| `ibs_consumer_fatal` | CRITICAL | `reason_category` | — |
| `ibs_consumer_delivery_malformed` | WARNING | `reason_category` | `routing_key` |
| `ibs_consumer_delivery_irrelevant` | DEBUG | `routing_key` | `project`, `package`, `request_number`, `repository`, `pull_request_number` |
| `ibs_consumer_delivery_processed` | INFO | `routing_key`, `track_count` | `project`, `package`, `request_number`, `repository`, `pull_request_number` |
| `ibs_consumer_delivery_failed` | ERROR | `routing_key`, `reason_category` | `project`, `package`, `request_number`, `repository`, `pull_request_number`, `http_status`, `track_count`, `failed_track_count` |
| `ibs_consumer_delivery_cancelled` | WARNING | — | `routing_key` |
| `ibs_consumer_heartbeat_write_failed` | WARNING | `error_type` | — |
| `ibs_consumer_shutdown_started` | INFO | — | — |
| `ibs_consumer_shutdown_deadline_exceeded` | WARNING | — | — |
| `ibs_consumer_stopped` | INFO | — | — |

`ibs_consumer_started` follows the PostgreSQL verification and the client
creation and precedes the first connection attempt; it is the process's
readiness evidence (`docs/features/platform/testing-strategy.md`, Process
Readiness). Its boolean `pull_request_events` states whether the pull request
family is bound, so an operator can tell a missing `SUSE_GIT_TOKEN` from an
absence of events. `routing_key` appears only when it is one of the fixed
bindings, and `project` and `package` only under the `SUSE:` rule of
[Correlation Scope](#correlation-scope). `request_number` is the validated
`number` of a request event; `repository` and `pull_request_number` are the
validated `repository.full_name` and `number` of a pull request event.
`track_count` counts the selected tracks, which for a request event are its
selected track scopes, and `failed_track_count` those with a `failed` outcome.
`http_status` accompanies a failed point lookup whose `reason_category` is
`http_status`. `error_type` is the exception class
name only. `reason_category` is a bounded internal classification, never
upstream or exception text. At minimum it distinguishes:

- startup: PostgreSQL unavailable;
- connection failure: network, timeout, TLS handshake, and AMQP protocol or
  broker errors;
- connection loss: connection lost, channel lost, and broker consumer
  cancellation;
- fatal: invalid TLS configuration, TLS verification failure, authentication
  rejection, access refused, missing exchange, topology precondition failure,
  memory exhaustion, and an unexpected exception;
- malformed delivery: unsupported routing key, unsupported content type,
  invalid UTF-8, invalid JSON, non-object root, invalid `project` or
  `package`, invalid `number`, and an invalid `repository`, `pull_request`, or
  base branch of a pull request event; and
- failed delivery: a failed track outcome, a selection failure (for a pull
  request event, also a failed SMELT codestream lookup), a failure propagated
  by the reconciliation boundary, and an unexpected exception; for
  a request event, a failed or incomplete point lookup also uses the bounded
  category of the IBS request operation that caused it
  (`ibs-submission-tracking.md`, Structured Logs), such as `http_status`,
  `transport`, or `credentials_not_configured`.

## Security

- TLS verification is always enabled and uses the shared combined trust store.
- `IBS_RABBITMQ_URL` can contain credentials and is never emitted in logs,
  heartbeat data, API responses, or settings representations.
- Sentinel has consume-only behavior: it never publishes to `pubsub` or any
  other AMQP exchange.
- Fixed exact bindings minimize intake of unrelated payloads and personal data.
  Pull request payloads carry the names, usernames, email addresses, and
  avatars of their author, sender, assignees, reviewers, and merger, and free
  text in their title and body; no other event type of `src.suse.de` is
  bound.
- Only the minimal event identity fields are parsed; of a pull request body,
  only the exact `PR:` lines. Current domain state is obtained through
  authenticated IBS REST and `src.suse.de` operations and anonymous SMELT
  requests under their owning contracts.
- `SUSE_GIT_TOKEN` is a secret (`docs/conventions.md`, Secret Field Typing),
  sent only to `https://src.suse.de` under
  `docs/features/packages/git-track-release-detection.md` (Security and
  Privacy), and never emitted in logs, heartbeat data, or API responses.
- Raw payloads, actor identities, comments, descriptions, file lists, pull
  request titles, bodies, and branch names, and raw upstream errors are
  neither persisted nor logged.
- The status endpoint exposes only process state, timestamps, bounded
  categories, and aggregate process-scoped counters. It exposes no broker URL,
  credential, payload identity, request content, project, package, or
  repository.

## Testing Requirements

Implementation tests must cover:

- passive `pubsub` declaration with the expected `topic` and durable
  arguments, server-named exclusive non-durable auto-delete queue, exact
  bindings, heartbeat 60, and prefetch 1;
- the thirteen bindings with a non-empty `SUSE_GIT_TOKEN`, only the three IBS
  bindings without one, and `pull_request_events` of `ibs_consumer_started`
  in both cases;
- rejection and ACK of unsupported routing keys, wrong content type, invalid
  UTF-8, malformed JSON, non-object JSON, and invalid required field types;
- the content type of each family: `application/json` rejected for an IBS key
  and `application/octet-stream` for a pull request key, a parameterized or
  differently cased value for both, and an ignored content encoding;
- pull request parsing that consumes only `number`, `repository.full_name`,
  `pull_request.base.ref`, and the exact `PR:` lines of `pull_request.body`:
  each invalid type, a repository that violates the segment rule, exceeds 255
  characters, or has another owner than the routing key, a repeated consumed
  member at each level, an absent and a `null` body, `PR:` lines with
  surrounding whitespace, another prefix, and invalid segments, and payload
  state that is never consulted;
- the pull request handler: selection before any `src.suse.de` request, an
  irrelevant event, a failed SMELT lookup, a failed track outcome, HTTP 401 of
  `SUSE_GIT_TOKEN`, `git_reconciliation_failed` as `last_error`, and no fetcher
  module imported;
- package parsing that consumes only non-empty `project` and `package` and
  ignores all other fields;
- consumer-mode package reconciliation: a unit that would register a Ticket
  convergence effect fails without commit, audit event, or publication;
- the delivery exception boundary: every propagated failure ends the delivery
  with one ACK and consumption continues, while `MemoryError` exits non-zero
  without settlement;
- request parsing that consumes only `number`, an integer from 1 to
  2,147,483,647 without a fraction or exponent and not repeated, point-fetches
  current REST truth, and never trusts the event `id`, state, or actions;
- sequential handling and absence of a second in-flight delivery;
- one application attempt after shared HTTP retries, with no NACK, reject,
  requeue, in-memory retry, Celery task, or broker publication;
- ACK behavior for success, idempotent no-op, irrelevance, malformed input, and
  terminal application failure;
- per-delivery UUIDv7 `ibs_event_id` binding and reset for every terminal and
  cancellation path;
- rollback of incomplete work and retention of independently committed sibling
  outcomes;
- cancellation cleanup and no settlement after channel or connection death;
- transient reconnect delay, cap, fresh queue creation, and process-scoped
  counter retention across reconnects;
- fatal TLS/RabbitMQ-authentication/exchange/topology classification versus
  transient broker/network classification;
- graceful completion within the 30-second shutdown deadline and forced
  cancellation after it;
- PostgreSQL startup requirement and Redis-independent event processing;
- atomic heartbeat writes through `REDIS_URL`, 30-second refresh, 60-second
  TTL, immediate state writes, process-start counter reset, and `RedisError`
  degradation;
- status API `connected`, `disconnected`, `reconnecting`, `disabled`, and
  `unreachable` responses, including HTTP 200 for absent, malformed, stale, or
  unreadable heartbeat state;
- heartbeat invariant validation and omission of stale fields from an
  `unreachable` response;
- no Celery app, task, broker, result backend, Redbeat, or fetcher-registry
  dependency; and
- sanitized logs, heartbeat values, and API responses with no raw message,
  credential, or personal identifier.

## Known Limitations

- The exclusive queue is intentionally transient. Deliveries queued during a
  connection failure can be lost when the queue disappears.
- A slow IBS, `src.suse.de`, SMELT, or PostgreSQL operation can build a
  broker-side backlog because processing is sequential, and a delivery of one
  family delays the deliveries of the other. Bounded HTTP timeouts and retries
  prevent an HTTP operation from waiting indefinitely; the design
  intentionally avoids concurrent handlers. A pull request delivery usually
  takes seconds, but one of a package with a very long changelog, such as
  `kernel-source`, can take tens of seconds, and the shutdown deadline can
  cancel it; its committed tracks remain.
- The number of `PR:` lines that a pull request body may name is not limited.
  A body that names many packages, written by anyone who can open or edit a
  pull request in `products`, makes one delivery reconcile inline at most the
  Git tracks that a nightly run reconciles, and delays every later delivery of
  both families meanwhile. Every outcome still comes from the current state,
  and a repeated edit finds fewer tracks in scope. Real codestream pull
  requests name up to a few dozen package pull requests.
- The pull request family covers only `pool` and `products`. The routing key of
  a reopen, `pull_request.reopened`, and the exchange of private repositories
  are known from the forwarder's source and were not observed live
  (`docs/data-sources.md`, IBS/OBS RabbitMQ Event Bus). If the forwarder
  changed its keys, the bindings would silently receive nothing and the
  nightly run would observe every Git track alone.
- RabbitMQ does not emit a complete request transition history, including
  request reopens. Request polling remains mandatory for automatic convergence.
- Recovery is available only while the corresponding polling owner is enabled
  and sufficient authoritative IBS evidence remains discoverable.
- The consumer cannot reconcile a package, track, or Product that Sentinel has
  not already represented. Package-tree recovery remains outside this
  integration.
- The passive declaration cannot detect an exchange of another type or
  durability. If IBS replaced `pubsub` with a non-topic exchange of the same
  name, the consumer would still start: a fanout exchange, or a headers
  exchange whose argument-less bindings match every message, would deliver
  every event family, which the routing-key check discards as malformed, while
  a direct exchange would route the exact bindings unchanged. Topic routing
  was confirmed behaviorally during contract verification
  (`docs/data-sources.md`, IBS/OBS RabbitMQ Event Bus), and polling remains
  the recovery owner.

## Cross-References

- `docs/architecture.md` — continuous event-driven integration and process
  boundaries
- `docs/api-spec.md` — authentication, response envelopes, and
  status-reporting behavior
- `docs/conventions.md` — transaction hygiene, Redis keys/errors, external
  contract verification, and specification rules
- `docs/data-sources.md` — IBS RabbitMQ and IBS REST source catalog
- `docs/features/integrations/ibs-integration.md` — authoritative IBS REST
  request and source contracts
- `docs/features/packages/ibs-submission-tracking.md` — request reconciliation,
  delivery state, persistence, and polling recovery
- `docs/features/packages/ibs-track-release-detection.md` — package-commit
  selection and shared track reconciliation
- `docs/features/packages/ibs-product-release-detection.md` — independent
  polling-only Product release detection
- `docs/features/packages/git-track-release-detection.md` — pull request event
  selection and the shared Git track reconciliation
- `docs/configuration.md` — `SUSE_GIT_TOKEN` and `SMELT_API_URL`
- `docs/features/platform/logging.md` — structured logs and correlation context
- `docs/features/platform/networking.md` — shared HTTP retries, timeouts, and
  TLS trust store
