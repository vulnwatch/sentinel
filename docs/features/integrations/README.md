# Integrations

Technical boundaries for authoritative IBS REST evidence, anonymous Product
repository downloads, RabbitMQ wake-up delivery, and the SUSE Bugzilla
needinfo count.

## Specs

```
ibs-integration.md                IBS REST source/request evidence and anonymous Product repository downloads
product-repository-downloads.md   Download, integrity, and document rules of published Product RPM repositories
ibs-rabbitmq-integration.md       Standalone IBS RabbitMQ wake-up consumer, heartbeat, status API
bugzilla-needinfo-count.md        Count of open Bugzilla needinfo requests to the security team
```

## Relationships

- `ibs-integration.md` defines the credentialed IBS API client used by track
  release detection, submission tracking, and the advisory attribution and the
  track release and GA evidence of Product release detection, plus the
  separate anonymous Product repository download boundary used by Product
  release detection. Package maintainership is consumed from SMELT, not IBS.
- `product-repository-downloads.md` defines how a published Product RPM
  repository is addressed and read: the download origin, the request and
  redirect rules, integrity, resource, and XML safety, and the `updateinfo`
  and `primary` documents. Its consumers, Product release detection in
  `packages/`, decide which repositories they read and what a result means.
- `ibs-rabbitmq-integration.md` defines the standalone event consumer that uses
  package and request events of IBS, and pull request events of `src.suse.de`,
  only to accelerate the polling-owned IBS track release, IBS submission, and
  Git track release reconciliation workflows. It also owns the ephemeral
  heartbeat and consumer-status API.
- `bugzilla-needinfo-count.md` reads, on request, the number of open SUSE
  Bugzilla bugs that ask the security team for information, and caches it
  briefly in Redis. It stores nothing in PostgreSQL and relates to no Ticket;
  the links between CVEs and their public bugs belong to
  `tickets/cve-sync-bugzilla.md`.
- The IBS and repository-download specs are pure infrastructure — business
  logic lives in `packages/` and `tickets/` specs that consume these layers.
