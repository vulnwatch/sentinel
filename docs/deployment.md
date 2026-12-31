# Deployment Guide

Operational guide for deploying and configuring Sentinel across
environments: local development, staging, and production.

For environment variable reference, see `docs/configuration.md`.
For architectural decisions and design constraints, see
`docs/architecture.md`.

## Contents

- [Prerequisites](#prerequisites)
  - [Software Requirements](#software-requirements)
  - [Network Access (Staging/Production)](#network-access-stagingproduction)
- [External Service Registration](#external-service-registration)
  - [IdP Client Registration (id.suse.com)](#idp-client-registration-idsusecom)
- [Environments](#environments)
  - [Local Development](#local-development)
  - [Staging Deployment](#staging-deployment)
  - [Production Deployment](#production-deployment)
- [CI Pipeline](#ci-pipeline)
  - [Workflow Inventory](#workflow-inventory)
  - [Workflow Conventions](#workflow-conventions)
  - [Container Build Conventions](#container-build-conventions)
- [Release Process](#release-process)
  - [Platform Version and Source of Truth](#platform-version-and-source-of-truth)
  - [Semantic Versioning Policy](#semantic-versioning-policy)
  - [Pre-1.0 Policy](#pre-10-policy)
  - [1.0.0 Graduation](#100-graduation)
  - [Consumer Compatibility](#consumer-compatibility)
  - [How It Works](#how-it-works)
  - [Creating a Release](#creating-a-release)
  - [Squash Merge](#squash-merge)
  - [Changelog](#changelog)
  - [Pipeline Chain](#pipeline-chain)
  - [Version Locations](#version-locations)
  - [Image Tag Semantics](#image-tag-semantics)
  - [Release Supply-Chain Artifacts](#release-supply-chain-artifacts)
  - [Release Publication and Immutability](#release-publication-and-immutability)
  - [API Documentation Publication](#api-documentation-publication)
  - [Container Image Retention](#container-image-retention)
  - [Configuration Files](#configuration-files)
  - [Repository Secrets](#repository-secrets)
- [Process Architecture](#process-architecture)
  - [Container Images](#container-images)
  - [Singleton Processes](#singleton-processes)
  - [Celery Worker Pool Requirement](#celery-worker-pool-requirement)
  - [Startup Ordering](#startup-ordering)
  - [Git Worker Volume](#git-worker-volume)
  - [Git Worker Resources](#git-worker-resources)
  - [Timezone and Locale Requirements](#timezone-and-locale-requirements)
  - [Python Interpreter Limits](#python-interpreter-limits)
  - [Clock Synchronization](#clock-synchronization)
  - [Sentinel Host](#sentinel-host)
  - [Kubernetes Workloads](#kubernetes-workloads)
- [Operations](#operations)
  - [Database Migrations](#database-migrations)
  - [CLI Operational Access](#cli-operational-access)
  - [Health Checks](#health-checks)
  - [Product Catalog Initialization](#product-catalog-initialization)
  - [Package Name Initialization](#package-name-initialization)
  - [CNA Auto-Ignore Initialization](#cna-auto-ignore-initialization)
  - [Redis Durability, Memory, and Persistence](#redis-durability-memory-and-persistence)
  - [CVSS Recalculation Recovery](#cvss-recalculation-recovery)
  - [Log Aggregation](#log-aggregation)
  - [Image Vulnerability Monitoring](#image-vulnerability-monitoring)
  - [Python Forward-Compatibility Check](#python-forward-compatibility-check)
  - [Troubleshooting](#troubleshooting)

---

## Prerequisites

### Software Requirements

| Component | Minimum Version | Purpose |
|-----------|----------------|---------|
| Docker Engine or Docker Desktop | No independent floor | Repository-managed local development and test container runtime; must support the required Compose plugin. Also runs the pinned shell lint tools of the pre-commit hook (`shellcheck`, `shfmt`, `actionlint`), so none of them is installed locally. See `docs/conventions.md` (Shell Scripting) |
| Docker Compose CLI plugin | 2.32.2+ | Repository-managed development and test orchestration |
| PostgreSQL | 19+ | Primary database |
| Redis | 8+ | Session cache, login lockout, Celery broker |
| Git | 2.32+ | Git-based CVE fetcher operations (Git worker only; installed in the image, and on the developer host for the local Git worker) |
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | 0.13.6+ | Manages the Python interpreter of `backend/.python-version` and all backend dependencies for local development (see "Quick Start" below) and for the image-smoke harness, which runs host pytest and its timeout supervisor on that interpreter (see `docs/features/platform/testing-strategy.md`, Image / Container Smoke Testing). Development only |
| [gh](https://cli.github.com/) | any recent release | Strongly recommended, development only — manages issues, pull requests, and GitHub Flow from the command line. See `docs/conventions.md` (Git Conventions) |
| [glab](https://gitlab.com/gitlab-org/cli) | any recent release | Optional, development only — interacts with SUSE-internal GitLab repositories, issues, and merge requests (e.g., SMELT, SMASH). Requires authentication against `gitlab.suse.de`. See `AGENTS.md` (Local Environment) |
| [gitleaks](https://github.com/gitleaks/gitleaks) | any recent release | Optional, development only — scans staged changes for secrets via the pre-commit hook. Local-only; no CI job performs secret scanning. See `docs/features/platform/testing-strategy.md` (Pre-Commit Hooks) |

Repository tooling uses one Docker Compose minimum rather than maintaining
different local toolchains. The image-smoke harness determines the 2.32.2 floor
because it requires `--pull never` for both `up` and one-shot `run` operations.
Simpler development-stack commands use that same supported baseline. See
`docs/features/platform/testing-strategy.md` (Image / Container Smoke Testing)
for the full justification.

PostgreSQL needs no server setting for Sentinel's JIT handling: every
connection of Sentinel's runtime process roles and CLI disables the JIT
compiler when it opens, whatever `jit` the server sets (`docs/conventions.md`,
PostgreSQL JIT), so operators leave `jit` at its default.

Redis needs no module: Sentinel uses only commands of the Redis core. Operators
SHOULD run Redis without the modules that the official `redis` 8 image bundles
(RediSearch, RedisJSON, RedisBloom, and RedisTimeSeries), which removes their
native code from the attack surface. The image's entrypoint loads every bundled
module whenever it starts `redis-server`, so a deployment of that image starts
`redis-server` directly instead, as the image's non-root `redis` user (uid
999), with no capabilities and no privilege escalation (for example
`--cap-drop ALL --security-opt no-new-privileges`, or the Pod Security
`restricted` settings): that entrypoint is also what drops these privileges
when it starts as root. The data types that the server
builds in as modules, such as `vectorset`, cannot be left out; Sentinel does not
use them either. Development, CI, and the tests run Redis the same way (see
Workflow Conventions, PostgreSQL and Redis images).

### Network Access (Staging/Production)

Sentinel requires outbound access to:

| Service | Host | Port | Purpose |
|---------|------|------|---------|
| SUSE IdP | `id.suse.com` | 443 | SSO authentication (OIDC) |
| IBS API | `api.suse.de` | 443 | Build service integration |
| IBS Product repositories | `download.suse.de` | 443 | Anonymous Product repository metadata, and the package headers of Product repositories of Git tracks, for the Product release detection of IBS and Git tracks (`IBS_DOWNLOAD_BASE_URL`) |
| IBS Product repository redirect target | `dist.suse.de` | 443 | Permitted same-path redirect target of the updateinfo and primary artifacts and of package headers |
| IBS RabbitMQ | `rabbit.suse.de` | 5671 | Real-time event consumption |
| SUSE Git (Gitea API) | `src.suse.de` | 443 | Package changelogs and pull requests of Git codestreams (`detect_git_track_releases`, Celery worker; pull request events, IBS RabbitMQ consumer) |
| SMELT | `smelt.suse.de` | 443 | Product/package data; codestream locations of Git tracks, also from the IBS RabbitMQ consumer |
| AIMAAS | `aimaas.suse.de` | 443 | Product lifecycle, CVSS thresholds |
| NVD | `services.nvd.nist.gov` | 443 | CVE data |
| Red Hat Security Data API | `access.redhat.com` | 443 | CVE enrichment (CVSS, CWE, references, package names) |
| FIRST.org EPSS API | `api.first.org` | 443 | EPSS scores (CVE exploitation likelihood) |
| CISA KEV | `www.cisa.gov` | 443 | KEV catalog download |
| OSV API | `api.osv.dev` | 443 | CVE enrichment (affected versions, external identifiers, references, package names) |
| GitHub REST API | `api.github.com` | 443 | GitHub Advisory Database sync (`sync_ghsa_advisories`) |
| GitHub | `github.com` | 443 | MITRE cvelistV5 repository clone/fetch |
| GitHub raw content | `raw.githubusercontent.com` | 443 | CVE Program CNA list download (`sync_mitre_cnas`) |
| git.kernel.org | `git.kernel.org` | 443 | Linux kernel vulnerability repo clone/fetch |
| Slack Web API | `slack.com` | 443 | User picture lookup (`sync_slack_avatars`) |
| SUSE Bugzilla | `bugzilla.suse.com` | 443 | Public bug of each CVE (`sync_bugzilla_bugs`, Celery worker); count of needinfo requests to the security team (API server, `docs/features/integrations/bugzilla-needinfo-count.md`) |

---

## External Service Registration

### IdP Client Registration (id.suse.com)

Before SSO authentication works, you must register Sentinel as an OIDC
client on the SUSE identity provider (`id.suse.com`).

#### Steps

1. Request a new OIDC client registration (contact the IdP
   administrators or use the self-service portal if available)
2. Provide the following client configuration:
   - **Client type**: Confidential (server-side application)
   - **Grant type**: Authorization Code
   - **Scopes**: `openid profile email`
   - **Redirect URIs** (register all environments that will use this
     client):
     - `https://sentinel.suse.de/auth/callback` (production)
     - `https://sentinel-staging.suse.de/auth/callback` (staging)
     - `http://localhost:{port}/auth/callback` (local development, where
       `{port}` is the port of the UI development server)
3. After registration, you will receive:
   - `client_id` — set as `SSO_CLIENT_ID`
   - `client_secret` — set as `SSO_CLIENT_SECRET`

#### Environment-Specific Configuration

Each Sentinel instance must set `SSO_REDIRECT_URI` to the value matching
its environment:

| Environment | `SSO_REDIRECT_URI` |
|-------------|-------------------|
| Production | `https://sentinel.suse.de/auth/callback` |
| Staging | `https://sentinel-staging.suse.de/auth/callback` |
| Local dev | `http://localhost:{port}/auth/callback`, where `{port}` is the port of the UI development server |

The IdP validates that the `redirect_uri` in each authorization request
matches one of the registered URIs. A mismatch causes the IdP to reject
the request with a `redirect_uri_mismatch` error.

All environments share the same `SSO_CLIENT_ID` and `SSO_CLIENT_SECRET`
— only `SSO_REDIRECT_URI` differs.

---

## Environments

### Local Development

Repository-managed local development uses Docker Engine or Docker Desktop with
the Docker Compose CLI plugin. Podman compatibility wrappers, standalone
`docker-compose`, and command-selection overrides are not supported. This
tooling policy is separate from the deployment-agnostic OCI image contract.

#### Quick Start

```bash
# Install dependencies (downloads the Python version of
# backend/.python-version and creates backend/.venv automatically if not
# already present)
cd backend && uv sync

# (Optional) Enable the repository's local git hooks for fast pre-commit
# feedback. Scoped to this repo via --local; does not affect other repos.
# See docs/features/platform/testing-strategy.md (Pre-Commit Hooks).
git config --local core.hooksPath .githooks

# Start PostgreSQL + Redis containers
./scripts/dev-env.sh up

# Run database migrations
cd backend && uv run alembic upgrade head

# Start the backend API server. --no-proxy-headers as in the image's API
# command (see "Container Images" below): the UI development server proxies
# /api to it over loopback.
cd backend && uv run uvicorn app.main:app --reload --port 8000 --no-proxy-headers

# Start Celery worker (separate terminal)
# --pool=prefork is explicit here for clarity — it is also Celery's own
# default. See "Celery Worker Pool Requirement" below: no other pool is
# supported.
cd backend && uv run celery -A app.celery_app worker --pool=prefork

# Start the Git worker (separate terminal) — the same command as the
# production Git worker (see "Container Images" below). It is the only
# worker consuming the `git` queue of the Git-based CVE fetchers, and
# clones into GIT_CLONE_BASE_DIR (see "Local Environment Variables").
# -n gives it a node name distinct from the general worker on this host.
cd backend && uv run celery -A app.celery_app worker -Q git --pool=prefork -n git@%h

# Start Celery Beat scheduler (separate terminal)
cd backend && uv run celery -A app.celery_app beat
# Note: the redbeat scheduler class is configured in the Celery app
# settings (beat_scheduler). No --scheduler CLI flag is needed.

# Start the IBS RabbitMQ consumer (separate terminal; optional) — the same
# command as in production. It needs the SUSE network for rabbit.suse.de and
# IBS_USERNAME/IBS_SSH_PRIVATE_KEY for its IBS API requests; without network
# access it stays in its reconnect loop. IBS_RABBITMQ_ENABLED=false makes it
# exit immediately.
cd backend && uv run python -m app.ibs_consumer
```

#### Local Environment Variables

Create `backend/.env` for local development:

```bash
# Required (app refuses to start without this)
JWT_SECRET_KEY=local-development-secret-minimum-32-characters

# Connection settings (defaults work with scripts/dev-env.sh)
DATABASE_URL=postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel
REDIS_URL=redis://localhost:6379/0
CELERY_BROKER_URL=redis://localhost:6379/1

# Git-based fetchers: an absolute, writable clone directory (the default
# /var/lib/sentinel/git is usually not writable on a developer host)
GIT_CLONE_BASE_DIR=/tmp/sentinel-git

# Debug
DEBUG=true
```

#### Creating the First Local User

Create a local admin user via CLI:

```bash
cd backend && uv run python -m app.cli manage-user create \
  --username admin \
  --email admin@example.com \
  --role admin
```

To work with a complete fictional dataset instead, load the example dataset
into a new database (below).

#### Loading the Example Dataset

The example dataset is a fictional dataset for local development and
end-to-end tests: users for every role, Tickets in every status, CVEs,
Products, packages, IBS requests, and entries in every audit trail
(`docs/features/platform/example-dataset.md`). It is loaded only into a newly
created database, never into a staging or production database. Every dataset
user has the documented password `example-dataset-password`, so a dataset
backend must be reachable only from the developer's host or from inside its
test environment: publish its API port on the loopback interface only.

The load requires PostgreSQL and valid application settings
(`docs/configuration.md`); it uses no Redis, Celery broker, or network
access, and disables every fetcher. Run it after the migrations and before
starting any other Sentinel process:

1. Create a new, empty database.
2. Migrate it: `alembic upgrade head`.
3. Load the dataset: `sentinel example-data load`.
4. Start the API server and, optionally, the Celery worker and Beat. The IBS
   RabbitMQ consumer is not needed; if it runs, set
   `IBS_RABBITMQ_ENABLED=false`.

From the published image, with the configuration of the target database in
`.env`. Inside a container, `localhost` is the container itself, so
`DATABASE_URL`, `REDIS_URL`, and `CELERY_BROKER_URL` name hosts that the
container reaches, for example PostgreSQL and Redis containers on the same
container network:

```bash
docker run --rm --env-file .env ghcr.io/vulnwatch/sentinel:<version> \
  alembic upgrade head
docker run --rm --env-file .env ghcr.io/vulnwatch/sentinel:<version> \
  sentinel example-data load
docker run -d --env-file .env -p 127.0.0.1:8000:8000 \
  ghcr.io/vulnwatch/sentinel:<version>
```

Add the network option of your setup (for example `--network <name>`) to each
command. Host networking (`--network host`) ignores `-p`, and the image's
default command binds the API to every interface; with host networking, end
the API command with `uvicorn app.main:app --host 127.0.0.1 --port 8000
--no-proxy-headers` instead (see [Container Images](#container-images)). A
dataset backend is recreated, not upgraded: to move to another Sentinel
version, load that version's dataset into a new database. Migrating
an existing dataset database instead would create, enabled, every fetcher
that the new version adds.

From a local checkout, with a new database in the development PostgreSQL of
`scripts/dev-env.sh` (its container name is shown by `./scripts/dev-env.sh ps`):

```bash
docker exec <postgres-container> createdb -U sentinel sentinel_example
cd backend
export DATABASE_URL=postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel_example
uv run alembic upgrade head
uv run python -m app.cli example-data load
```

Start the local processes with the same `DATABASE_URL`. To reload the
dataset, drop the database and repeat these steps: the load refuses a
database that holds data, including a partially loaded dataset.

### Staging Deployment

#### Configuration Checklist

| Setting | Value | Notes |
|---------|-------|-------|
| `DATABASE_URL` | Staging PostgreSQL connection string | Dedicated staging DB |
| `JWT_SECRET_KEY` | Unique per environment (>= 32 chars) | Never reuse across environments |
| `REDIS_URL` | Staging Redis instance | |
| `SSO_ISSUER_URL` | `https://id.suse.com` | Same IdP for all environments |
| `SSO_CLIENT_ID` | Same as production | Single client registration |
| `SSO_CLIENT_SECRET` | Same as production | Single client registration |
| `SSO_REDIRECT_URI` | `https://sentinel-staging.suse.de/auth/callback` | Must match IdP registration |
| `CORS_ORIGINS` | Empty or unset | The UI is served from the API's origin and needs no entry (`docs/configuration.md`, Application) |
| `DEBUG` | `false` | Never enable debug in staging |
| `IBS_API_URL` | `https://api.suse.de` | |
| `IBS_USERNAME` / `IBS_SSH_PRIVATE_KEY` | Dedicated non-personal IBS account and the one-line base64 encoding of its unencrypted Ed25519 private-key file | Supply the key through the environment or secret store; never log it |
| `IBS_RABBITMQ_URL` | Credential-bearing AMQPS URL | Supply through the environment or secret store; never log it |
| `SUSE_GIT_TOKEN` | Read-only access token of Sentinel's service account on `src.suse.de` | Supply to the Celery worker and the IBS RabbitMQ consumer through the environment or secret store; never log it. Without it, every run of `detect_git_track_releases` fails at its token guard (`docs/features/packages/git-track-release-detection.md`), and the consumer binds no pull request event (`docs/features/integrations/ibs-rabbitmq-integration.md`) |
| `SLACK_BOT_TOKEN` | Bot token of SUSE's internal Slack app | Supply to the Celery worker through the environment or secret store; never log it. Empty or unset disables user pictures; the next run of `sync_slack_avatars` clears the stored ones (`docs/features/identity/user-avatars.md`) |
| `BUGZILLA_API_KEY` | API key of Sentinel's SUSE Bugzilla account | Supply to the API server through the environment or secret store; never log it. Empty or unset makes the needinfo count anonymous, so it counts only public bugs (`docs/features/integrations/bugzilla-needinfo-count.md`) |
| `UVICORN_TIMEOUT_LAME_DUCK` | `5` | API server only (see [Kubernetes Workloads](#kubernetes-workloads), API server restarts) |

#### Deployment Steps

1. **Database**: ensure PostgreSQL is running and accessible
2. **Redis**: ensure Redis is running and accessible
3. **Run migrations** (one-shot, before starting API):
   ```bash
    docker run --rm --env-file .env sentinel:latest \
     alembic upgrade head
   ```
4. **Start all runtime processes** defined in
   [Container Images](#container-images) — each as a separate
   container/process. On the first deployment of an environment, start
   Celery Beat only in step 11 (see
   [First Deployment Without Beat](#first-deployment-without-beat))
5. **Serve the host**: deploy the UI image and route the Sentinel host (see
   [Sentinel Host](#sentinel-host))
6. **Verify health** on the API container, not through the host, where
   these paths belong to the UI:
   - `GET /health` — liveness (API process is running)
   - `GET /ready` — readiness (PostgreSQL + Redis reachable)
7. **Verify SSO**: confirm that `GET /api/v1/auth/providers` through the
   host reports `sso` as `true`, then complete a test SSO login in the UI
8. **Initialize the Product catalog** (first deployment only): see
   [Product Catalog Initialization](#product-catalog-initialization)
9. **Initialize the maintained package names** (recommended, while no
   `sync_smelt_packages` run has succeeded): see
   [Package Name Initialization](#package-name-initialization)
10. **Place the curated CNAs under the auto-ignore policy** (first
    deployment only, recommended): see
    [CNA Auto-Ignore Initialization](#cna-auto-ignore-initialization)
11. **Start Celery Beat** (first deployment only), after steps 8 to 10

#### Staging-Specific Notes

- Staging and production run on Kubernetes. Their environment
  configuration is maintained outside this repository; this repository
  publishes the image and documents the runtime requirements that every
  deployment meets (see
  [Kubernetes Workloads](#kubernetes-workloads)). No workflow in this
  repository deploys an environment
- IBS/RabbitMQ integration is active — staging receives real events
- The example dataset is never loaded into staging: no user of
  `docs/features/platform/example-dataset.md` (Users) exists, because every
  dataset user has a public password
- Run the IBS RabbitMQ consumer as its own singleton process. It requires
  PostgreSQL, uses Redis only for best-effort status heartbeat publication,
  and has no Celery app or broker dependency. It reaches `src.suse.de` and
  `smelt.suse.de` for the pull request events of `src.suse.de` when it has
  `SUSE_GIT_TOKEN`

### Production Deployment

#### Configuration Checklist

Same as staging, with these differences:

| Setting | Value | Notes |
|---------|-------|-------|
| `SSO_REDIRECT_URI` | `https://sentinel.suse.de/auth/callback` | Production URI |
| `JWT_SECRET_KEY` | Unique production secret | Different from staging |

#### Deployment Steps

1. **Database migrations**: run as a one-shot job BEFORE deploying new
   application containers. Never run migrations automatically on API
   startup (multiple replicas could conflict).
2. **Deploy all runtime processes** defined in
   [Container Images](#container-images). On the first deployment of an
   environment, start Celery Beat only in step 9 (see
   [First Deployment Without Beat](#first-deployment-without-beat))
3. **Serve the host**: deploy the UI image and route the Sentinel host (see
   [Sentinel Host](#sentinel-host))
4. **Health checks**: configure orchestrator to use `/health` (liveness)
   and `/ready` (readiness) on the API container
5. **Verify**: confirm all services are healthy, check logs for errors
6. **Initialize the Product catalog** (first deployment only): see
   [Product Catalog Initialization](#product-catalog-initialization)
7. **Initialize the maintained package names** (recommended, while no
   `sync_smelt_packages` run has succeeded): see
   [Package Name Initialization](#package-name-initialization)
8. **Place the curated CNAs under the auto-ignore policy** (first
   deployment only, recommended): see
   [CNA Auto-Ignore Initialization](#cna-auto-ignore-initialization)
9. **Start Celery Beat** (first deployment only), after steps 6 to 8

#### Pre-Production Checklist

Before the first production deployment:

- [ ] IdP client registered with production redirect URI
- [ ] `JWT_SECRET_KEY` generated (cryptographically random, >= 32 chars)
- [ ] PostgreSQL provisioned and accessible
- [ ] Redis provisioned and accessible
- [ ] Dedicated, non-personal IBS service account created, with read access to
      the IBS projects Sentinel queries and an SSH public key registered for
      it. Read access includes the maintenance projects whose access is
      disabled, as IBS does for embargoed updates: such a project is readable
      only through a role in the project itself, so the account holds the
      `reader` role on every access-disabled request staging project and on
      `SUSE:Maintenance`, which IBS copies into the incident projects that it
      creates afterwards (`docs/features/integrations/ibs-integration.md`,
      Request Action Diff). It holds no IBS role other than `reader`. The key
      pair is Ed25519, generated without a passphrase for this account only,
      and not used elsewhere. `IBS_USERNAME` and `IBS_SSH_PRIVATE_KEY`
      supplied securely
      (`docs/features/integrations/ibs-integration.md`, IBS API Credentials
      and Security)
- [ ] IBS RabbitMQ credential-bearing URL supplied securely
- [ ] `GITHUB_TOKEN` supplied (GitHub personal access token), or the
      `sync_ghsa_advisories` fetcher disabled through `FetcherConfig.enabled`;
      without a token every GHSA run and on-demand fetch fails at its token
      guard (`docs/features/tickets/cve-sync-ghsa.md`)
- [ ] Dedicated, non-personal service account created on `src.suse.de`, with
      read access to the package and codestream repositories, and its
      `SUSE_GIT_TOKEN` supplied to the Celery worker and the IBS RabbitMQ
      consumer; or the
      `detect_git_track_releases` fetcher disabled through
      `FetcherConfig.enabled`, which leaves every Git track without observed
      submissions and fixes, so their submissions become overdue. The token has
      read permission for repositories and issues only
      (`docs/features/packages/git-track-release-detection.md`, External
      Contract)
- [ ] `SLACK_BOT_TOKEN` supplied to the Celery worker, or deliberately left
      empty, which disables user pictures
      (`docs/features/identity/user-avatars.md`, Slack App and Bot Token)
- [ ] `BUGZILLA_API_KEY` supplied to the API server, or deliberately left
      empty, which limits the needinfo count to public bugs. The key carries
      every permission of its Bugzilla account, which can read the security
      team's restricted bugs; an exposed key is revoked in Bugzilla
      (`docs/features/integrations/bugzilla-needinfo-count.md`,
      Authentication; Security and Privacy)
- [ ] `NVD_API_KEY` supplied (free NVD API key, recommended) and the
      `sync_nvd_cves` `request_delay` lowered to 0.6 through `FetcherConfig`;
      without a key the fetcher works, but bursts of on-demand fetches,
      catch-up, and failed-source retries reach NVD's anonymous rate limit
      (`docs/features/tickets/cve-sync-nvd.md`, Rate Limiting)
- [ ] SUSE Trust Root CA present in the built image, both at its
      repository-relative path and installed into the system trust store
      (automated by the Dockerfile build — see
      `docs/features/platform/networking.md`, Trust Store Layering;
      verified by `backend/tests/image/test_image_build.py`)
- [ ] Exactly one Git worker deployed (`-Q git`, see
      [Container Images](#container-images)) with a persistent volume at
      `GIT_CLONE_BASE_DIR` that is writable by the image's non-root runtime
      user (see [Git Worker Volume](#git-worker-volume)); without it the
      Git-based CVE fetchers never run
- [ ] DNS configured for `sentinel.suse.de`
- [ ] TLS certificate provisioned for `sentinel.suse.de`
- [ ] Reverse proxy / ingress of `sentinel.suse.de` routes `/api` to the API
      and every other path to the UI image, serves HTTPS only, and sets
      `Strict-Transport-Security` (see [Sentinel Host](#sentinel-host))
- [ ] UI image deployed at a release that supports the deployed Sentinel
      version (see [Sentinel Host](#sentinel-host))
- [ ] Reverse proxy / ingress forwards the `Host`, `Origin`, and
      `Sec-Fetch-Site` request headers to the backend unchanged
      (`docs/features/identity/authentication.md`, Cross-Origin Request
      Protection). Verified through the public hostname: `POST
      /api/v1/auth/logout` without credentials returns
      `403 AUTH_CROSS_ORIGIN_REJECTED` with `Sec-Fetch-Site: cross-site`, and
      with only `Origin: https://other.example`, and returns
      `401 AUTH_NOT_AUTHENTICATED` with only an `Origin` naming the public
      hostname
- [ ] No component serving the Sentinel host (reverse proxy, ingress, UI
      server) logs the `Cookie` request header, which carries the session
      token on every path (`docs/features/identity/authentication.md`,
      Session cookie)
- [ ] Request rate limiting configured on the proxy in front of the API (see
      [Sentinel Host](#sentinel-host)). Verified through the public hostname
      with invented credentials:
    - `GET /api/v1/users/me` with one Bearer credential, sent faster than
      the overall limit, receives the proxy's `429` beyond the limit of that
      credential, including the requests that write the scheme `bearer` or
      add spaces around the value, while requests with another Bearer
      credential still receive Sentinel's `401 AUTH_NOT_AUTHENTICATED`; the
      same holds for two session cookies
    - `POST /api/v1/auth/login` with a password longer than 128 characters,
      which Sentinel answers with `401 AUTH_INVALID_CREDENTIALS` without a
      lockout counter, receives the proxy's `429` beyond the shared limit
      although each request presents a different Bearer credential, also
      with the path written `/api/v1/auth/%6Cogin`
    - `GET /api/v1/users/me` with a different credential on each request
      receives the proxy's `429` beyond the overall limit
    - neither the proxy's logs nor a counter store outside its memory hold
      a credential
- [ ] Request body size limited on the proxy in front of the API (see
      [Sentinel Host](#sentinel-host)). Verified through the public hostname
      with a declared `Content-Length` and without one, over HTTP/1.1
      (chunked) and over HTTP/2: `POST /api/v1/auth/logout` without
      credentials returns `401 AUTH_NOT_AUTHENTICATED` with a body of 262,144
      bytes, and the proxy's `413` with a body of 262,145 bytes
- [ ] `CORS_ORIGINS` empty or unset, unless a browser client is served from
      an origin other than the Sentinel host (`docs/configuration.md`,
      Application)
- [ ] Log aggregation configured (see Log Aggregation, below)
- [ ] The example dataset is not loaded: no user of
      `docs/features/platform/example-dataset.md` (Users) exists, because
      every dataset user has a public password
- [ ] Backup strategy for PostgreSQL defined

#### Production-Specific Notes

- Production is deployed manually from version tags (`v*`)
- Celery Beat is a singleton — ensure only one instance runs
- `JWT_SECRET_KEY` rotation invalidates all active sessions (plan for
  off-peak maintenance window). In-flight SSO logins are also affected
  (max 10 minutes of disruption)

---

## CI Pipeline

Continuous integration and delivery are implemented entirely with GitHub
Actions. This section is the authoritative reference for which workflows
exist and for the conventions every workflow and container build must
follow.

Closely related topics are owned elsewhere and are not repeated here:
the full trigger chain — how a merge propagates to a release and to a
published image — is documented in [Pipeline Chain](#pipeline-chain),
the tags those images carry in
[Image Tag Semantics](#image-tag-semantics), and the deployment targets
they feed in [Environments](#environments).

### Workflow Inventory

| Workflow | Trigger | Purpose | Blocking |
|----------|---------|---------|----------|
| `ci.yml` | Push to `master`, pull request, manual | Backend quality gates (see `docs/features/platform/testing-strategy.md`, CI Pipeline, for the authoritative gate composition) and the non-gating Codecov coverage upload (see Workflow Conventions, Coverage reporting) | Yes |
| `pr-metadata.yml` | Pull request opened, edited, reopened, or synchronized | Validates PR title format/length and issue linkage per `docs/conventions.md` (Pull Request Requirements) | Yes |
| `release-please.yml` | `workflow_run` after a successful CI run on `master` | Creates and updates the Release PR; on merge creates the version tag and a draft GitHub Release | Yes (release path) |
| `build-images.yml` | `workflow_run` after a successful CI run on `master`; push of a `v*` tag | Builds the backend image once, runs the image smoke and SBOM gates, extracts the image's OpenAPI document, and publishes the same digest to `ghcr.io`; version-tag runs also publish release SBOM and provenance attestations, attach the release assets, and publish the draft GitHub Release | Yes (publish gate) |
| `deploy-api-docs.yml` | Push of a `v*` tag | Publishes the OpenAPI document and API documentation site of the latest version tag to GitHub Pages (see API Documentation Publication) | Yes (release path) |
| `image-scan.yml` | Weekly schedule; `workflow_run` after a successful version-tag run of `build-images.yml`; manual | Scans the published image for OS-level vulnerabilities and opens, updates, or closes a tracking issue | No |
| `python-forward-compat.yml` | Weekly schedule, manual | Runs the default in-process and local process system suites and the strict type check on the next Python minor version and reports the result through its Actions status and logs | No |
| `renovate-validation.yml` | Pull request opened, synchronized, or reopened; manual | Validates `renovate.jsonc` and performs a read-only Renovate dependency lookup in a pinned container | No |
| `cleanup-images.yml` | Weekly schedule, manual | Bounds the pool of untagged image versions in the registry | No |
| `scorecard.yml` | Push to `master`, weekly schedule, manual | Runs the official OpenSSF Scorecard action and publishes results to Code Scanning and the public Scorecard dataset | No |

**Blocking** means a failure prevents the merge, release, or publication
that the workflow gates. Non-blocking workflows never fail a merge and
never touch the publish path: `image-scan.yml`,
`python-forward-compat.yml`, and
`renovate-validation.yml` are early-warning mechanisms,
`cleanup-images.yml` is scheduled registry maintenance, and
`scorecard.yml` is an external security-posture scan that never fails
the run because of scan findings.

**Static Application Security Testing (SAST).** CodeQL is enabled via
GitHub's repository-level Default Setup (Settings → Code security →
Code scanning), not a custom workflow in this repository. GitHub
manages the trigger schedule, language detection, and query suite
directly; there is no `.github/workflows/codeql.yml` file to maintain.
Default Setup and a custom CodeQL workflow are mutually exclusive —
enabling one requires the other to be absent.

### Workflow Conventions

**Pinned action references.** Every `uses:` reference MUST be pinned by
full commit SHA, with a trailing `# vX.Y.Z` comment naming the version
the SHA corresponds to (e.g. `actions/checkout@<sha> # v7.0.1`). Mutable
references (`@main`, `@master`, any branch name) and tag references
(major-version tags such as `@v7`, or exact release tags such as
`@v9.0.0`) MUST NOT be used — a tag, even an exact release tag, can be
force-moved by the upstream maintainer to point at different content
without the repository owner's action; a commit SHA cannot.

The same principle applies to every other tool a workflow uses — whether
downloaded directly, run through `uvx`, loaded from a CDN, run as a
container image, or requested through an action's `version:` input. Their
versions MUST be pinned explicitly and MUST NOT be left to resolve to the
latest available release. Every pinned version MUST also be tracked by
Renovate, in one of the forms below, so that a new release is proposed
instead of the pin aging unnoticed; a pin that none of these forms can
express carries a comment beside it stating why it is updated manually.
The software that the GitHub-hosted runner image (`ubuntu-latest`) itself
provides, such as the Docker Engine with its built-in BuildKit, the Buildx
and Compose plugins, and `jq`, is outside this rule: its versions follow the
runner image, which every job already trusts. The interpreter on which uv
runs the project is not part of that software, even when the runner image
ships the project's Python minor: every workflow with an
`astral-sh/setup-uv` step sets `UV_MANAGED_PYTHON: "1"` in its
workflow-level `env`, so uv uses only an interpreter that it manages, whose
patch release follows the pinned uv (`docs/conventions.md`, Runtime
Version).

Every `astral-sh/setup-uv` step also sets `require-checksums: true`, so the
action verifies the uv archive only against a SHA-256 checksum that the
pinned action bundles or that the step supplies in its `checksum` input,
and fails before the download when neither is known. By default the action
would instead accept, for a uv version that it does not bundle yet, the
checksum of the version manifest that it downloads from the same origin as
the archive, at the time of the download; that check detects a corrupted
download but not a compromised origin. setup-uv's release automation copies
its bundled checksums from that same manifest, usually within a day of a uv
release, and the pinned commit SHA freezes them: an archive that the origin
replaces later fails the verification, while one that it already served
when the checksum was copied does not. The bundled checksums reach CI only
through an update of the action's commit SHA, which waits for the
release-age cooldown; that cooldown holds an Action only as reliably as its
tagged commit date (see Release-age cooldown below). As a consequence,
a uv update whose checksum the pinned setup-uv does not bundle fails CI
until an update of setup-uv that bundles it is merged; Renovate then
rebases the uv PR, which runs CI again (see Update schedule below).

Dependency updates are managed by the hosted Mend Renovate GitHub App
reading `renovate.jsonc` from the repository root; no workflow in this
repository runs the hosted bot or creates its dependency-update PRs. The
separate advisory validation workflow is described below. In the
workflows and the files they read, Renovate tracks:

- **Actions**, through the `github-actions` manager, which opens a PR
  bumping both the SHA and the trailing version comment when a new release
  is published. The same manager tracks the `with:` version inputs of
  commonly used community-maintained actions (e.g. `astral-sh/setup-uv`'s
  `version:` input) and the images of `services:` containers, pinned by
  version and digest (`<name>:<version>@sha256:<digest>`), with no
  additional configuration.
- **Other action `version:` inputs** (such as `codecov/codecov-action`'s),
  through a custom manager matching a
  `# renovate: datasource=<datasource> depName=<name>` hint comment placed
  directly above the input.
- **Python tools run as `uvx <package>@<version>`** (`pip-audit` in
  `ci.yml`), through a custom manager that looks the package up on PyPI.
  `uvx` ignores `backend/.python-version` and would run the tool on the
  first interpreter that `uv` finds, so each invocation passes the file's
  value in `UV_PYTHON` (`docs/conventions.md`, Runtime Version). It also
  ignores the `[tool.uv]` settings of `backend/pyproject.toml` and resolves
  the tool's dependencies without a lock file, so each invocation passes the
  release-age cooldown in `UV_EXCLUDE_NEWER` (see Release-age cooldown
  below).
- **Browser assets loaded from `https://unpkg.com/<package>@<version>/`**
  (the Swagger UI of `deploy-api-docs.yml`), through a custom manager that
  looks the package up on npm. The same manager tracks the Swagger UI of the
  API's `/api/docs` page (`docs/api-spec.md`, OpenAPI Document and Interactive
  Documentation), and both copies are updated in one PR.
- **Container images pinned by version and digest** (the Renovate image of
  `renovate-validation.yml`, the Trivy image of `image-scan.yml`, the Syft
  and CycloneDX CLI images of `.github/sbom-tools.env`, and the
  `shellcheck`, `shfmt`, and `actionlint` images of `scripts/lint-shell.sh`,
  which the `Shell Lint` job of `ci.yml` and the pre-commit hook run),
  through custom managers that read the `<name>:<version>@sha256:<digest>`
  reference.
- **Images of the Compose files and the Dockerfile** that a workflow starts
  or builds (for example `docker-compose.smoke.yml` and `backend/Dockerfile`
  in the image smoke gate), pinned by version and digest, through the
  built-in `docker-compose` and `dockerfile` managers (see Container Build
  Conventions). The development stack of `docker-compose.yml` follows the
  same form (see PostgreSQL and Redis images below).

A new pin uses one of these forms, so that Renovate tracks it from the
start. Updates of the dependencies that these custom managers find under
`.github/` or in `scripts/lint-shell.sh` use the `ci(deps):` title prefix,
like GitHub Actions updates, and each tool gets its own PR. The `ci` type
carries no release signal (`docs/conventions.md`, Versioning). Swagger UI
updates use `chore(deps):` instead, because the image ships the copy of the
`/api/docs` page; that prefix is a release signal (see Release signal of
dependency updates below).

`renovate-validation.yml` is a separate, advisory repository check. It runs
on every pull request rather than maintaining a whitelist of Renovate-managed
paths, validates `renovate.jsonc` in strict mode, and performs a read-only
lookup with the official Renovate container pinned by version and digest. The
workflow has read-only repository permissions, cannot create branches or pull
requests, and is not a required merge check. A failure is intentionally
visible as a red Actions status while remaining non-blocking; the Mend-hosted
Renovate App remains the only component that creates dependency-update PRs.

The lookup authenticates to github.com with the workflow's read-only
`GITHUB_TOKEN`, and `scripts/validate_renovate_log.py` fails the check on every
package warning that the lookup reports. Because that token belongs to an
organization repository, GitHub refuses its API lookups of repositories,
public ones included, owned by another organization whose IP allow list does
not include the runner's address. That list is outside this repository's
control. The `aquasecurity` organization enforces such a list, so
`image-scan.yml` runs Trivy from its image, which Renovate looks up on Docker
Hub, rather than through `aquasecurity/trivy-action` (see Image Vulnerability
Monitoring).

**Update schedule.** Renovate opens the branch and PR of a routine update
only between 00:00 and 05:59 UTC (`"schedule": ["* 0-5 * * *"]`), every
night, so an update opens within a day of reaching the release-age cooldown
below. The Mend Renovate App schedules a run of the repository every four
hours, but its runs drift: a six-hour window holds a run even when one is
late, and a night without a run delays the updates by a day. `renovate.jsonc`
sets no limit on the PRs that Renovate opens in an hour or keeps open
(`prHourlyLimit` and `prConcurrentLimit` are `0`), so every update that is
ready opens in the first run of the window. The window may hold a single run,
in which Renovate's default hourly limit of two would defer the others to a
later night. Lock file maintenance keeps a weekly schedule of its own (see
below). Vulnerability-fix PRs and updates requested from the Dependency
Dashboard open in the next run, at any hour. Outside the window, Renovate
still updates and rebases the PRs that are already open. `master` requires
up-to-date branches, so each merge makes Renovate rebase its other open PRs
in its next run, and each rebase runs CI again.

**Release signal of dependency updates.** The title prefix that
`renovate.jsonc` gives an update states whether the update changes what the
image contains, and therefore whether release-please proposes a release for
it (Semantic Versioning Policy):

| Prefix | Updates | Release signal |
|--------|---------|----------------|
| `chore(deps):` | What the image contains: the backend's Python runtime dependencies (`[project]` `dependencies`) with the script pins that move with them, lock file maintenance of `backend/uv.lock`, the `python` base image, and Swagger UI | Patch, listed under Dependencies |
| `ci(deps):` | What only CI, development, and tests use: Actions and the tools that the workflows and `scripts/lint-shell.sh` run, the Python development dependencies (`[dependency-groups]`), and the images of the Compose files and of the testcontainers fixtures. Also the build tools that the image does not contain, the Dockerfile frontend and the uv group (see Container Build Conventions): a change that their update makes to the built image ships with the next release, which the update does not create on its own | None |
| `fix(deps):` | Vulnerability-fix PRs (see Python dependency updates and vulnerability response below) | Patch, listed under Bug Fixes |

Every PR keeps the title that Renovate generates, so a merged update that
changes what the image contains reaches the next Release PR without a
maintainer's action. The merging maintainer replaces the subject only for an
update that breaks consumers of earlier releases (see Squash Merge). A
`chore(deps):` commit proposes a release only when it changes a path under
`backend/` (Platform Version and Source of Truth), so an update of a
script-only pin under `scripts/` proposes none. Lock file maintenance also
regenerates the locked development dependencies, so a regeneration that moves
only them still proposes a release; that noise is accepted. Conversely, an
update of a development dependency can raise a locked package that the
runtime dependencies share; that change ships with the next release. An
update that no rule classifies keeps the prefix of the `config:recommended`
preset, `chore(deps):` or, for the runtime dependencies of some managers,
`fix(deps):`; both are release signals, so an unclassified update is proposed
for a release rather than silently left out of one. A dependency that the
image does not contain gets a `ci(deps):` rule when Renovate starts tracking
it. A manually opened dependency PR follows the same classification in its
title.

**Python dependency updates and vulnerability response.** Renovate's
`pep621` manager reads `backend/pyproject.toml` together with
`backend/uv.lock`. The declared requirements are open-ended floors
(`>=`), so `renovate.jsonc` sets `rangeStrategy: update-lockfile` for
this manager: an update inside the declared range refreshes only
`backend/uv.lock` — the file that CI and the image install from with
`uv sync --locked` — and the floor in `pyproject.toml` changes only when a
new version falls outside it. A requirement may also exclude a single
release that is broken for Sentinel (`!=<version>`), with a comment
beside it naming the upstream defect: no resolution locks the excluded
version, so neither a Renovate update nor lock file maintenance brings it
in, and Renovate does not propose it, while a later release inside the
range is proposed as usual. Once a later release is locked, a later PR
removes the exclusion. Minor and patch updates are grouped into one PR for
the runtime dependencies and one for the development dependencies, so that
the development updates never share the release signal of the runtime ones
(see Release signal of dependency updates above); each major update gets its
own PR. Lock file maintenance regenerates `backend/uv.lock` in a separate PR,
which keeps transitive dependencies current because the manager extracts
only direct dependencies. It runs weekly, on Monday in the hours of the
update schedule, because a nightly regeneration would open, almost every
night, a PR that conflicts with the grouped PRs on the same file.
`renovate.jsonc` sets that schedule on lock file maintenance itself, whose
default schedule does not follow the root one. The `[build-system]`
`uv_build` requirement is the exception: it is a bounded range outside
`backend/uv.lock`, updated together with the `uv` binary (see Container Build
Conventions, uv image pinning).

Standalone Python scripts under `scripts/` that run through
`uv run --script` (for example `scripts/capture-ibs-rabbitmq.py`) declare
their own dependencies in PEP 723 inline metadata, pinned to exact
versions. `renovate.jsonc` enables Renovate's `pep723` manager, which
matches no file by default, for these scripts and includes it in the
backend's minor/patch grouping and major-update rules, so a minor or patch
update of a dependency shared with the backend lands in the same grouped
PR. These pins are outside `backend/uv.lock`, the file that Dependabot
alerts and `pip-audit` below scan. A Renovate vulnerability-fix PR raised
from a backend alert also updates a script pin of the same package, but a
dependency used only by a script receives no vulnerability response. A
script dependency that the backend also declares is therefore pinned to
the backend's locked version. The scripts are developer utilities and
never reach the image.

Known vulnerabilities in the locked Python dependency set are handled by
three complementary mechanisms:

- **GitHub Dependabot alerts** (with the Dependency graph) monitor
  `backend/uv.lock`, including transitive dependencies, as advisories are
  published — independently of repository activity. Dependabot security
  updates stay disabled so that Renovate remains the only component that
  creates dependency PRs.
- **Renovate vulnerability-fix PRs** (`vulnerabilityAlerts`) are raised
  from those alerts immediately, outside the update schedule and Renovate's
  release-age hold, and labelled `security`. This requires the Mend
  Renovate App to have read access to Dependabot alerts. A fix Renovate
  cannot express as a direct-dependency update is delivered by the next lock
  file maintenance PR or by a manual PR. A fix uploaded less than seven days
  earlier gets no PR that updates `backend/uv.lock`, because uv cannot lock
  it yet; see Security fixes under the cooldown below.
- **Release signal.** A security fix is a patch release under the
  Semantic Versioning Policy, so it is merged as `fix(deps):` —
  `renovate.jsonc` sets this prefix on vulnerability-fix PRs, whatever the
  dependency, and a manually opened PR that delivers a security fix carries
  it in its title. A security fix delivered by a lock file maintenance PR
  keeps that PR's `chore(deps):` title, which already proposes a patch
  release (see Release signal of dependency updates above). A Renovate PR
  whose update breaks consumers of earlier releases, a vulnerability-fix
  PR included, is merged with a `fix(deps)!:` subject (see Squash Merge
  and Consumer Compatibility).
- **`pip-audit`** in `ci.yml` (`Backend Security Scan`) audits the set
  locked in `backend/uv.lock` and blocks every change to
  `backend/pyproject.toml` or `backend/uv.lock` and every Release PR — see
  `docs/features/platform/testing-strategy.md` (CI Pipeline, gate 6). It
  audits the runtime requirements that `uv export --locked` exports from
  the lock file with their hashes as they are, without resolving them
  again, and fails on a package that it cannot audit or when the export
  fails. Resolving them again would install them
  into an environment of the interpreter that runs `pip-audit`, where the
  packages that `pip` itself needs hide a locked package of the same version
  from the audit.
  Other changes skip it, so a disclosure against an unchanged lockfile
  surfaces as an alert and a fix PR rather than as a failure of unrelated
  work, while a Release PR cannot pass CI with a known vulnerability in
  the locked set.

**Release-age cooldown.** A new release of a dependency, direct or
transitive, enters the repository only once it is seven days old; the one
shortened cooldown, three days, applies to the version updates of the
PostgreSQL and Redis images (see PostgreSQL and Redis images below). A
malicious or broken release is usually detected and removed from its
registry within days of its upload, so the wait keeps it out of the image,
out of CI, and out of developer environments, which `uv sync` updates
automatically after a checkout or merge (see
`docs/features/platform/testing-strategy.md`, Pre-Commit Hooks). Two
settings with the same duration implement the cooldown:

- **uv.** `[tool.uv] exclude-newer = "7 days"` in `backend/pyproject.toml`
  limits every resolution of the backend project to distribution files
  uploaded at least seven days earlier. It therefore governs every way a
  version enters `backend/uv.lock`: the `uv lock --upgrade-package` of a
  Renovate update, the `uv lock --upgrade` of lock file maintenance, which
  the Renovate setting below does not cover, and a local `uv lock` or
  `uv add`. It also applies to the unlocked resolution of the Python
  Forward-Compatibility Check. `backend/uv.lock` records the duration
  (`exclude-newer-span`), not a timestamp, so `uv sync --locked` and
  `uv lock --check` keep accepting the lock file as time passes; uv
  computes a new cutoff only when it resolves again. Standalone scripts
  declare the same setting in the `[tool.uv]` table of their PEP 723
  metadata, and every `uvx` invocation passes it in `UV_EXCLUDE_NEWER`,
  because neither reads the backend's settings.
- **Renovate.** A `packageRules` entry in `renovate.jsonc` sets
  `minimumReleaseAge` to the same duration for the major, minor, and patch
  updates of every manager, so Renovate proposes a version only once it is
  seven days old; otherwise a Python update PR could propose a version that
  uv cannot lock. No package is exempt from this rule; one later rule
  shortens it to three days for the version updates of the PostgreSQL and
  Redis images, whose tags are republished every few days. An update that is
  still too young is listed under "Pending Status Checks" on the Dependency
  Dashboard, where a maintainer can request it early, except a Python
  dependency (see Security fixes under the cooldown below). Digest updates
  are not held by this rule (see Digest updates below). A version update of
  an image without a release timestamp is held indefinitely, and so is one
  to a floating tag that is republished more often than the cooldown, until
  it is requested from the Dashboard. A lookup failure therefore never
  admits a release early. Renovate reads the release timestamps of images
  only from Docker Hub, which is why the uv image comes from there (see
  Container Build Conventions, uv image pinning). It reads them from Docker
  Hub's tag API, which serves the pages beyond a repository's first 1,000
  tags only to a signed-in user, and Renovate does not sign in to it, so a
  lookup can lack the timestamps of an image with more tags, such as
  `postgres`. A GitHub Action is aged by the date of its tagged commit,
  which its publisher controls, so the cooldown holds an Action only as
  reliably as that date.

The software of the runner image, such as the Docker Engine whose BuildKit
builds the image, is outside the cooldown, as it is outside the pinning rule
(see Pinned action references above).

**Digest updates.** Docker Hub dates a digest by the last push of its tag,
so the release-age cooldown cannot age a digest update: the digest of a
frequently republished tag would never qualify. A second `packageRules`
entry in `renovate.jsonc` instead holds every digest update until a
maintainer approves it under "Pending Approval" on the Dependency
Dashboard. For an image pinned by version and digest, or an Action pinned
by commit SHA, a digest update means that the publisher moved the tag of
the pinned version to other content, which is also what a hijacked tag
does; a maintainer approves it only once the reason for the move is known,
such as a rebuild that the publisher announced. Approval admits the branch
only: while its PR is open, Renovate moves it to a later digest of the same
tag without a new approval, so the merging maintainer checks the digest
again. A vulnerability-fix PR needs no approval, as it needs no cooldown, so a
digest-only PR labelled `security` signals a moved tag too. The `python`
base image is exempt: its tag is republished with every Debian or Python
fix, and its digest refresh is the remediation path of Image Vulnerability
Monitoring, so the refresh opens without the cooldown and without approval.
The accepted risk is that this PR opens within a day of Docker's push and
that only CI and the merging maintainer check its content before merge; the
image scan sees it only after the release that ships it.

**Security fixes under the cooldown.** Renovate does not hold a
vulnerability-fix PR for the cooldown, and a fix is often older than seven
days by the time its advisory is published. uv, however, cannot lock a
Python fix uploaded less than seven days earlier. Renovate's lock file
update for it then changes nothing, so Renovate raises no PR that updates
`backend/uv.lock` until the fix is seven days old, and neither lock file
maintenance nor a plain `uv lock` locks it. The Dependabot alert is then
what starts the fix: a maintainer opens a `fix(deps):` PR that adds the
package to `[tool.uv.exclude-newer-package]` in `backend/pyproject.toml`
with an RFC 3339 UTC timestamp just after the upload of the fixed version's
last file, and runs `uv lock --upgrade-package <package>`. A script pin of
the package moves in the same PR, with the same entry in the script's
metadata. Renovate may meanwhile raise a fix PR that changes only that
script pin; it fixes nothing in the backend and `pip-audit` does not run on
it, so it is closed in favor of the manual PR. The absolute cutoff admits
the fix and nothing uploaded after it. Once the fixed version is seven days
old, a later PR removes the entry: uv keeps the locked version, so
`backend/uv.lock` changes only in its `[options]`. Removing it earlier
would return the package to its newest version uploaded before the
cooldown cutoff, which `uv lock --dry-run` shows as an update, and
`pip-audit` blocks a PR that locks a vulnerable version. An entry is never
`false` or a future date, either of which would keep admitting new releases
of the package instead of a single version. The same entry admits any
other version that must be locked before it is seven days old.

An Action, an image, or Swagger UI can instead be requested early from the
Dependency Dashboard. A `uvx` tool or a script pin cannot, because uv
resolves it under the cooldown, so its update waits until it is seven days
old. A dependency that only a custom manager tracks, such as Swagger UI,
receives no vulnerability alert, so its security fix waits for the cooldown
unless it can be requested early as above.

**PostgreSQL and Redis images.** The PostgreSQL and Redis servers that
development, CI, and the tests run come from the official `postgres` and
`redis` images, pinned by version and digest in every copy: the
development stack (`docker-compose.yml`), the image smoke stack
(`docker-compose.smoke.yml`), the `services:` containers of `ci.yml` and
`python-forward-compat.yml`, and the testcontainers fixtures (below). Every
copy names the same version and digest, so that a developer, CI, and the
tests run the same servers, and Renovate updates all of them in one PR; a
unit test fails when the copies diverge or one leaves the pinned form.
`scripts/image-smoke.sh` pre-pulls the infrastructure services through
`docker compose pull` of the smoke Compose file, so it holds no copy of its
own. Their digest updates wait for approval like any other (see Digest
updates above).

Their version updates wait three days instead of seven, the one shortened
release-age cooldown (see Release-age cooldown above). Docker Hub dates a
version by the last push of its tag, and the official images republish
their exact version tags whenever Debian or the upstream project publishes
fixes, every few days; under seven days a new version waited for a week
without a rebuild, often for weeks. Three days still leave a release time to
be withdrawn or corrected, and the risk is bounded: the images run only in
development, CI, and the tests, and every update passes CI before a
maintainer merges it. The `redis` Python package keeps seven days, because
uv locks it only then. Both images have more than 1,000 tags, so a lookup
can also lack their release timestamps; a version update then waits under
"Pending Status Checks" on the Dependency Dashboard until a maintainer
requests it.

The supported major versions are requirements (Software Requirements;
`docs/features/platform/testing-strategy.md`, CI Pipeline), so a new major
version of either image opens as a **draft** PR once it passes the cooldown
or a maintainer requests it from the Dependency Dashboard, which lists it
until then. The PR runs CI on the new major but cannot be merged until a
maintainer marks it ready. Renovate rebases it only when it conflicts,
rather than after every merge to `master`, and a maintainer requests a
rebase with its checkbox before marking it ready. Moving to a new major is
an explicit decision: the PR that does so also updates the requirements
that name the major. The rule matches the Docker images only, not the
`redis` Python package, which shares the name. Renovate names a branch
after the package and its major whatever the datasource, so every update of
the two images gets a branch with a `docker-` prefix: otherwise a major
update of the package would share a branch, and a PR, with an update of the
image on the same major line.

Every Redis copy starts `redis-server` directly, as the image's `redis` user,
without capabilities and with no privilege escalation, so that it loads none
of the image's bundled modules, as a deployment runs it (Software
Requirements): the Compose files set `entrypoint`, `user`, `cap_drop`, and
`security_opt`, the testcontainers fixtures create their containers through
one helper of `backend/tests/support/redis.py` that sets the same, and the
service containers pass `--entrypoint redis-server --user redis --cap-drop ALL
--security-opt no-new-privileges` in their `options`. The service containers
use `options` because the pinned `actionlint` rejects the `entrypoint` and
`command` keys of a service container, so they take no server argument and
keep Redis's default snapshot settings; they are discarded with the job. An
integration test fails when the Redis server of the test suite or a dedicated
test container reports a module loaded from a file
(`docs/features/platform/testing-strategy.md`, Redis Strategy).

**Testcontainers image references.** The `testcontainers`-provisioned
PostgreSQL and Redis images used by `backend/tests/conftest.py` and
`backend/tests/support/redis.py` (see
`docs/features/platform/testing-strategy.md`, Database Provisioning and
Redis Strategy) are plain strings in Python code, not a
Dockerfile/compose/workflow declaration — none of Renovate's built-in
managers detect them. Every fixture takes its image from a constant of
`backend/tests/support/container_images.py`, pinned by version and
digest, and a `customManagers` regex entry in `renovate.jsonc` tracks that
file, matching a `# renovate: depName=<name>` hint comment placed directly
above each constant. Adding a new testcontainers-provisioned service
follows the same pattern: add its pinned constant, with the hint comment
immediately above it, to that file; a unit test fails when a
`*Container(...)` call names its image in a string literal instead, or is
called without arguments and falls back to the floating default image of
`testcontainers`.

This repository extends the `config:recommended` preset, which adds
`**/vendor/**`, `**/examples/**`, `**/__tests__/**`, `**/test/**`,
`**/tests/**`, and `**/__fixtures__/**` to Renovate's default
`ignorePaths` (`**/node_modules/**`, `**/bower_components/**`). The
inherited `**/tests/**` pattern silently excludes every file under
`backend/tests/` from every manager — including the custom
one above — before `managerFilePatterns` is ever evaluated:
`ignorePaths` is a root-level-only setting in Renovate and cannot be
scoped per manager or per `packageRules` entry. `renovate.jsonc`
therefore redefines `ignorePaths` explicitly, keeping every default
pattern except `**/tests/**`. Do not reintroduce that pattern — doing
so breaks testcontainers image tracking again with no error or warning
from Renovate, since an ignored file is silently absent from dependency
extraction rather than rejected.

**No secrets in workflow files.** Credentials MUST be supplied through
GitHub Secrets and referenced via `${{ secrets.* }}` — never written as
literals. Literal values are permitted only for obviously non-production
test fixtures consumed by ephemeral service containers (for example the
CI database password and the `JWT_SECRET_KEY` placeholder used by the
`backend-test` job), and such values MUST be self-evidently unusable
outside CI. No CI job performs secret scanning — the optional local
`gitleaks` pre-commit hook is the only automated check (see
[Software Requirements](#software-requirements)) — so this convention is
enforced by review.

**Least-privilege permissions.** Every workflow MUST declare an explicit
top-level `permissions:` block, set to fully restrictive (`{}`) or to a
read-only scope, rather than relying on the repository default. The
top-level block MUST NOT grant write access to a sensitive scope —
`actions`, `checks`, `contents`, `deployments`, `packages`,
`security-events`, or `statuses` (the scopes the OpenSSF Scorecard
Token-Permissions check treats as sensitive, since each one enables a
concrete escalation such as committing unreviewed code or publishing a
package). A job that needs write access to one of these declares it in
its own `permissions:` block instead, scoped to that job only. Other
write scopes (for example `issues` or `pull-requests`) are not
security-sensitive in this sense and MAY remain at the top level on a
single-job workflow.

**Concurrency.** Workflows that create a release or publish an artifact
— those marked `Yes (release path)` or `Yes (publish gate)` in the
inventory above — MUST NOT use `cancel-in-progress`. Cancelling a
partially completed release or push leaves the Release PR or the
registry in an indeterminate state. `ci.yml` is deliberately exempt: it
publishes nothing, and cancelling a superseded run simply means the
downstream `workflow_run` never fires.

**Service containers for test dependencies.** Jobs that run the test
suite in-process MUST obtain PostgreSQL and Redis from GitHub Actions
service containers declared with health-check options, never from
externally hosted or shared instances. This keeps every run isolated and
reproducible. Artifact suites that exercise the built image are the
exception: the Docker Engine and Docker Compose-based image-smoke harness
supplies its own stack through `docker-compose.smoke.yml` so that the container
under test reaches its dependencies exactly as it would at runtime — see
`docs/features/platform/testing-strategy.md` (Image / Container Smoke Testing).
This harness choice does not change the deployment-agnostic OCI image contract.

**Coverage reporting.** The `backend-test` job of `ci.yml` measures
coverage and enforces the coverage gate; it retains the resulting report
as a seven-day workflow artifact and never receives `CODECOV_TOKEN`. A
separate `Coverage Upload` job uploads only that report to Codecov with a
pinned Codecov CLI version (tracked by a `renovate.jsonc` custom manager).
On a pull request a failed upload fails the job, which can be re-run on its
own while the artifact is retained. On any other run (a push to `master` or
a manual run) a failed upload does not fail the run, because
`release-please.yml` and `build-images.yml` start only after a successful
CI run on `master` and a Codecov outage must not withhold a release or
image publication. The repository `codecov.yml` makes the resulting
`codecov/patch` status informational — it always passes and is never a
coverage gate (see `docs/features/platform/testing-strategy.md`, Coverage
Policy) — and has Codecov publish it as soon as the upload is processed
rather than waiting for, or failing because of, other checks.
`codecov/patch` is a required check on `master`, so a pull request is not
mergeable before its coverage report is visible; while Codecov cannot
process uploads, merges wait until it recovers. `codecov.yml` disables the
`codecov/project` status: the coverage gate already covers the whole
project, and the organization's Codecov plan does not publish project
coverage. The status is disabled explicitly because without its
configuration Codecov would apply its default project status, which is not
informational.

**Shell inside workflows.** Shell embedded in `run:` steps follows the
Shell Scripting rules in `docs/conventions.md` — including `actionlint`
validation and extraction into `scripts/` once a block grows beyond
simple orchestration.

### Container Build Conventions

**Multi-stage builds.** `backend/Dockerfile` separates a `builder` stage
from a `runtime` stage so that build tooling and build-time dependencies
never reach the published runtime layer. The runtime stage MUST run as a
non-root user.

**Numeric runtime user.** The runtime stage declares its user numerically,
`USER 1000:1000`: the UID and GID of the image's `appuser`. A numeric user
lets an orchestrator verify that the container does not run as root without
a user override; Kubernetes `runAsNonRoot`, for example, rejects an image
whose user is a name unless the pod also sets a numeric `runAsUser`. The UID
and GID are part of the image contract, because volume ownership depends on
them (see [Git Worker Volume](#git-worker-volume)); changing them breaks
existing deployments.

**Single image, multiple entrypoints.** All process roles are built from
this one image — see [Container Images](#container-images) for the
canonical role enumeration and `docs/architecture.md` for the rationale.
Per-role image variants MUST NOT be introduced.

**Base image version.** The Python base image version comes from the
global `ARG PYTHON_VERSION`. See `docs/conventions.md` (Runtime Version)
for the source-of-truth rules, the build-argument pass-through, and the
CI drift check.

**Base image pinning.** The `python:${PYTHON_VERSION}-slim` base image
is pinned by digest (`python:<minor>-slim@sha256:...`) in both Dockerfile
stages, in addition to the tag — the tag documents the intent (the Python
minor and the slim variant) while the digest guarantees immutability. Both
values are supplied through Dockerfile `ARG` values (`PYTHON_VERSION`,
`PYTHON_BASE_DIGEST`); Renovate's `dockerfile` manager expands `ARG`
references natively and proposes a PR refreshing `PYTHON_BASE_DIGEST`
whenever the upstream digest for the current tag changes. A dedicated
`packageRule` in `renovate.jsonc` matches the `python` package name
across every manager that tracks the interpreter version (`dockerfile`
for this base image, `pyenv` for `backend/.python-version`, `pep621`
for `backend/pyproject.toml` `requires-python`) and disables major/minor
updates uniformly — bumping the Python interpreter version itself
remains the deliberate, manual process described in
`docs/conventions.md` (Runtime Version, Version Bump Checklist), since
it requires re-validating dependency support across the Celery stack
and other C/Rust-extension packages, not just refreshing a digest.
Patch-level freshness for this base image continues to flow through
the automated digest refresh described above, unaffected by that rule.
Base image freshness against known vulnerabilities is monitored
separately by the Trivy image scan — see Image Vulnerability
Monitoring below.

**uv image pinning.** The `builder` stage copies the `uv` binary from
`astral/uv` on Docker Hub, referenced by both tag and image-index digest
(`astral/uv:<version>@sha256:...`) for the same reason as the base image:
`uv` installs every package that reaches the runtime virtual environment,
so a moved tag must not change the build input. Astral's release workflow
publishes the same image, with the same digest, to Docker Hub and to
`ghcr.io/astral-sh/uv`. The Docker Hub copy is used because Renovate reads
the release timestamps of images only from Docker Hub, so a new uv release
waits for the release-age cooldown like every other dependency (see
Workflow Conventions, Release-age cooldown). The tag MUST match the
`version:` input of every `astral-sh/setup-uv` step in the workflows.
Renovate's `dockerfile` manager updates the tag and digest together, and a
`packageRule` in `renovate.jsonc` groups that update with the workflow
`version:` inputs into a single PR so CI and the image never diverge. CI
installs the workflow version only once the pinned `astral-sh/setup-uv`
bundles its checksum (see Workflow Conventions, Pinned action references),
so that PR can wait for an update of the action.
`astral/uv` has more than 1,000 tags, so an anonymous lookup, such as the
one of `renovate-validation.yml`, lacks its timestamps; the Mend Renovate
App has had them for other images with more tags. A lookup without them
holds the image's update indefinitely, and Renovate then opens the group's
PR without it; a unit test that compares the tag with every `version:`
input fails that PR until a maintainer adds the image's update to it.

The same binary is also the project's build backend:
`backend/pyproject.toml` declares `uv_build` with a range bounded to the
minor version of the pinned `uv` (`uv_build>=X.Y,<X.(Y+1)`). While that
range is compatible with the running `uv`, uv builds the project with the
backend bundled in its own binary instead of downloading one from PyPI,
so the pinned image digest also determines the build backend. The range
belongs to the same Renovate group (`pep621` manager, normalized package
name `uv-build`) and moves together with the binary. The `builder` stage
installs the project with `uv sync --offline` after the dependency layer
has installed every dependency, so a configuration under which uv would
download a build backend — for example a range ahead of the pinned
binary — fails the image build instead of fetching an unpinned backend.

**Dockerfile frontend pinning.** The `# syntax=` parser directive on the
first line of `backend/Dockerfile` names the BuildKit Dockerfile frontend,
`docker/dockerfile`, which BuildKit pulls and runs to interpret the
Dockerfile in every build. It is pinned by exact version and digest
(`docker/dockerfile:<version>@sha256:...`): a floating tag such as `1`
would let a new frontend release change every build as soon as Docker moves
the tag to it, outside the release-age cooldown. Renovate's `dockerfile`
manager tracks the directive, so a new frontend release is a version
update like any other. Without the directive, each builder would use the
frontend built into its own BuildKit, which follows the runner image in CI
(see Image builder and format below) and the developer's Docker Engine
locally; with it, both interpret the Dockerfile alike.

**Image builder and format.** The image builds of `ci.yml`
(`Image Smoke Test`) and `build-images.yml` (`Build Backend Image`) run
`docker/build-push-action` with the default builder of the runner's Docker
Engine: the BuildKit built into the Engine. No workflow sets up a builder of
its own, as `docker/setup-buildx-action` does, which downloads a BuildKit
image and runs it as a privileged container that executes the build. The
Engine's builder adds nothing that the job does not already trust: the same
Engine runs the smoke stack and pushes the image. Its BuildKit version
therefore follows the runner image (see Workflow Conventions, Pinned action
references), while the Dockerfile frontend stays pinned (see Dockerfile
frontend pinning above). The Engine's builder exports the `gha` build cache
only with the containerd image store, which the GitHub-hosted runners use;
without that store, the build fails instead of running without the cache.

The build loads the image into the Engine's image store as one OCI image
manifest (`application/vnd.oci.image.manifest.v1+json`), the form in which
the registry serves it and the attestations of Release Supply-Chain
Artifacts name it. Two inputs of the build set this form against the
builder's defaults:

- `outputs: type=docker,oci-mediatypes=true`, in place of `load: true`,
  loads the image with OCI media types, which the Engine's exporter does not
  use by default.
- `provenance: false` omits the unsigned provenance attestation that Buildx
  adds by default, which would turn the image into an index that holds the
  attestation beside it. The signed attestations of the release workflow
  remain the image's provenance and SBOM.

Before its first push, `scripts/publish-image.sh` fails unless the tested
image is one OCI image manifest, and after each push unless the registry
serves the tag under the tested image's digest (see Trigger and gate
semantics).

**Test code exclusion.** The runtime image MUST NOT contain test code.
`backend/tests/` is excluded by `.dockerignore` and is never copied
into any Dockerfile stage. No runtime environment variable, alternate
image target, compose override that changes image contents, or
test-fetcher-enabled runtime variant may be introduced to make test
code executable inside the shipped image. The local process system
test suite (see `docs/features/platform/testing-strategy.md`, Local
Process System Testing) uses the normal local installation with
test-owned process launchers — it does not require changes to the
shipped image.

---

## Release Process

Sentinel uses [release-please](https://github.com/googleapis/release-please)
to automate versioning, changelog generation, and GitHub Releases. The
process is driven entirely by Conventional Commit messages on the
`master` branch.

### Platform Version and Source of Truth

Sentinel uses a single platform version following [Semantic Versioning
2.0.0](https://semver.org/). All runtime process roles are built from the same
Docker image and share that version. Fetchers are built-in classes rather than
independently deployable plugins, so per-component versioning would not match
the deployment model.

The version in `backend/pyproject.toml` is the source of truth for released
application code. `backend/app/main.py` reads it dynamically through
`importlib.metadata.version("sentinel")`. Release-please updates that version,
the matching `backend/uv.lock` entry, and its current-version record in
`.release-please-manifest.json` atomically in a Release PR. It creates
`v<major>.<minor>.<patch>` tags after that PR is merged; downstream image and
API-documentation workflows consume those tags. Only a Release PR changes the
version, so code built from a commit that no release contains, such as an
image under the `master` tag (Image Tag Semantics), carries the version set by
the latest Release PR merged before that commit, although it can contain later
changes.

The release-please package remains scoped to `backend/`. A commit is considered
for a platform release only when it changes a path under `backend/`. Expanding
release participation to repository-wide commits requires a separate policy
decision.

### Semantic Versioning Policy

Sentinel is a deployed platform, not a library. Release signals and resulting
version changes are:

| Commit on `master` | Current version | Result |
|--------------------|-----------------|--------|
| `fix:` | Any | Patch (`X.Y.Z` → `X.Y.Z+1`) |
| `chore(deps):` | Any | Patch (`X.Y.Z` → `X.Y.Z+1`) |
| `feat:` | Any | Minor (`X.Y.Z` → `X.Y+1.0`) |
| `fix!:` or `feat!:` | `0.x.y` | Next minor (`0.x.y` → `0.x+1.0`) |
| `fix!:` or `feat!:` | `1.x.y` or later | Next major (`X.y.z` → `X+1.0.0`) |
| `docs:`, `chore:` with another scope or none, `ci:`, `test:`, `refactor:` | Any | No release on their own |

The semantic meaning of the three release levels is:

| Bump | Product meaning |
|------|-----------------|
| Major | Breaking REST API changes, database migrations requiring manual operator intervention, or fundamental architectural changes after `1.0.0` |
| Minor | New API endpoints, fetchers, features, non-breaking database migrations, or CLI commands |
| Patch | Bug fixes, security patches, performance improvements, operational fixes, or updates of the dependencies that the image contains |

Only `feat`, `fix`, and `chore(deps)` appear in generated release notes, under
Features, Bug Fixes, and Dependencies. `chore(deps)` is the type and scope of
an update of a dependency that the image contains; an update that only CI,
development, tests, or the build tools use is `ci(deps)` (Workflow
Conventions, Release signal of dependency updates). The other accepted
repository commit types, and `chore` with another scope or none, are hidden,
so a set containing only those does not create or keep a non-empty Release
PR.

The Dependencies section matches the `deps` scope of a `chore` commit through
the `scope` key of its `changelog-sections` entry in
`release-please-config.json`. The changelog writer bundled in release-please
applies the first entry whose type and scope match, so the Dependencies entry
precedes the hidden `chore` entry. Should a release-please upgrade stop
applying the `scope` key, every `chore` commit would appear under
Dependencies: a Release PR that lists another `chore` commit there shows the
regression, and no dependency update is left out of a release.

Sentinel uses `!` as its only supported breaking-change marker and permits it
only on `feat` and `fix` in PR titles and local commit subjects. Every change
that breaks consumers of earlier releases carries it, before `1.0.0` as after
it (Consumer Compatibility). The marker goes on the `feat` or `fix` commit that
ships the change, the one that changes `backend/` (Platform Version and Source
of Truth). A specification change merged ahead of its implementation carries
no marker; the implementing commit does. Maintainers review every generated
Release PR before merge; that review is the final check that the proposed
version and release notes match the merged changes.

### Pre-1.0 Policy

While the version is `0.x.y`:

- the API is not considered stable;
- breaking `feat!` and `fix!` changes advance the minor version and never
  produce `1.0.0` automatically; and
- the range of releases that a consumer can rely on therefore ends before the
  next minor version (Consumer Compatibility).

No ordinary Conventional Commit can graduate Sentinel to `1.0.0`. Graduation
is an intentional operator decision using the procedure below.

### 1.0.0 Graduation

Sentinel reaches `1.0.0` only when all of these conditions are verified:

1. **Production operational**: a production instance is deployed and serving
   real users.
2. **Core ingestion functional**: the NVD and MITRE fetchers and at least one
   additional core CVE source are implemented and running in production.
3. **Ticket lifecycle complete**: ingestion, analysis, and resolution work
   end-to-end.
4. **Authentication operational**: local authentication and SSO are implemented
   and operational in production.
5. **API stability demonstrated**: the REST API v1 surface has had no breaking
   changes for at least four weeks of production operation.
6. **Schema stability demonstrated**: the database schema has had no breaking
   migration requiring manual intervention for at least two consecutive minor
   releases.

After recording evidence for every criterion in a dedicated work item, use a
substantive `feat` or `fix` PR that genuinely changes `backend/` and add this
standalone footer to the final squash commit body:

```
Release-As: 1.0.0
```

The PR title remains an accurate `feat` or `fix` description of its substantive
change; `Release-As` supplies the exceptional target version. Before confirming
the squash merge, verify that GitHub's generated commit body contains the
footer. A footer present only in the PR description is not sufficient. A
`chore` commit is not used for graduation: one with a hidden changelog type
does not keep a Release PR non-empty, and a `chore(deps)` dependency update is
not the substantive change that graduation records. Do not create an
artificial backend marker or edit release-please configuration or manifest
state to force participation; if no substantive releasable backend change is
appropriate, create a dedicated work item to decide the release mechanism
instead.

After that PR reaches `master`, review and merge the generated `1.0.0` Release
PR through the normal explicit merge-authorization gate. From `1.0.0` onward,
breaking changes require a major version and the API versioning policy in
`docs/api-spec.md` (Versioning) takes full effect.

### Consumer Compatibility

The guarantee of this section applies to a consumer of the API that is built
and tested against one exact published version: it takes the contract of that
version from its GitHub Release (API Documentation Publication) and tests
against the image of that version by digest (Consumer discovery and
verification). The consumer also honors the obligations that the contracts of
that version place on clients (`docs/architecture.md`, System Boundary), among
them the tolerance of the changes that are not breaking, which later releases
can contain (`docs/api-spec.md`, Client Tolerance of Non-Breaking Changes).
The web UI that the separate `sentinel-aura` repository releases is such a
consumer (Sentinel Host).

Breaking for a consumer is a breaking API change (`docs/api-spec.md`,
Versioning) or a change of an obligation that the contracts of this repository
place on clients (`docs/architecture.md`, System Boundary). Every such change
carries the `!` marker (Semantic Versioning Policy), so the release that ships
it advances the minor version before `1.0.0` (Pre-1.0 Policy) and the major
version from `1.0.0` on.

A consumer built and tested against version `V` therefore works with `V` and
with every later release:

- of the same minor version while `V` is below `1.0.0`, for example from
  `0.12.0` up to, but excluding, `0.13.0`; and
- of the same major version from `1.0.0` on, for example from `1.2.0` up to,
  but excluding, `2.0.0`.

It may not work with a release earlier than `V`, whose contract can lack what
the consumer uses.

Each consumer declares which Sentinel versions its releases support, within
this range; the `sentinel-aura` repository declares them for the UI (Sentinel
Host).

### How It Works

1. Developers merge PRs to `master` using conventional commits
   (`feat:`, `fix:`, etc.). Squash merge is required so the PR title
   becomes the commit message (see Squash Merge below)
2. The `release-please` GitHub Action
   (`.github/workflows/release-please.yml`) analyzes new commits and
   creates (or updates) a **Release PR** with:
   - Version bump in `backend/pyproject.toml`
   - Updated `CHANGELOG.md`
   - Summary of all changes since the last release
3. The Release PR stays open and is updated automatically as more
   commits land on `master`
4. When the team decides to release, a maintainer merges the Release PR
5. On merge, release-please:
   - Creates a git tag (`v<major>.<minor>.<patch>`)
   - Creates a draft GitHub Release with release notes
6. The tag triggers `build-images.yml`, which builds the Docker image
   once, runs the blocking image smoke-test and SBOM gates against that
   exact artifact, and only on success pushes the same image digest to
   `ghcr.io` with semver tags. The workflow then publishes the release
   SBOM and signed attestations described below and, as its last action,
   publishes the draft GitHub Release with its assets, including the
   OpenAPI document extracted from the image (see Release Publication and
   Immutability and API Documentation Publication). A failing
   pre-publication gate prevents image publication (see
   `docs/features/platform/testing-strategy.md`, Image / Container Smoke
   Testing)

### Creating a Release

To create a release, merge the open Release PR. No manual version
bumping, tagging, changelog editing, or release publication is required:
the release becomes public when `build-images.yml` publishes its draft.

CI always runs the dependency vulnerability scan on the Release PR (see
Workflow Conventions, Python dependency updates and vulnerability
response). A Release PR
whose scan fails is not merged: fix the dependency on `master` through an
ordinary PR, after which release-please updates the Release PR and CI
reruns. The scan reflects the advisories known when the Release PR's CI
last ran, and a vulnerability without a published fixed version keeps
the Release PR blocked until a fix is available.

To request a specific version outside the ordinary mapping, use the
`Release-As` footer in the final squash commit message:

```
feat: complete the final pre-1.0 backend capability

Release-As: 1.0.0
```

Use the accurate `feat` or `fix` description of the substantive backend change
that carries the footer. This footer does not require or authorize hand-editing
`release-please-config.json` or `.release-please-manifest.json`. For `1.0.0`,
follow the graduation gate above. The commit must genuinely touch `backend/`
to participate in the currently scoped release package.

### Squash Merge

All PRs to `master` MUST use squash merge — it is the only allowed
merge method (merge commits and rebase merge are disabled at the
repository level). This keeps the git history linear and gives
release-please a clean, single commit to analyze per PR. With squash
merge, the PR title becomes the commit message — ensure it follows the
Conventional Commits format defined in `docs/conventions.md` (Git
Conventions). The merging maintainer replaces that subject only where
this document requires a release signal that the PR title cannot carry: a
Renovate PR whose update breaks consumers of earlier releases (see Consumer
Compatibility) requires a `fix(deps)!:` subject. Renaming the PR does not
last: Renovate restores the title that it generates when it next processes
a PR whose title differs from that title. The maintainer therefore sets the
subject when squash-merging, for example
`gh pr merge <number> --squash --subject "fix(deps)!: <description> (#<number>)"`.
The replacement follows the same Conventional Commits format and length
limit; CI validates only the PR title, so the maintainer checks the
subject before confirming the merge. A manually opened PR carries that
subject in its title instead.

The version and the changelog derive only from the commits on `master`, never
from the descriptions of the PRs that those commits come from. By default,
release-please replaces the message of a squash commit with the
`BEGIN_COMMIT_OVERRIDE` section of its PR's description;
`ignore-pull-request-overrides` in `release-please-config.json` makes it
ignore every override section. Without that setting, a description that only
mentions the marker could drop its commit from the release, and a section in
the upstream release notes that a Renovate PR quotes could change the version
or the changelog.

A commit on `master` is therefore released as it was merged, so the merging
maintainer checks the release signal of every subject before confirming the
merge. A change merged without its signal, such as an update of the image
merged as `chore:`, ships with the next release, but proposes none on its own
and is missing from the changelog. When the missing signal would have raised
the version further, as the `!` of a breaking change does, a later commit,
merged before the Release PR that contains the change, requests the correct
version with a `Release-As` footer (see Creating a Release). The footer
corrects only the version, not the changelog.

### Changelog

`CHANGELOG.md` (repository root) is maintained automatically by
release-please. Do not edit it manually. New release entries contain only
Features, Bug Fixes, and Dependencies (Semantic Versioning Policy) and link to
commits and PRs; historical entries are not rewritten when this policy
changes. The changelog lives at the repository root while the version bump it
accompanies (`backend/pyproject.toml`, `backend/uv.lock`) stays scoped to the
`backend` release-please package — see `changelog-path` in
`release-please-config.json`.

### Pipeline Chain

```
master branch commits (via squash-merge PR)
     │
     ▼
CI (ci.yml) — all quality gates
     │ (on success)
     ▼
release-please.yml (workflow_run, gated behind CI)
     → creates/updates Release PR
     │ (on merge)
     ▼
creates git tag (v*) + draft GitHub Release
     │
     ▼
build-images.yml (workflow_run, gated behind CI on master; also push tags)
     → builds image once → image smoke-test gate → SBOM gate
     → extracts the OpenAPI document from the tested image
     → version tags: fails if the GitHub Release is already published
     → pushes same digest to ghcr.io (only if gate passes)
     → version tags: signed SBOM/provenance attestations
       → attaches SBOM + attestation bundles + OpenAPI document
       → publishes the GitHub Release
       → on success: image-scan.yml scans `latest` (workflow_run,
         non-blocking; see Image Vulnerability Monitoring)
     │
     ▼
manual deployment from tag (staging/production)
```

### Version Locations

| Location | Mechanism |
|----------|-----------|
| `backend/pyproject.toml` | Updated by release-please (source of truth) |
| `backend/app/main.py` | Reads dynamically via `importlib.metadata` |
| Git tag | Created by release-please (`v1.2.3`) |
| Docker image tag | Derived from git tag by `build-images.yml` |
| GitHub Release | Created as a draft by release-please with changelog; published by `build-images.yml` after its assets are attached |
| Release SBOM | Generated from the final image by `build-images.yml` and attached to the GitHub Release |
| Signed attestations | Generated by `build-images.yml` for the immutable release image digest, published through GitHub Artifact Attestations and GHCR, and attached to the GitHub Release as Sigstore bundles |
| OpenAPI document (`info.version`) | Read dynamically by `backend/app/main.py`; the document is generated inside the release image by `build-images.yml` and attached to the GitHub Release (see API Documentation Publication) |
| `GET /api/v1/version` | Returns the same value as the served document's `info.version` to authenticated clients (`docs/features/platform/platform-version.md`) |
| `CHANGELOG.md` (repository root) | Updated by release-please |
| `backend/uv.lock` | Updated by release-please |

### Image Tag Semantics

`build-images.yml` publishes images to `ghcr.io/<repo>` under distinct
tags depending on which trigger produced the build. Each tag has exactly
one meaning — there is no overlap between what the `master` build
produces and what a version-tag build produces:

| Tag | Produced by | Meaning |
|-----|-------------|---------|
| `master` | Every merge to `master` (`workflow_run` trigger, via `type=ref,event=branch`) | Latest CI-green `master` HEAD. Not a release artifact — content changes on every merge |
| `latest` | Every non-prerelease version tag push (`push: tags: v*` trigger, via `docker/metadata-action`'s default `flavor: latest=auto`) | The version of the most recent version-tag build. Only ever produced by a version-tag build |
| `X.Y.Z` | Version tag push (`push: tags: v*`) | The exact release version. Final once the version's GitHub Release is published (see Release Publication and Immutability) |
| `X.Y` | Version tag push (`push: tags: v*`) | Floating pointer to the latest patch release within that minor version |

`latest` and `X.Y` move when a version-tag build pushes its image, before
its GitHub Release is published. Until that release is published —
indefinitely, if the release-metadata job fails and is not repaired — they
point to an unreleased version, so a consumer resolving a floating tag
confirms that the matching GitHub Release is published.

**Why `master` never produces `latest`**: `docker/metadata-action` derives
`latest` exclusively from its semver `flavor: latest=auto` default, which
only activates on the semver-tag trigger path. The `master`-triggered
path only matches the `type=ref,event=branch` rule, producing the
`master` tag alone. No explicit raw `latest` rule is declared in the
`tags:` input — adding one would make both trigger paths produce
`latest` independently, racing each other with no deterministic winner
and leaving `latest` pointing at `master` HEAD after every subsequent
merge instead of the last release. `latest` is therefore reliable for
consumers (e.g., `image-scan.yml`) that expect it to track "the last
version-tag build," not "the tip of master."

### Release Supply-Chain Artifacts

Every version-tag build publishes three related but distinct supply-chain
records for the released OCI image:

| Record | Meaning | Publication |
|--------|---------|-------------|
| CycloneDX SBOM | Inventory of components found in the final runtime image | `sentinel-<version>.sbom.cdx.json` asset on the corresponding GitHub Release; `<version>` omits the tag's `v` prefix, for example `sentinel-1.2.3.sbom.cdx.json` |
| Signed SBOM attestation | Authenticated claim that the CycloneDX document describes the named image digest | GitHub Artifact Attestations, an OCI attestation associated with the image in GHCR, and the `sentinel-<version>.sbom.sigstore.json` bundle asset on the GitHub Release |
| Signed build provenance | Authenticated SLSA provenance identifying the source repository, commit, workflow, and workflow run that asserted the image digest | GitHub Artifact Attestations, an OCI attestation associated with the image in GHCR, and the `sentinel-<version>.provenance.sigstore.json` bundle asset on the GitHub Release |

The immutable subject of both attestations is
`ghcr.io/<owner>/<repository>@sha256:<digest>`, never `latest`, `master`, or
another mutable tag. The GitHub Release asset contains the same validated SBOM
passed to the SBOM-attestation action. The SBOM is external to the image and
does not change its runtime contents.

The GitHub Release also carries the Sigstore bundle of each attestation as
`sentinel-<version>.sbom.sigstore.json` and
`sentinel-<version>.provenance.sigstore.json`. Each is the exact bundle the
attestation action produced, so it holds the same signed statement as the API
and OCI copies; its subject is the image digest, not a release file. The
bundles allow verification without the Attestations API or registry referrers
and let tools that look for signatures among release assets, such as the
OpenSSF Scorecard Signed-Releases check, discover them. They are not
`.intoto.jsonl` provenance files and are not named as such.

#### SBOM format and scope

The authoritative release inventory is CycloneDX 1.7 JSON generated with Syft
from the final, locally loaded image after the image smoke test and before the
first registry push. Scanning the final image covers installed Python and
Debian packages while excluding builder-only tools and development
dependencies that are absent from the runtime stage. All runtime process roles
share this image, so they share one SBOM.

`backend/uv.lock` remains the dependency-resolution source for Python builds,
but an export from that lockfile is not a release SBOM: it does not cover the
OS layer and does not prove what was installed in the released image. Sentinel
does not publish a second Python-only or SPDX SBOM unless a concrete consumer
requires one.

The SBOM is a component inventory, not a vulnerability report. Vulnerability
matches change as advisory databases evolve and are evaluated separately by
tools such as Trivy, Grype, or Dependency-Track. A component's presence does
not by itself establish that Sentinel is affected by every vulnerability
associated with that component; a future VEX record may communicate that
assessment without changing the inventory.

#### Trigger and gate semantics

SBOM generation and validation run against the locally loaded image in pull
request CI and in every `build-images.yml` execution. Pull-request and `master`
SBOMs are retained as seven-day workflow artifacts for inspection and are not
release records. Only a `v*` tag build uploads the versioned GitHub Release
assets and creates signed SBOM and provenance attestations. The complete SBOM
gate is defined in `docs/features/platform/testing-strategy.md` (SBOM Gate).

A failure in generation or validation prevents image publication. Before the
first push, the workflow fails unless the tested image is one OCI image
manifest (see Container Build Conventions, Image builder and format). After
each push, it obtains the registry-reported digest of the tag and fails unless
it is the tested image's digest. A missing or mismatched digest therefore fails
the build job before any attestation is created, and both attestations name the
tested image. On a version-tag build, both attestations, the
release-asset upload, and publication of the GitHub Release run in a separate
release-metadata job. Release Publication and Immutability below defines when a
version is final and how a failed run is repaired.

Both attestations are stored in GitHub's Attestations API, as OCI referrers
alongside the subject image in GHCR, and as the Sigstore bundle release assets
described above. The API copy supports normal repository-
scoped verification; the OCI copy supports registry-native discovery and
verification and can travel with tooling that preserves OCI referrers. Sentinel
does not request a GitHub artifact storage record (`create-storage-record:
false`): the record adds storage details, such as the registry that hosts the
image, to the organization's linked-artifact metadata, which no Sentinel
process or consumer uses, and creating it would require granting the
release-metadata job the additional `artifact-metadata: write` permission.

#### Consumer discovery and verification

The downloadable inventory and attestation bundles are listed under **Assets**
on the version's GitHub Release. Consumers use a version only after its GitHub
Release is published, use its exact version tag only to discover the image,
then retain the digest-qualified reference returned by the registry for both
verification and deployment:

The commands below require Docker with the Buildx CLI plugin, `jq`, and an
authenticated GitHub CLI (`gh`).

```bash
set -euo pipefail

VERSION="1.2.3" # the published release to verify
TAGGED_IMAGE="ghcr.io/vulnwatch/sentinel:${VERSION}"
IMAGE_NAME="${TAGGED_IMAGE%:*}"
DIGEST="$(docker buildx imagetools inspect "$TAGGED_IMAGE" \
  --format '{{json .Manifest}}' | jq -er '.digest')"
IMAGE="${IMAGE_NAME}@${DIGEST}"
docker pull "$IMAGE"

# Verify SLSA build provenance from Sentinel's release workflow, built from
# this version's tag.
gh attestation verify "oci://$IMAGE" \
  --repo vulnwatch/sentinel \
  --signer-workflow vulnwatch/sentinel/.github/workflows/build-images.yml \
  --source-ref "refs/tags/v${VERSION}"

# Verify the signed CycloneDX SBOM claim.
gh attestation verify "oci://$IMAGE" \
  --repo vulnwatch/sentinel \
  --signer-workflow vulnwatch/sentinel/.github/workflows/build-images.yml \
  --source-ref "refs/tags/v${VERSION}" \
  --predicate-type https://cyclonedx.org/bom

# Configure every runtime role to use this exact $IMAGE value for deployment.
```

Add `--bundle-from-oci` to either verification command to retrieve and verify
the registry-side OCI copy instead of querying GitHub's Attestations API, or
`--bundle sentinel-<version>.provenance.sigstore.json` (respectively
`--bundle sentinel-<version>.sbom.sigstore.json` for the SBOM claim) to verify
the downloaded release asset.

An exact-version tag such as `1.2.3` expresses release identity. The release
workflow never moves it after the GitHub Release is published (see Release
Publication and Immutability), but the registry itself does not enforce tag
immutability: the tag remains a lookup reference that an actor with package
write access could repoint. `--source-ref` rejects a digest that another
version's build attested, and verifying with the published release's bundle
asset rejects any digest other than the one attested for that release.
Reusing the resolved `name@sha256:digest` value closes the window between
verification and deployment and keeps an existing deployment on the verified
artifact.

Verification checks the Sigstore-backed signer identity, source ref, predicate
type, and subject digest. Build provenance establishes which repository commit and
workflow run asserted that digest; it does not prove reproducibility or by
itself enumerate every build input. Consumers needing the signed material
offline can take the bundle release assets, or download the attestation bundle
with `gh attestation download`, and the trusted roots with `gh attestation
trusted-root` before entering the offline environment. A release published
with release immutability also carries a GitHub release attestation over its
Git tag and assets, which `gh release verify` and `gh release verify-asset`
check.

**Releases published before the organization move.** The repository moved
from `StayPirate/sentinel` to `vulnwatch/sentinel` after release 0.10.2.
Releases up to and including 0.10.2 keep their images at
`ghcr.io/staypirate/sentinel`, and their attestations name
`StayPirate/sentinel` as the source repository and
`StayPirate/sentinel/.github/workflows/build-images.yml` as the signer
workflow. `gh release verify` and `gh release verify-asset` no longer find
the GitHub release attestation of these releases, but their assets remain
immutable in `vulnwatch/sentinel`. Verify one of these releases with its bundle
assets, downloaded from the release in `vulnwatch/sentinel`: run the commands
above with the old image name, `--repo StayPirate/sentinel`,
`--signer-workflow StayPirate/sentinel/.github/workflows/build-images.yml`, and
`--bundle sentinel-<version>.provenance.sigstore.json` (respectively
`--bundle sentinel-<version>.sbom.sigstore.json`). The bundle binds the digest
attested when the release was published. The forms that look attestations up
by name instead also succeed — `--bundle-from-oci`, or `--owner StayPirate` in
place of `--repo`, because GitHub's Attestations API returns these attestations
under the `StayPirate` account rather than the moved repository — but they
trust whatever the `StayPirate` account and `ghcr.io/staypirate/sentinel` hold,
and the `StayPirate/sentinel` name can be re-created after the move.

### Release Publication and Immutability

A version is released when its GitHub Release is published. Release-please
creates the version tag through the Git references API and then a draft GitHub
Release (the `force-tag-creation` and `draft` settings in
`release-please-config.json`); the tag push starts `build-images.yml`. A draft
is visible only to users with push access. The release-metadata job publishes
the draft as its last action, after both attestations exist and every release
asset is attached.

Publication is the finality boundary:

- **Before publication** the version is not released. Its `X.Y.Z` image tag
  may already resolve in the registry, but consumers MUST NOT use a version
  whose GitHub Release is not published. Any rerun — of failed jobs or of all
  jobs — is permitted and may rebuild the image, point its tags to a new
  digest, add attestations for that digest, and replace the draft's assets.
- **After publication** the `X.Y.Z` image tag, the Git tag, and every release
  asset are final. Both `build-images.yml` jobs run a guard that lists the
  repository's published releases and fails when one exists for the build's
  tag: the build job immediately before its first registry push, the
  release-metadata job before it creates any attestation. An error while
  listing releases also fails the guard. A correction ships as a new patch
  release; there is no override. A rerun executes the workflow definition of
  the original run's commit, so the guard protects the releases whose tagged
  commit contains it.

GitHub release immutability (Settings → General → Releases → Enable release
immutability) MUST be enabled for the repository. It locks the Git tag and the
assets of every release published while it is enabled and generates the
release attestation described above; it does not protect registry tags, which
the guard covers. A release published without immutability is not a failure —
its image tags remain guarded — but the release-metadata job emits a warning
annotation so that the missing setting is visible.

Repair of a failed version-tag run:

| Situation | Repair |
|-----------|--------|
| The build job fails before its first push | Re-run failed jobs |
| The build job fails after pushing, while the GitHub Release is a draft | Re-run failed jobs. The rerun rebuilds the image and points its tags to a new digest; the superseded digest was never part of a published release, loses its tags, and is removed by untagged retention |
| The release-metadata job fails while the GitHub Release is a draft | Re-run failed jobs. The rerun reuses the build job's digest and its SBOM and OpenAPI artifacts, may add equivalent attestations for the same digest, and replaces the draft's same-named assets |
| A seven-day SBOM or OpenAPI workflow artifact expired while the GitHub Release is a draft | Re-run all jobs. The rebuild produces a new digest, with the same consequences as a rebuild after a build-job failure |
| The release-metadata job fails because release-please created the tag but no draft release | Re-run the release-please workflow, which creates the missing draft, then re-run failed jobs |
| Publication of the draft is refused although all four assets are attached | A maintainer resolves the `X.Y.Z` tag to its digest, confirms that the attached provenance bundle attests that digest (`gh attestation verify "oci://<image>@<digest>" --bundle sentinel-<version>.provenance.sigstore.json --repo vulnwatch/sentinel --source-ref refs/tags/v<version>`), and publishes the draft with their own credentials (`gh release edit v<version> --draft=false`) |
| The GitHub Release is already published | Nothing to repair: a rerun of either job fails at the guard, before any push or attestation, and names the published release |

### API Documentation Publication

The OpenAPI document is the machine-readable API contract from which API
consumers, including the UI developed in the separate `sentinel-aura`
repository (`docs/architecture.md`, System Boundary), generate their clients
and review the changes between versions. It is published in two places with
distinct roles:

| Publication | Content | Role |
|-------------|---------|------|
| `sentinel-<version>.openapi.json` asset on the version's GitHub Release; `<version>` omits the tag's `v` prefix | The document of that version | The per-version contract, final once the release is published |
| GitHub Pages, by `deploy-api-docs.yml` | The document and an interactive documentation site of the most recently pushed version tag | Human-readable view of the latest version, replaced by every version tag |

**Release asset.** The build job of `build-images.yml` produces the document
on every run, after the image smoke and SBOM gates and before the release
guard and the first registry push: `scripts/extract-openapi.sh` runs
`backend/scripts/generate_openapi.py` of the built commit inside the tested
candidate image, without network access. The document is therefore generated
by the application code and dependencies of the image that is published, and
it is the document that the image's API serves at `/api/openapi.json` under
the default command. A failed extraction, or output that is not an OpenAPI
document, fails the build job before any push, on `master` builds as on
version-tag builds. The document is retained as a seven-day workflow artifact.
On a version-tag build the release-metadata job attaches it to the draft
GitHub Release together with the SBOM and the attestation bundles (Release
Supply-Chain Artifacts); `scripts/publish-release.sh` refuses to publish the
draft unless the document is present and its `info.version` equals the
release version. Like every release asset, it is final once the release is
published (Release Publication and Immutability): a corrected contract ships
as a new release.

Consumers take the contract of a version only from its published GitHub
Release, under the same rule as its image. The document has no attestation
of its own: release immutability locks it with the other assets, and the
release attestation of a release published with release immutability covers
it, so `gh release verify-asset v<version> sentinel-<version>.openapi.json
--repo <owner>/<repository>` confirms that a downloaded copy is the published
asset.

**GitHub Pages.** `deploy-api-docs.yml` regenerates the document from the
tagged code on every version tag push, independently of `build-images.yml`.
Pages therefore shows only the most recent version tag and, like the floating
image tags (Image Tag Semantics), may show a version whose GitHub Release is
not yet published, or never is when its release run fails. A consumer that
needs the contract of a specific version uses the release asset. The site
loads the same Swagger UI release as the `/api/docs` page that a running API
serves for its own version (`docs/api-spec.md`, OpenAPI Document and
Interactive Documentation).

### Container Image Retention

Untagged container image versions in the package registry are subject to
bounded retention: only a fixed number of the most recent untagged
versions are kept; older untagged versions are removed on a weekly
schedule. Tagged images (`master`, `latest`, semver release tags) are
never subject to cleanup — only the pool of untagged versions (produced
as a side effect of re-tagging on every push) is bounded. Because the
`X.Y.Z` tag of a published release never moves (see Release Publication
and Immutability), a published release's image is never removed; only a
digest superseded by a rerun before publication becomes untagged.

### Configuration Files

Release automation uses two files at the repository root with distinct
ownership:

- `release-please-config.json` — hand-authored release policy and package
  configuration; change it only through a reviewed policy/automation PR. Its
  `draft` and `force-tag-creation` settings implement the draft release
  described in Release Publication and Immutability
- `.release-please-manifest.json` — release-please-maintained current-version
  state; do not edit it manually

`Release-As` is commit metadata and requires no edit to either file. The
`extra-files` entry that keeps `backend/uv.lock` atomic with
`backend/pyproject.toml` is part of the hand-authored policy (see Version
Locations above).

### Repository Secrets

The `release-please.yml` workflow requires a repository secret named
`RELEASE_TOKEN` containing a Fine-Grained Personal Access Token (or
GitHub App token) with `contents: write`, `issues: write`, and
`pull-requests: write` permissions. A fine-grained token covers only the
repositories of its resource owner, which must be the account that owns this
repository (the `vulnwatch` organization). The default `GITHUB_TOKEN` cannot
be used because tags created by it do not trigger downstream workflows
(a GitHub Actions limitation to prevent recursive runs).

The `ci.yml` workflow requires a repository secret named
`CODECOV_TOKEN` for uploading test coverage reports to Codecov. Only the
`Coverage Upload` job references it (see Workflow Conventions, Coverage
reporting). Obtain the token from
[codecov.io](https://codecov.io) after linking the repository.

---

## Process Architecture

### Container Images

All runtime processes run from the same OCI image with different
entrypoint commands — see `docs/architecture.md` (Single Docker image,
multiple entrypoints) for the rationale. This is the canonical
enumeration of all process roles.

**Runtime processes** (long-running):

| Process | Role | Scalable |
|---------|------|----------|
| API server (uvicorn) | HTTP request handling | Yes (multiple replicas) |
| Celery worker | Background task execution | Yes (multiple workers) |
| Git worker (Celery) | Git-based fetcher execution | No (single, volume affinity — see [Git Worker Volume](#git-worker-volume)) |
| Celery Beat | Periodic task scheduling | No (singleton) |
| IBS RabbitMQ consumer | Real-time event consumption | No (singleton — see `docs/features/integrations/ibs-rabbitmq-integration.md`) |

The API server is started as `uvicorn app.main:app --host 0.0.0.0 --port 8000
--no-proxy-headers`, the image's default command. `--no-proxy-headers` turns
off uvicorn's processing of the `X-Forwarded-For` and `X-Forwarded-Proto`
request headers, which is otherwise on: for a request from a trusted address
(those listed in `FORWARDED_ALLOW_IPS`, by default the loopback addresses),
uvicorn would replace the peer address and the scheme with values taken from
those headers, which a client can set. The application uses the peer address
as the source IP of the warning for an unknown API key and trusts no forwarded
header (`docs/features/identity/authentication.md`, API key validation), so
the peer address is the address of the connection: behind a reverse proxy, the
proxy's. The command-line option takes precedence over uvicorn's environment
variables, so neither `FORWARDED_ALLOW_IPS` nor `UVICORN_PROXY_HEADERS`
changes this. A deployment that replaces the API command keeps
`--no-proxy-headers`.

The two Celery worker roles share the image and differ in their command; the
Git worker also mounts the Git volume (see [Git Worker Volume](#git-worker-volume)).
The Celery worker is started without `-Q` and consumes only the default
`celery` queue. The Git worker is started as `celery -A app.celery_app worker
-Q git --pool=prefork -n git@%h` and consumes only the `git` queue, to which
every Git-based CVE fetcher task is routed (scheduled or manual run, on-demand
fetch, and catch-up — see
`docs/features/platform/git-fetcher-infrastructure.md`, Worker Affinity). The
`-n git@%h` node name keeps it distinct from a Celery worker on the same
host. Local development runs the same two commands (see
[Quick Start](#quick-start)); a deployment adds an explicit `--concurrency`
to both (see [Kubernetes Workloads](#kubernetes-workloads)).

The IBS RabbitMQ consumer is started as `python -m app.ibs_consumer` (entry
module `backend/app/ibs_consumer.py`); it is neither a Celery process nor a
`sentinel` CLI command (see [Singleton Processes](#singleton-processes)).

**One-shot jobs:**

- Alembic migration job — see [Database Migrations](#database-migrations)
- Example dataset load, in local development and test environments only — see
  [Loading the Example Dataset](#loading-the-example-dataset)

### Singleton Processes

Celery Beat and the IBS RabbitMQ consumer are singleton processes.
Running multiple instances causes duplicate task scheduling or duplicate
event processing. The git worker is constrained to a single instance by
volume affinity (ReadWriteOnce), not by a logical singleton requirement.

Local environments run one instance of each. Kubernetes deployments must
enforce singleton constraints unless a future design introduces
distributed locking or leader election.

For the IBS RabbitMQ consumer, one replica alone does not prevent an overlap:
the default rolling update starts the new pod before the old one stops, so
two consumers overlap from the new pod's start until the old one completes
its graceful shutdown. Deploy it with the `Recreate` strategy, or an
equivalent that stops the old instance before starting the new one. The
overlap corrupts no data, because event processing is idempotent, but it
duplicates IBS, SMELT, and `src.suse.de` requests and makes the status
reported by `GET /api/v1/ibs-consumer/status` alternate between the two
processes; the short gap that `Recreate` introduces is covered by the periodic
fetchers.

The IBS RabbitMQ consumer is a standalone process, not a Celery worker. It
does not import the Celery application or fetcher discovery and never
populates the fetcher registry; it does not consume or publish Celery
messages, or depend on `CELERY_BROKER_URL`, Redbeat, or a Celery result
backend. PostgreSQL is required for authoritative selection and reconciliation.
Redis is non-authoritative and is used only through `REDIS_URL` for the
best-effort consumer heartbeat.

When enabled, the consumer validates configuration, verifies PostgreSQL, starts
the best-effort heartbeat, and then connects and establishes its fixed AMQP
topology. Transient RabbitMQ failures reconnect with exponential backoff from 5
seconds to a 300-second cap by default (`IBS_RABBITMQ_RECONNECT_INITIAL`,
`IBS_RABBITMQ_RECONNECT_MAX`); permanent TLS, authentication, authorization, or
topology failures exit non-zero for operator correction and orchestrator
restart. On SIGTERM or SIGINT, the consumer stops new deliveries, gives its one
in-flight handler at most 30 seconds to finish, then cancels incomplete work and
closes AMQP resources best-effort; a completed graceful shutdown exits with
code 0. `IBS_RABBITMQ_ENABLED=false` exits cleanly with code 0 without
connecting to PostgreSQL, Redis, IBS, `src.suse.de`, SMELT, or RabbitMQ, so
a deployment that disables the consumer either does not deploy it or runs it
with a restart policy that does not restart a successful exit.

The consumer's stop grace period — the time the orchestrator waits between
SIGTERM and SIGKILL — must exceed the 30-second handler deadline plus
best-effort resource closure. Use at least **60 seconds**: Docker's default of
10 seconds and Kubernetes' default `terminationGracePeriodSeconds` of 30
seconds are insufficient. A SIGKILL during the deadline interrupts the
in-flight delivery without settlement; committed work remains and polling
recovers the rest.

### Celery Worker Pool Requirement

Every Sentinel worker process (Celery worker and Git worker — see
[Container Images](#container-images)) MUST run with the `prefork`
execution pool. No other pool implementation (`solo`, `threads`,
`gevent`, `eventlet`, or a custom pool) is supported.

**Why**: the fetcher framework's Running Stale Threshold (see
`docs/features/platform/fetcher-infrastructure.md`, Stale Run
Detection) depends on the Celery hard time limit reliably terminating
the worker process that executes a fetcher run. This guarantee only
holds under `prefork`:

- `solo`, `threads`, and `eventlet` do not enforce the hard time limit
  at all — a task exceeding it continues running indefinitely.
- `gevent` enforces a cooperative timeout that does not terminate a
  blocking task, so it cannot provide the same guarantee either.

Under any of these pools, a fetcher run that never terminates could be
declared stale and finalized while still executing, allowing a second
concurrent instance of the same fetcher to start — violating the
single-instance invariant (see
`docs/features/platform/fetcher-infrastructure.md`, Concurrency
Control).

**Enforcement**: every Celery worker process validates its own
resolved pool implementation at startup, before the fetcher config
bootstrap runs and before the consumer starts accepting tasks. A
worker started with an incompatible pool fails fast with a critical
log identifying the offending pool and exits with a non-zero status —
see `docs/features/platform/fetcher-infrastructure.md` (Worker
Startup Handler) for the exact mechanism.

Operator-facing worker commands MUST pass `--pool=prefork` explicitly
(or omit `--pool`, since `prefork` is Celery's own default) — see the
Quick Start commands in [Local Development](#local-development) and the
`worker` and `git-worker` service definitions in `docker-compose.smoke.yml`.

### Startup Ordering

Successful completion of the external Alembic migration job is a hard
prerequisite for every runtime process. A failed or incomplete migration MUST
prevent runtime startup. After migrations complete, all runtime processes
(API server, Celery worker, Git worker, Celery Beat, IBS RabbitMQ consumer)
MAY start in any order. No inter-process startup dependency exists. The
later start of Celery Beat on the first deployment of an environment
([First Deployment Without Beat](#first-deployment-without-beat)) is an
operational step, not a dependency: Beat may start at any time, and only the
initialization steps benefit from its absence.

This property is guaranteed by the following mechanisms:

- **`bootstrap_fetcher_configs()`** runs in every registry-consuming process
  (general worker, Git worker, Beat, API server) after importing the shared
  fetcher discovery module, and uses `INSERT ... ON CONFLICT DO NOTHING` — Beat
  does
  not depend on workers or the API having created `FetcherConfig` records
  first. If Beat starts first, it creates them; if a worker starts first,
  Beat's bootstrap is a no-op (records already exist); if all start
  simultaneously, the first `INSERT` wins and concurrent duplicates are
  no-ops. The function receives a caller-supplied `AsyncSession`, flushes
  without committing, and leaves transaction ownership to the calling
  startup workflow (see
  `docs/features/platform/fetcher-infrastructure.md`, FetcherConfig).
  Worker and Beat signal handlers that invoke bootstrap live under
  `app/tasks/` (not `app/core/`) — see `docs/architecture.md` (Backend
  Layer Architecture).
- **`system_setting` seeding** uses `ON CONFLICT DO NOTHING` (Alembic
  data migration is the primary mechanism; FastAPI lifespan is
  defense-in-depth). The API lifespan completes this bootstrap transaction
  before serving requests. Database, schema, bootstrap, or commit failure
  aborts API startup rather than allowing degraded request serving; see
  `docs/features/platform/system-settings.md` (Bootstrap).
- **The IBS RabbitMQ consumer** first verifies PostgreSQL, then starts its
  best-effort Redis heartbeat and connects to RabbitMQ. PostgreSQL failure is
  fatal because domain reconciliation cannot proceed. Redis connection or
  heartbeat-write failure is monitoring degradation: it logs a warning and
  consumption continues. RabbitMQ unavailability enters the consumer's bounded
  reconnect loop, so it operates independently of Beat and workers.
- **Other runtime roles** apply their own feature-defined infrastructure
  dependency and degradation contracts. No process silently waits for another
  application process.

A backend loaded with the example dataset adds one prerequisite: the load runs
after the migrations and before any runtime process starts (see
[Loading the Example Dataset](#loading-the-example-dataset)). It is a one-shot
job of local development and test environments, not a runtime process.

If a future change introduces an inter-process startup dependency, this
section MUST be updated with the new constraint and the deployment
manifests (Docker Compose, Kubernetes) adjusted accordingly.

See `docs/features/platform/fetcher-infrastructure.md` (Startup
Reconciliation, Complete Beat Startup Sequence) for the Beat-specific
startup sequence detail.

The self-contained image-smoke stack MUST enforce the migration prerequisite
directly: its API service depends on the one-shot `migrate` service reaching
successful completion, in addition to infrastructure health. An unsuccessful
migration therefore prevents the API container from starting; simple
concurrent startup of `api` and `migrate` is not conformant. The artifact gate
verifies both directions of this ordering; see
`docs/features/platform/testing-strategy.md` (Image / Container Smoke Testing).

### Git Worker Volume

The git worker requires a persistent volume mounted at
`$GIT_CLONE_BASE_DIR` (default: `/var/lib/sentinel/git`). This volume
stores bare clones of external git repositories used by CVE fetchers.

| Property | Value |
|----------|-------|
| Minimum capacity | 50 GB |
| Free space | At least the size of the `cvelistV5` clone plus 1 GB |
| Access mode | ReadWriteOnce (single worker) |
| Backup | Not required — recoverable cache (fetchers re-clone if lost) |

Bare clones have no working tree — accidental checkout expansion
(which could consume ~4 GB for cvelistV5 alone) is structurally
impossible.

**Capacity.** The volume holds both clones: on 2026-11-25, 3.6 GB for
`cvelistV5` and about 0.25 GB for `vulns.git`. A full consolidation of
`cvelistV5` by the clone's maintenance writes a new pack of about the
clone's size beside the packs it replaces, and deletes them only afterwards
(`docs/features/platform/git-fetcher-infrastructure.md`, Maintenance
Operations), so its peak is about twice the clone: on the test
deployment, about 7.3 GB in use on a 10 GiB volume (2026-11-25). The
objects of `cvelistV5` took about 1.5 GB a year earlier, so the clone grew
by about 2 GB in that year, and at a rate of about 3.5 GB a year in its
last three months (measured as the on-disk size of the objects reachable
from the upstream `HEAD` of each date). 50 GB covers the peak, with the
free space below, until the clone reaches about 24 GB: at the rate of the
last three months in about six years, and if the clone keeps growing by a
factor of 2.3 a year, as in the year to 2026-11-25, in about two.

**Free space.** Because the growth is not predictable, check the free
space at least monthly, for example with `df` on the volume and `du -s` of
`GIT_CLONE_BASE_DIR/cvelistV5`, and enlarge the volume before the free
space falls below the size of the `cvelistV5` clone plus 1 GB. A full
consolidation that runs out of space fails as
`git_clone_maintenance_failed` with `reason` `failed` and removes its
temporary pack (see [Git Clone Maintenance](#git-clone-maintenance)); a
full volume also makes the fetches fail (see
[Git Fetcher Runs Keep Failing](#git-fetcher-runs-keep-failing)).

The volume MUST be writable by the image's non-root runtime user (see
[Container Build Conventions](#container-build-conventions)). The image
creates the default directory owned by that user, so a fresh named volume
mounted there in a container runtime inherits that ownership. An
orchestrator volume that does not copy image content (for example a
Kubernetes PersistentVolumeClaim) needs equivalent ownership, such as a pod
`fsGroup: 1000`, the runtime user's group (see
[Container Build Conventions](#container-build-conventions)). A clone
directory the user cannot write fails every Git fetcher run at clone time.

See `docs/features/platform/git-fetcher-infrastructure.md` (Volume
Requirements, Recovery, Worker Affinity) for volume layout, recovery
procedures, and worker affinity configuration.

### Git Worker Resources

The `git` processes of the Git worker need much more CPU and memory than
its Python processes, and the largest of them grow with the `cvelistV5`
repository. These requirements hold for `--concurrency=1` (see
[Kubernetes Workloads](#kubernetes-workloads), Worker concurrency); a
further child process adds its own Python process and lets another Git
fetcher task overlap a `sync_mitre_cves` clone or maintenance, whose peaks
then add up. With one child, the Git worker runs its tasks one at a time:
a manual run of the other Git fetcher triggered during a long
`sync_mitre_cves` run waits for it, and is finalized as stale and has to be
triggered again when it waits longer than the Queued Stale Threshold of 10
minutes (`docs/features/platform/fetcher-infrastructure.md`, Queued Stale
Threshold).

| Resource | Requirement |
|----------|-------------|
| CPU limit | At least 2 CPU; 4 CPU recommended. More than 4 does not shorten the clone |
| CPU request | No requirement. A request below the limit lets a clone use the limit only while the node has that CPU free; the durations below assume it does |
| Memory limit | At least 4 GiB, and at least 1 KiB per object of the `cvelistV5` clone plus 0.5 GiB |
| Memory request | Equal to the memory limit |

**CPU.** The clone of `cvelistV5`, on a first run or when the clone is
rebuilt, is limited by CPU: its `git index-pack` inflates, resolves, and
hashes the whole repository with 4 threads
(`docs/features/platform/git-fetcher-infrastructure.md`, Clone Operations)
and must end within the 50-minute Clone timeout, or the run fails and the
next run clones again from the start. A fetch indexes only the objects
added since the previous fetch, and the clone's maintenance uses one
thread, so both need far less in normal operation. Measured on 2026-11-25
with git 2.47.3:

| Clone of `cvelistV5` (2.56 million objects, 3.6 GB) | CPU limit | Duration | CPU time |
|---|---|---|---|
| Test deployment (Kubernetes, nodes of 8 CPUs, on which git also selects 4 threads) | 2 | 1,634 s (27 min) | 3,128 s |
| Container on a development host | 2 | 1,322 s (22 min); download 1.5 min | 2,521 s |
| Same, indexing only, both limits under the same load | 2 and 4 | 1,522 s and 861 s | — |

4 CPUs therefore take about 0.57 times as long as 2, about 16 minutes on
the test deployment. The CPU time of the clone about doubled in the year to
2026-11-25: indexing the repository of a year earlier (1.44 million
objects) took 1,221 s of CPU time against 2,524 s for the one of
2026-11-25, measured the same way. If it keeps doubling, a clone at 2 CPUs
exceeds the Clone timeout within about a year, and one at 4 CPUs within
about two.

**Re-evaluation of the CPU.** Each clone logs `git_clone_completed` with
its `duration_seconds` (`docs/features/platform/git-fetcher-infrastructure.md`,
Template Method `execute()`, steps 3a and 4a). When a clone of `cvelistV5`
takes more than 2,000 seconds, two thirds of the Clone timeout, raise the
CPU limit, up to 4 CPU. Clones are rare, so the object count of the memory
check below also tells when to do so without waiting for one: estimated
from the measurements above, in which the CPU time per object grew with
the repository, a clone on the test deployment reaches 2,000 seconds at
about 3 million objects with 2 CPUs and at about 4.5 million with 4 CPUs. A
clone that takes more than 2,000 seconds at 4 CPUs needs a change to the
Clone timeout or to the clone itself
(`docs/features/platform/git-fetcher-infrastructure.md`, Runtime
Dependencies), because more CPUs do not shorten it.

**Memory.** Two `git` processes set the memory requirement; the Celery
processes of the Git worker add about 150 to 170 MiB:

- The clone: 1,423 to 1,944 MiB of anonymous memory for the 2026-11-25
  repository with 4 threads, depending on how its pack is compressed, and
  1,196 MiB for the repository of a year earlier. Without a fixed thread
  count, the same clone used 3,814 MiB with the 12 threads that
  `index-pack` selects on a host of 24 CPUs.
- A full consolidation by the clone's maintenance: about 0.6 KiB per
  object that it packs, 1,545 MiB on 2026-11-25
  (`docs/features/platform/git-fetcher-infrastructure.md`, Maintenance
  Operations, Resources). It packs every object, and happens only once the
  clone holds about 1.5 times the objects of its largest pack, so the next
  one packs at most about 1.5 times the objects that the clone holds now:
  1 KiB per object of the clone covers it.

Both also fill the page cache up to the memory limit, which the kernel
reclaims: the test deployment's clone reached its 3 GiB limit 226 times
without an out-of-memory kill. The 4 GiB floor leaves the clone about twice
its measured peak. The per-object term exceeds 4 GiB once the clone holds
about 3.7 million objects; at the growth of 2026 (1.1 million objects in
the year to 2026-11-25, at a rate of about 1.6 million a year in its last
three months), that is around the second half of 2027. Count the objects
in the Git worker's container with
`git --git-dir=<GIT_CLONE_BASE_DIR>/cvelistV5 count-objects -v`, the sum of
`count` and `in-pack`, at least monthly and after the clone is rebuilt. A
memory limit below the requirement shows as an out-of-memory kill of the
Git worker during a clone, which repeats on every run because each one
clones again, or during the clone's maintenance, which repeats on every
run that fetches (see [Git Clone Maintenance](#git-clone-maintenance)). A
memory request equal to the limit keeps the node from running short of the
memory that the Git worker needs at its peaks.

The Python process of a run needs much less. Its largest use is the Initial
Population of the CNA rows, after the clone of the first run of
`sync_mitre_cves`, which reads every record of the clone: a Python process
doing the same work peaked at 240 MiB on 2026-12-09, while no `git` process
is at its peak
(`docs/features/tickets/cve-sync-mitre.md`, First Run: Initial Population).

### Timezone and Locale Requirements

All Sentinel runtime processes (see [Container Images](#container-images))
MUST operate with UTC as the system timezone. This is enforced
at two levels:

1. **Celery configuration**: the application sets `timezone = "UTC"` and
   `enable_utc = True` in the Celery config. The Celery app factory
   validates these at module import time and raises a `RuntimeError` if
   overridden — this prevents any Celery-based process from starting
    with incorrect timezone configuration (see
    `docs/features/platform/fetcher-infrastructure.md`, Startup
    Validation)

2. **Container timezone**: set `TZ=UTC` in the container environment (or
   leave unset — most base images default to UTC). This ensures that
   system-level time functions (`datetime.now()`, file timestamps, log
   entries) are consistent with the Celery scheduler

The Celery import-time validation applies only to Celery-based roles. The IBS
RabbitMQ consumer does not import the Celery application; its UTC requirement
is enforced by the process/container environment and its own UTC datetime
handling.

**Why this matters**: all fetcher cron schedules are expressed in UTC.
Some external data sources publish at specific UTC times (e.g., EPSS at
13:31 UTC daily). A timezone misconfiguration causes fetchers to run at
incorrect wall-clock times, potentially before upstream data is
available.

#### Locale for git worker containers

Containers running the git worker (git-based CVE fetchers) SHOULD set
`LC_ALL=C` in their environment as a secondary defense. The primary
guarantee is code-level: `git_operations.py` injects `LC_ALL=C`,
`GIT_TERMINAL_PROMPT=0`, and `TZ=UTC` into every git subprocess call
(see `docs/features/platform/git-fetcher-infrastructure.md`, Module
Invariants — Rule 3). The container-level setting serves as
defense-in-depth in case a future code path invokes git outside the
centralized module.

Recommended container environment for git workers:

```
TZ=UTC
LC_ALL=C
GIT_TERMINAL_PROMPT=0
```

### Python Interpreter Limits

All Sentinel runtime processes (see [Container Images](#container-images))
MUST run with CPython's default integer-string conversion limit
(`sys.int_info.default_max_str_digits`, 4300 digits). A deployment MUST NOT
override it with `PYTHONINTMAXSTRDIGITS` or `-X int_max_str_digits`; the
image sets neither. An external JSON integer longer than the limit is
invalid JSON (`docs/conventions.md`, External JSON Decoding), and the same
limit bounds every other conversion of an external decimal string and its
quadratic cost.

No stack-size setting is required: the deepest JSON nesting the parser
accepts depends on the process and thread stack size and is not part of any
contract.

### Clock Synchronization

All application instances in a multi-instance deployment must have their
system clocks synchronized via NTP (or an equivalent time
synchronization protocol); a single-instance deployment needs the same
synchronization for IBS API request signatures. Sentinel relies on
timestamps for several security and correctness mechanisms:

- SSO state parameter validation (10-minute TTL window)
- JWT `exp` and `iat` claim verification
- Session expiration enforcement
- Cache TTL calculations (discovery document, JWKS)
- IBS API request signatures, which IBS may reject when their signed
  `created` timestamp differs from its own clock
- IBS consumer heartbeat freshness: `GET /api/v1/ibs-consumer/status`
  compares the timestamps written by the consumer process with the API
  process's clock and reports `unreachable` for a heartbeat dated in the
  future or more than 60 seconds old
- Expiry of scheduled fetcher runs: Beat fixes the expiry instant of a
  scheduled `run_fetcher` message with its clock, and the worker compares it
  with its own; a 60-second margin absorbs a smaller offset
  (`docs/features/platform/fetcher-infrastructure.md`, Scheduled Run Expiry)

Clock skew between instances can shorten or lengthen time-based windows
unpredictably. For example, if the instance generating an SSO state has
a clock 2 minutes ahead of the instance processing the callback, the
effective validity window shrinks from 10 minutes to 8 minutes. While
modern NTP-synced servers typically maintain sub-second accuracy (making
this negligible in practice), operators must ensure NTP is configured
and running on all hosts.

### Sentinel Host

Staging and production each serve Sentinel to browsers from one host,
`sentinel-staging.suse.de` and `sentinel.suse.de` respectively, which serves
both the API and the web UI. The UI is not a process role of this image: the
separate `sentinel-aura` repository releases it as its own OCI image
(`docs/architecture.md`, System Boundary). Served from the API's origin, the
UI receives the session cookie and passes Cross-Origin Request Protection
without a `CORS_ORIGINS` entry (`docs/features/identity/authentication.md`,
Session cookie and Cross-Origin Request Protection).

The reverse proxy or ingress of the host meets these requirements:

- **Routing.** A request whose path is `/api` or starts with `/api/` goes to
  the API server; every other path, `/auth/callback` included (see
  [IdP Client Registration](#idp-client-registration-idsusecom)), goes to the
  UI image. The prefix is matched by whole path segment, so `/apidocs` goes to
  the UI. The request path reaches either component unchanged: the API serves
  its paths under `/api/` itself (`docs/api-spec.md`, Base URL), so no prefix
  is removed or added.
- **Probes.** `/health` and `/ready` are not routed to the API. On the host
  they belong to the UI, so a response there proves nothing about the API:
  the orchestrator probes the API container directly (see
  [Health Checks](#health-checks)), and an availability check through the
  host requests a path under `/api/`, such as `GET /api/openapi.json`.
- **HTTPS only.** A plain HTTP request is answered only with a redirect to
  the same URL over HTTPS. The browser accepts the session cookie only from a
  secure origin.
- **`Strict-Transport-Security`.** The component that terminates TLS for the
  host sets it on every HTTPS response of the host, the API's and the UI's
  alike, with a `max-age` of at least one year (`31536000`). Neither image
  sets it, because it applies to the whole host and only over HTTPS. It omits
  `preload`: the HSTS preload list covers whole registrable domains, such as
  `suse.de`, not a single host.
- **Response headers.** The proxy neither removes nor changes the headers
  that the API and the UI image set on their responses.

Requests reach the API with the `Host`, `Origin`, and `Sec-Fetch-Site`
headers unchanged, and no component of the host logs the `Cookie` header
(`docs/features/identity/authentication.md`, Cross-Origin Request Protection
and Session cookie); the
[Pre-Production Checklist](#pre-production-checklist) verifies both.

**Request rate limiting.** A proxy in front of the API, this reverse proxy or
a dedicated one, limits the rate of requests on every path under `/api/`, the
Public endpoints included. Sentinel limits none itself
(`docs/architecture.md`, Request rate limiting at the proxy). The proxy tells
clients apart by the credential that a request presents, not by the client's
address, which a platform in front of the proxy may hide, so that one client
that sends too many requests, such as a faulty script, does not limit the
others. It applies three limits:

- **Shared.** A request to a Public endpoint under `/api/`
  (`docs/api-spec.md`, Public Endpoints; their paths are in the Public rows
  of `docs/features/identity/rbac.md`, Endpoint Permission Map) counts toward
  one shared limit, whatever credential it presents: these endpoints ignore
  credentials, so a client that changed its credential on each attempt, for
  example of local login, would otherwise escape any limit but the overall
  one. The proxy matches these paths as the API routes them, after decoding
  percent-encoded octets, and forwards the path unchanged. Where the proxy
  receives the client's own address, as the source address of the connection
  or as a forwarded address that a hop it trusts sets, this limit may apply
  per client address instead. A release that adds a Public endpoint extends
  this limit to it before that release is deployed.
- **Per credential.** Any other request that presents a credential counts
  toward a limit of that credential. The credential is the one that Sentinel
  selects (`docs/features/identity/authentication.md`, Shared Credential
  Resolution and Session cookie): the value of the first `Authorization`
  header field, without the spaces and tabs around it, when that field has
  the `Bearer` scheme in any letter case and the value is not empty;
  otherwise the value of the session cookie `__Host-sentinel_session`. The limit is keyed on that value
  alone, so a client cannot obtain another limit by changing the letter case
  of the scheme, or another header or cookie.
- **Overall.** Every request that no other limit rejected, a request that
  presents no credential included, counts toward one ceiling. It bounds a
  client that presents a different credential on each request: the proxy
  cannot tell a valid credential from an invented one, and each new value
  starts a limit of its own. Requests that another limit rejected do not
  count, so a client beyond its own limit does not consume the ceiling of the
  others.

The shared and per-credential limits stay above the rate that normal use
reaches, such as the UI loading a screen or a script at its usual pace, and
below the overall ceiling, which stays far above normal use. The proxy
rejects a request beyond a limit with `429 Too Many Requests` before it
reaches the API (`docs/api-spec.md`, Rate Limiting). It logs no credential and
no value derived from one, and a counter that it keeps outside its own memory,
such as in a shared store, is keyed on a cryptographic hash of the
credential, never on the credential itself.

Two risks are accepted. A client that presents no credential, or that varies
the credential it presents, invented or its own, or the way it writes it, on
each request, is stopped only by the overall limit, which then rejects the
requests of every other client too. Where the shared limit is not per client
address, one client that sends many requests to the Public endpoints, such as
repeated login attempts, prevents the logins of every other client while it
lasts; sessions and API keys already issued keep working, because their
requests count toward other limits. The limits are part of the environment
configuration, which is maintained outside this repository.

**Request body size.** A proxy in front of the API, this reverse proxy or a
dedicated one, rejects every request under `/api/` whose body is larger than
256 KiB (262,144 bytes), the Public endpoints included, and forwards a body of
at most 256 KiB unchanged. The limit applies however the client frames the
body: a request that declares a larger `Content-Length` is rejected before its
body is read, and a body without a declared length, such as a chunked HTTP/1.1
body or an HTTP/2 body, is rejected as soon as the bytes read exceed the
limit. Sentinel limits no request body itself (`docs/api-spec.md`, Request
Body Size). The API reads and decodes a JSON body before authentication
(`docs/api-spec.md`, JSON Request Body Decoding), and the decoded document
takes many times the size of the body in memory, so the proxy bounds what one
request, an unauthenticated one included, can take in an API worker, and
rejects it before it reaches the API. The request bodies of the API's
operations are far smaller: the largest, that of a Ticket reference
(`docs/features/tickets/ticket-references.md`, Add Reference), stays below
64 KiB even with every character written as a JSON escape. A release in which
an operation accepts a body larger than this limit raises the requirement,
and the proxy's limit is raised before that release is deployed. The limit is
part of the environment configuration, which is maintained outside this
repository.

**Versions.** The `sentinel-aura` repository declares the Sentinel versions
that each UI release supports, within the range of
[Consumer Compatibility](#consumer-compatibility). The UI release deployed on
a host is one that supports the Sentinel version deployed there. A UI release
built against a later Sentinel version than the deployed one is deployed
after Sentinel is upgraded to a version that it supports. An upgrade of
Sentinel to a version that the deployed UI release does not support moves the
UI to a release that supports the new version, in the same deployment.

### Kubernetes Workloads

Staging and production run on Kubernetes. This section maps the process roles
of [Container Images](#container-images) to Kubernetes workloads and states
what Sentinel requires from them; the environment configuration that
implements it is maintained outside this repository. Another orchestrator
meets the same requirements through its own mechanisms (`docs/architecture.md`,
Deployment-agnostic packaging).

| Role | Workload | Replicas | Update strategy | Further requirements |
|------|----------|----------|-----------------|----------------------|
| API server | Deployment | 1 or more | Rolling update | Liveness probe `/health`, readiness probe `/ready`, `timeoutSeconds` of at least 5 (see [Health Checks](#health-checks)) |
| Celery worker | Deployment | 1 or more | Rolling update | Explicit `--concurrency` (see Worker concurrency below); no probe (see Worker recovery and probes below) |
| Git worker | Deployment | Exactly 1 | `Recreate` | ReadWriteOnce volume at `GIT_CLONE_BASE_DIR` with `fsGroup: 1000` (see [Git Worker Volume](#git-worker-volume)); `--concurrency=1` with the CPU and memory of [Git Worker Resources](#git-worker-resources); no probe (see Worker recovery and probes below) |
| Celery Beat | Deployment | Exactly 1; 0 until the initialization steps of a first deployment are complete ([First Deployment Without Beat](#first-deployment-without-beat)) | Any | A replacement waits for the redbeat distributed lock until the previous instance stops (`docs/features/platform/fetcher-infrastructure.md`, Lock Acquisition) |
| IBS RabbitMQ consumer | Deployment | Exactly 1 | `Recreate` | `terminationGracePeriodSeconds` of at least 60 (see [Singleton Processes](#singleton-processes)). Not deployed when `IBS_RABBITMQ_ENABLED=false`, because a Deployment restarts a successful exit |
| Alembic migration | Job | — | — | Completes before any runtime workload starts (see [Database Migrations](#database-migrations)) |

The Git worker needs `Recreate` because a rolling update starts the
replacement pod before the old one stops: a ReadWriteOnce volume attached to
the old pod's node cannot attach to a replacement scheduled on another node,
so the rollout stalls.

**Grace periods.** Apart from the IBS RabbitMQ consumer, no role requires a
specific grace period. On `SIGTERM`, a Celery worker lets its current task
finish. A worker killed before its fetcher run finishes leaves that run
`running`, and stale run detection finalizes it as `failure` only once the
run's hard time limit plus 60 seconds has elapsed since the run started;
until then that fetcher does not run again
(`docs/features/platform/fetcher-infrastructure.md`, Stale Run Detection). A
killed worker also ends an all-CVE CVSS recalculation in progress, which then
needs an explicit rerun (see
[CVSS Recalculation Recovery](#cvss-recalculation-recovery)). Before scaling
the workers to zero, wait until no fetcher run is `running`
(`GET /api/v1/fetchers`), or accept the delay.

**API server restarts.** On `SIGTERM`, uvicorn stops accepting connections at
once and then finishes the requests in progress. Kubernetes removes the
stopping pod from its Service at the same time, not before, so during a
rolling update a proxy in front of the API can still open a connection to that
pod, which refuses it, and answer `502` to its client. A deployment with a
proxy or load balancer in front of the API should therefore set the
environment variable `UVICORN_TIMEOUT_LAME_DUCK` of the API server to `5`. For
that many seconds after `SIGTERM`, uvicorn still accepts connections and
serves requests, and closes each HTTP/1.1 connection after its next response,
so that the proxy opens a new one, to another pod once the removal is
complete; the usual shutdown follows. Connections were refused for up to 0.3
seconds after `SIGTERM` in a measurement on a small cluster; 5 seconds leave a
margin for a slower removal. The image does not set the variable, so that a
stop without a proxy, such as that of the image smoke stack, stays immediate.

The API server's stop grace period must cover these seconds plus the longest
request in progress, which uvicorn waits for without a limit of its own;
Kubernetes' default of 30 seconds leaves 25 seconds for it. The setting does
not cover the eviction of the only replica, because no other pod is ready to
take its requests: an eviction without failed requests needs at least two
replicas.

**Worker concurrency.** When `--concurrency` is omitted, Celery's prefork pool
starts one child process per CPU reported by `os.cpu_count()`. In a container
that is the node's CPU count, not the container's CPU limit, so a worker on a
large node starts more children than its CPU and memory limits support. Both
worker roles MUST pass `--concurrency` explicitly, sized to their resource
limits. For the Git worker, [Git Worker Resources](#git-worker-resources)
states the limits for `--concurrency=1`.

**Worker recovery and probes.** Both worker roles MUST resume consuming once
the broker is reachable again after a restart or an outage, without a process
restart: the worker reconnects with its own retries and executes the tasks
published after the reconnection. Celery's Redis transport, kombu, provides
this when the broker closes its connections; releases before 5.7.0 could
leave a worker connected but idle after a reconnection (celery/celery#8030,
celery/kombu#2629). When a network path fails without closing the
connections, the Celery application's fixed TCP options close them within
about 20 seconds, and the worker then reconnects in the same way
(`docs/features/platform/fetcher-infrastructure.md`, Celery Integration,
Broker connection loss). The local process system suite verifies both cases
with a real worker and a real broker
(`docs/features/platform/testing-strategy.md`, Broker Restart Recovery and
Broker Connection Loss Recovery).
The scheduled runs that Beat published while no worker consumed expire,
except the most recent of each fetcher (see
[Redis Durability, Memory, and Persistence](#redis-durability-memory-and-persistence),
Task queue loss is acceptable).

The worker roles have no probe: the orchestrator restarts a worker only when
it exits. `celery inspect ping`, Celery's check of one worker, is not a
reliable signal of a worker that is connected but does not consume: such a
worker answered it in some reported cases and not in others
(celery/celery#8030, celery/kombu#2629). As an exec probe, it would also
start a Python interpreter that imports the application inside the worker's
memory limit at every period, and it would restart every worker during a
broker outage, which leaves the interrupted runs `running` until stale run
detection (see Grace periods above). A probe task sent through the queue
would report a worker whose pool and prefetch are full as dead. A worker that
stops consuming is detected by
[Monitoring Scheduler Liveness](#monitoring-scheduler-liveness-recommended)
and diagnosed as in [Celery Tasks Not Running](#celery-tasks-not-running).

**Security context.** Every role runs as the image's numeric non-root user
(see [Container Build Conventions](#container-build-conventions)) and needs no
capability, privilege escalation, or privileged port; the API listens on port
8000. Run every workload with the settings of the Pod Security `restricted`
profile: `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`,
`allowPrivilegeEscalation: false`, and `capabilities.drop: [ALL]`. The debug
container of [Slow or Hung Process](#slow-or-hung-process) is not a workload:
an operator starts it for one diagnostic session, and no manifest declares it.

**Routing.** An Ingress or a Gateway API HTTPRoute implements the routing of
the [Sentinel Host](#sentinel-host) with two path-prefix rules: `/api` to the
API server's Service and `/` to the UI's Service. Both kinds of rule match a
prefix by whole path segment and prefer the longest matching prefix, so every
path under `/api` reaches the API. The liveness and readiness probes address
the API pods, not the host.

**Upgrades.** The stop-the-world deployment model of
[Migration Failure Recovery](#migration-failure-recovery) applies: scale every
runtime workload to zero, take the pre-deployment database backup, run the
migration Job with the new image, then start the runtime workloads with the
same image. Reference the image by the digest verified as described in
[Consumer discovery and verification](#consumer-discovery-and-verification).

---

## Operations

### Database Migrations

Migrations are managed by Alembic and must be run explicitly:

```bash
# Apply all pending migrations
alembic upgrade head

# Check current migration state
alembic current

# Create a new migration
alembic revision --autogenerate -m "description"
```

**Rules**:
- Never run migrations automatically on API container startup
- Always run migrations as a separate step before deploying new code
- In Kubernetes: use a Job that runs before the Deployment rollout
- In a container runtime: run as a one-shot container before starting services

#### Migration Failure Recovery

**Recovery strategy: fix-forward.** Sentinel does not support `alembic
downgrade` in production. When a migration fails, the operator corrects
the root cause (network issue, disk space, code bug) and re-runs
`alembic upgrade head`. Each migration's `downgrade()` exists for
development only: it is verified by the revision's migration test
(`docs/features/platform/testing-strategy.md`, Migration Tests) and is
never a production recovery path.

**PostgreSQL transactional DDL.** PostgreSQL executes DDL statements
(`CREATE TABLE`, `ALTER TABLE`, `DROP COLUMN`, etc.) inside
transactions. If a migration fails for any reason, the transaction is
rolled back automatically — the schema returns to its pre-migration
state. This eliminates the most dangerous failure mode (partially
applied schema changes) that affects other databases.

**Diagnostics.** After a migration failure, run `alembic current` to
determine the database state. If it reports the pre-migration revision,
the transactional rollback succeeded and the schema is intact. If it
reports an unexpected state, compare the `alembic_version` table
contents against the actual schema objects to assess the situation
before re-running.

**Deployment model: stop-the-world.** All application processes (API
server, Celery workers, Celery Beat, IBS consumer) must be stopped
before running migrations, then restarted with the new code version.
There is no requirement for backward compatibility between the schema
of version N and the application code of version N-1. This simplifies
migration authoring — schema changes do not need to be split across
multiple releases to maintain compatibility with running code.

#### Post-Deployment Recovery

When a deployment succeeds (migrations applied, new code running) but a
critical application bug is discovered afterward, the recovery strategy
is also fix-forward:

1. **Immediate mitigation**: stop all application processes
   (stop-the-world) to prevent the bug from causing further damage.
   The system is unavailable during this window
2. **Prepare a hotfix**: create a patch release that fixes the bug.
   This is a new forward version, not a rollback to a previous one
3. **Deploy the hotfix**: run any pending migrations (if any) and
   restart services with the hotfix version

**Do not deploy a previous container image.** Because the database
schema is not required to be backward-compatible with older code
versions, deploying an older image against the current schema may cause
query failures, data corruption, or silent data loss. The only safe
recovery direction is forward.

**Pre-deployment database backup.** Before every production deployment,
take a database backup (e.g., `pg_dump`) so that in the extreme case
where a bug has already corrupted data, the database can be restored to
a consistent pre-deployment state. The backup is a safety net, not the
primary recovery mechanism — fix-forward remains the standard path.

### CLI Operational Access

The `sentinel` console script is available on `PATH` inside every
container image, because all process roles share the same Docker image
(see [Container Images](#container-images)). See `docs/cli-reference.md`
for the full command catalog.

**Execution model.** In staging and production, CLI commands are
executed **exclusively via container shell access** — there is no
supported host-level execution path in these environments. (Running the
CLI directly on the host via `uv run python -m app.cli ...` is a
local-development-only pattern — see [Local Development](#local-development)
above. It relies on a local `uv`-managed virtual environment that does
not exist in staging/production containers.)

**Environment dependencies.** Run CLI commands in an environment where
both PostgreSQL and Redis are reachable — the same dependencies already
required by the API and worker processes. Most commands only need
PostgreSQL. `sentinel manage-user set-password` also clears login lockout
state stored in Redis, and `sentinel manage-user deactivate` purges
session-liveness cache entries; Redis connectivity is therefore required for
those effects to be immediate. `sentinel manage-user unlock` requires Redis to
do its work: when it cannot delete the lockout counter, it fails with exit
code 2 (`docs/features/identity/user-management.md`, `sentinel manage-user
unlock`). This is operational guidance about environment provisioning, not a
new runtime hard dependency. Feature-specific fallback behavior remains
defined in `docs/features/identity/local-authentication.md` and
`docs/features/identity/authentication.md`; the Redis behavior of the three
commands named above is defined in `docs/features/identity/user-service.md`.

**Container runtime pattern.** The Docker example below generalizes
the one-off container approach already used for Alembic migrations
(see [Database Migrations](#database-migrations)):

```bash
# Recommended: one-off container
docker run --rm -it --env-file .env sentinel:latest \
  sentinel <group> <command> ...

# Alternative: exec into an already-running container
docker exec -it <container> sentinel <group> <command> ...
```

Interactive commands (`manage-user create`, `manage-user set-password`,
and `manage-user deactivate`) require a TTY — the `-it` flags shown
above are mandatory for these commands. The password commands prompt for
hidden password input; `manage-user deactivate` prompts for
destructive-operation confirmation.

Consumers deploying the OCI image through another compatible runtime may adapt
these runtime-shell commands to their chosen environment. Sentinel does not
require a runtime-specific image variant.

**Kubernetes pattern.** Staging and production run on Kubernetes (see
[Kubernetes Workloads](#kubernetes-workloads)):

```bash
# Ad hoc: exec into a running pod
kubectl exec -it <pod> -- sentinel <group> <command> ...

# Recommended for one-off operations: a dedicated Job/pod built from
# the same image, analogous to the Alembic migration Job
```

### Health Checks

The API exposes lightweight liveness and readiness checks so
orchestrators can distinguish between a running process and a service
ready to handle traffic. See
`docs/features/platform/health-endpoints.md` for the authoritative
endpoint specification (response schemas, failure semantics, design
decisions).

| Endpoint | Purpose | Checks |
|----------|---------|--------|
| `GET /health` | Liveness | API process running |
| `GET /ready` | Readiness | PostgreSQL + Redis reachable |

Configure your orchestrator to use these endpoints:

- **Docker**: `healthcheck` directive in compose file or Dockerfile
- **Kubernetes**: `livenessProbe` → `/health`, `readinessProbe` → `/ready`

Probes reach the API process directly, never through the Sentinel host,
where these paths belong to the UI (see [Sentinel Host](#sentinel-host)).

The orchestrator MUST set `timeoutSeconds` (Kubernetes) or `timeout`
(Docker) to at least 5 seconds to accommodate the internal check
timeouts (2s per dependency, checks concurrent; 5s provides margin for network overhead).

These are generic API-process probes; their PostgreSQL-plus-Redis readiness
semantics are unchanged by the standalone consumer's dependency model. Monitor
the IBS consumer through process supervision and
`GET /api/v1/ibs-consumer/status`, which requires authentication like every
application read (see Monitoring Scheduler Liveness for the monitoring
credential). That endpoint reports `disabled` when the consumer is configured
off and `unreachable` when Redis cannot provide a valid fresh heartbeat; both
are HTTP 200 operational observations.

The Celery worker and the Git worker have no probe (see
[Kubernetes Workloads](#kubernetes-workloads), Worker recovery and probes).

### First Deployment Without Beat

On the first deployment of an environment, Celery Beat starts only after the
initialization steps below (Product Catalog, Package Name, and CNA Auto-Ignore
Initialization). Without Beat no fetcher runs on its schedule, so ingestion
creates no Ticket before the Product catalog is ready and the curated CNAs are
under the auto-ignore policy, however long the steps take. Every step
triggers its fetchers manually, which needs no Beat: the API server and the
workers create the fetcher configurations at their start, and a manual
trigger publishes its run directly
(`docs/features/platform/fetcher-operations.md`, `trigger_fetcher`). The
periodic tasks besides the fetchers
(`docs/features/platform/fetcher-infrastructure.md`, Non-Fetcher Periodic
Tasks, Current Inventory) run once Beat starts.

A later deployment, which finds the environment initialized, starts Beat with
the other processes.

### Product Catalog Initialization

Automatic package resolution requires a ready Product catalog, which the first
complete snapshot that a `sync_smelt_products` run publishes establishes
(`docs/features/packages/product-catalog.md`, Catalog Readiness and
Freshness). Readiness, once reached, is never lost, so this step applies only
to the first deployment of an environment.

Immediately after the first deployment, as a user with the `manage_fetchers`
capability:

1. Trigger `sync_smelt_products`:
   `POST /api/v1/fetchers/sync_smelt_products/trigger` returns the `run_id`
   of the queued run.
2. Poll `GET /api/v1/fetchers/sync_smelt_products/runs/{run_id}` until
   `status` is no longer `queued` or `running`. A run with
   `status = success` has published the catalog. After any other outcome,
   read the run's `error_message` and `error_detail`, resolve the cause, and
   repeat from step 1.
3. Only then trigger other fetchers manually, create Tickets, or associate or
   refetch CVEs.

Until Beat starts (see
[First Deployment Without Beat](#first-deployment-without-beat)), no
fetcher runs on its schedule. The discovery fetchers `sync_nvd_cves`,
`sync_ghsa_advisories`, `sync_mitre_cves`, and `sync_kernel_cves` also only
record their cursor on their first successful run, so they ingest no CVE
before their second successful run. The first run of `sync_mitre_cves` also
creates the CNA rows (see
[CNA Auto-Ignore Initialization](#cna-auto-ignore-initialization)).

If the step fails or is skipped, Sentinel keeps operating, and the catalog
becomes ready with the first `sync_smelt_products` run that publishes a
snapshot, scheduled (by default daily at 01:00 UTC) or triggered again. Until
then, a manual package addition fails with `503 PRODUCT_CATALOG_NOT_READY`,
and the packages that CVE ingestion resolves for a Ticket are not added. They
are not added when the catalog becomes ready either; recover them with the
operator recovery in `docs/features/packages/package-service.md` (Post-ingest
CVE package resolution, Idempotency, delivery, and recovery), which requires
the `triage_ticket` capability.

### Package Name Initialization

The search of maintained packages, `GET /api/v1/maintained-packages`, returns
names only after the first `sync_smelt_packages` run publishes a snapshot
(`docs/features/packages/maintained-package-names.md`). This step is
recommended, not required: until that run, the search returns an empty list
and Add Package to Ticket still accepts an exact package name, so nothing is
lost. A published snapshot is never removed by a failed run, so the step
applies only while no `sync_smelt_packages` run has succeeded in an
environment: after its first deployment, or after the first deployment of a
release that introduces the fetcher into an environment that already runs.

After Product Catalog Initialization, as a user with the `manage_fetchers`
capability:

1. Trigger `sync_smelt_packages`:
   `POST /api/v1/fetchers/sync_smelt_packages/trigger` returns the `run_id`
   of the queued run.
2. Poll `GET /api/v1/fetchers/sync_smelt_packages/runs/{run_id}` until
   `status` is no longer `queued` or `running`; a complete sweep took about
   32 minutes when measured. A run with `status = success` has published the names. After
   any other outcome, read the run's `error_message` and `error_detail`,
   resolve the cause, and repeat from step 1. A run that reaches the soft time
   limit needs a larger `run_timeout` in the fetcher's configuration.

If the step is skipped or fails, the first `sync_smelt_packages` run that
publishes a snapshot, scheduled (by default daily at 00:00 UTC) or triggered
again, makes the names available.

### CNA Auto-Ignore Initialization

The auto-ignore policy ignores the new Tickets of the CNAs that an
administrator places under it, and changes no existing Ticket
(`docs/features/tickets/cna.md`, Auto-Ignore Policy). A CNA can be placed
under it once its row exists, and the first successful run of
`sync_mitre_cves` creates the row of every CNA that owns a record of
`cvelistV5` (`cna.md`, Initial Population). This step places the curated
CNAs under the policy before ingestion creates their first Tickets. It
applies only to the first deployment of an environment and is recommended,
not required: a CNA can be placed under the policy at any time, but its
Tickets created before then stay `New`.

After Product Catalog Initialization, and before Celery Beat starts (see
[First Deployment Without Beat](#first-deployment-without-beat)):

1. As a user with the `manage_fetchers` capability, unless a
   `sync_mitre_cves` run has already succeeded
   (`GET /api/v1/fetchers/sync_mitre_cves/runs`), trigger one:
   `POST /api/v1/fetchers/sync_mitre_cves/trigger` returns the `run_id` of
   the queued run. If it returns `409 FETCHER_ALREADY_RUNNING`, a run is
   already in progress: take its `id` from the run list instead.
2. Poll `GET /api/v1/fetchers/sync_mitre_cves/runs/{run_id}` until `status`
   is no longer `queued` or `running`; the run clones `cvelistV5`, which
   takes 20 to 30 minutes at 2 CPUs and about 16 at 4 (see
   [Git Worker Resources](#git-worker-resources)).
   After `success`, `GET /api/v1/cnas` lists the CNAs. After any other
   outcome, read the run's `error_message` and `error_detail`, resolve the
   cause, and repeat from step 1: the next run creates the rows.
3. Optionally, trigger `sync_mitre_cnas` in the same way, so that the CNAs
   show their organization names, types, and scopes; otherwise its daily
   run adds them.
4. As a user with the `manage_settings` capability, place each curated CNA
   under the policy: find its `org_id` with
   `GET /api/v1/cnas?search=<short name>`, then send
   `PATCH /api/v1/admin/cnas/{org_id}` with `{"auto_ignore": true}`. Choose
   a CNA by its `short_name`, which comes from its CVE Records.

Because Beat starts only after this step, no fetcher creates a Ticket while
it is in progress, and it has no deadline. Do not trigger `sync_nvd_cves`,
`sync_ghsa_advisories`, `sync_kernel_cves`, or a second `sync_mitre_cves` run
manually before step 4 is complete: after their first successful run, their
next run creates Tickets. The policy applies to the Tickets that ingestion
creates after a CNA is placed under it (`cna.md`, When the Policy Applies).

### Redis Durability, Memory, and Persistence

Sentinel uses Redis in two roles, addressed by two configuration URLs
(see `docs/configuration.md`):

- **Application cache/coordination** (`REDIS_URL`, db 0): session
  liveness cache, login lockout counters, on-demand fetch deduplication
  markers and pending overlays, the CVSS recalculation admission and
  ownership lease, the IBS consumer's best-effort
  operational heartbeat, and the cached Bugzilla needinfo count with its
  read lock (`docs/features/integrations/bugzilla-needinfo-count.md`, Redis
  Keys).
- **Celery broker + scheduler** (`CELERY_BROKER_URL`, db 1): task queue
  and `celery-redbeat` schedule entries (including the distributed lock
  used as recovery sentinel).

#### Persistence is Disabled by Design

Redis persistence (RDB and AOF) MUST be disabled in all environments:

```
save ""
appendonly no
```

**Rationale**:

1. **No durable data lives solely in Redis.** PostgreSQL is the source
   of truth for all persistent state (sessions, schedules, task
   outcomes, mutation serialization). Every Redis key is either
   TTL-bounded and self-healing, or fully reconstructible at Beat
   startup — from PostgreSQL (fetcher schedules, via Sentinel's startup
   reconciliation) or from code (non-fetcher static entries, via
   redbeat's native `setup_schedule()`). See
   `docs/features/platform/fetcher-infrastructure.md` ("Non-Fetcher
   Periodic Tasks") for the coexistence mechanism.

2. **The Beat lock sentinel provides automatic recovery.** When Redis
   loses data (restart or flush), Beat detects the missing lock within
   ≤60 seconds, terminates, and the orchestrator restarts it. The
   startup process rebuilds the full schedule — fetcher entries from
   PostgreSQL (reconciliation) and non-fetcher static entries from code
   (`setup_schedule()`). No manual intervention is required. See
   `docs/features/platform/fetcher-infrastructure.md` (Runtime: Redis
   Data Loss) for the mechanism.

3. **Persistence would undermine the lock sentinel.** If RDB restored
   the `redbeat::lock` key after a Redis restart (the snapshot is recent
   enough that the lock has not expired — the lock TTL is 300s, typically
   still valid within a restart window), Beat's `lock.extend()` would
   succeed, the sentinel would NOT fire, and Beat would continue running
   with the schedule from the snapshot — bypassing the clean crash →
   reconciliation recovery path. Expired keys are correctly discarded at
   RDB reload, so this concerns non-expired keys specifically. Volatile
   Redis guarantees the lock is always absent after data loss, ensuring
   the sentinel always fires.

4. **Task queue loss is acceptable.** Queued tasks that are lost during
   a Redis restart are recovered by the next periodic fetcher execution on that
   source's schedule (see the Fetcher Registry in `docs/data-sources.md`).
   On-demand fetches can be re-triggered via the API. The `FetcherRun` table in
   PostgreSQL tracks outcomes — no Celery result backend is used. Conversely, a
   queued scheduled fetcher run expires unexecuted shortly before Beat publishes
   the next occurrence (after the shortest interval of its schedule, less a
   margin), so a backlog accumulated while no worker consumed runs each fetcher
   at most once, with the exceptions that
   `docs/features/platform/fetcher-infrastructure.md` (Scheduled Run Expiry)
   lists.

The IBS consumer heartbeat is not a task result, delivery checkpoint, or domain
state. The consumer writes the complete `sentinel:ibs_consumer_status` JSON
value atomically through `REDIS_URL` every 30 seconds and on status changes,
with a 60-second TTL. Redis loss or write rejection makes consumer liveness
temporarily unobservable but does not pause event processing. PostgreSQL and
the owning periodic fetchers remain the recovery authorities.

#### CVSS Recalculation Coordination and Redis Loss

The all-CVE recalculation uses `REDIS_URL` for one admission and ownership
lease, `cvss_recalc_active`. The lease is not an authoritative lock and is not
proof that the run is alive or complete:

- the complete-run coordination contract is defined in
  `docs/features/platform/default-cvss-version-operations.md`
  (Complete-Run Coordination);
- the lease is a TTL-bounded key. Redis restart, flush, eviction, or expiry
  removes it, but removal never authorizes overlapping mutation: the task also
  holds a non-persistent PostgreSQL session-level advisory execution fence for
  its complete mutating workflow, and only the exact lease owner may adopt the
  run;
- Redis persistence remains disabled by design (Persistence is Disabled by
  Design above). Reconstructing the lease is unnecessary and unsupported; a
  missing lease is not treated as completion; and
- `noeviction` remains the only conforming memory policy. The lease is tiny and
  is not a reason to change memory configuration.

A worker that is alive but wedged can retain the PostgreSQL fence
indefinitely. This deliberately favors safety over availability: until the
fence is released or its connection closes, no new admission succeeds. The
operator procedure below terminates that worker before retrying.

#### Memory Configuration

Redis MUST be configured with explicit memory limits and the
`noeviction` policy to prevent silent data loss through eviction:

| Setting | Value | Purpose |
|---------|-------|---------|
| `maxmemory` | `768mb` | Internal memory ceiling (~75% of container limit). When reached, Redis refuses new writes rather than evicting existing keys |
| `maxmemory-policy` | `noeviction` | Write commands return OOM error; read commands continue. Preserves all existing data (queued tasks, schedule entries, locks) |

**Container resource limits** (Kubernetes QoS Guaranteed):

| Resource | Value | Purpose |
|----------|-------|---------|
| `requests.memory` | `1Gi` | Minimum guaranteed memory (scheduler placement) |
| `limits.memory` | `1Gi` | Maximum allowed memory (kernel OOM-kill threshold) |

Setting `requests == limits` achieves QoS class "Guaranteed": the pod
is never evicted under node memory pressure. This is appropriate for
Redis as a broker/coordination service.

**Why `maxmemory` must be lower than `limits.memory`**: the container
memory limit is enforced by the kernel — exceeding it causes immediate
process termination (OOM-kill). The Redis `maxmemory` setting is an
*internal* threshold that triggers the `noeviction` policy *before* the
kernel intervenes. The ~25% gap (768 MB vs 1024 MB) provides headroom
for Redis process overhead: allocator fragmentation, client connection
buffers, internal data structures, and Lua script execution memory.

**Behavior when `noeviction` triggers**: Redis returns
`OOM command not allowed when used memory > 'maxmemory'` on write
commands. Read commands continue normally. Application code handles this
as a `RedisError` according to the behavior specified by each owning feature
(see `docs/conventions.md`, Redis Error Handling). For the Celery broker, OOM
indicates a capacity issue — operators should investigate queue backlog growth
(e.g., workers not consuming tasks).

**If the orchestrator imposes a memory limit lower than `maxmemory`**:
the kernel OOM-kills Redis *before* the `noeviction` policy activates.
The `maxmemory` becomes ineffective. Always ensure: `maxmemory` <
container `limits.memory`.

**Memory sizing rationale**: Sentinel's Redis footprint is small.
Application keys (db 0) total < 10 MB even with thousands of active
sessions. Redbeat entries are negligible (~1 KB × ~12 fetchers). The
primary variable is the Celery task queue backlog (db 1): under normal
operation nearly empty (workers consume in real-time); under stress
(first-run with thousands of CVEs, or workers down) may grow to
~100-150 MB. The 768 MB `maxmemory` provides >5× headroom over
realistic peak usage.

#### Monitoring Scheduler Liveness (Recommended)

The lock sentinel mechanism ensures automatic recovery in all standard
failure modes. As defense-in-depth for edge cases (lock accidentally
disabled, Redis manipulated selectively), operators SHOULD configure
external monitoring on scheduler activity.

**Recommended signal** (cause-agnostic — detects any cause of stalled
ingestion):

> Alert when at least one fetcher with `enabled = true` has a
> `last_run.finished_at` older than 2× its configured schedule interval,
> has never run (`last_run = null`), or has `last_run.stale = true`.

This signal is derivable from `GET /api/v1/fetchers` without any code
changes to Sentinel. The endpoint requires authentication, so the monitoring
system authenticates with an API key
(`docs/features/identity/api-key-management.md`). The key of a role-less
account, the read-only profile (`docs/features/identity/rbac.md`, Access
Levels), suffices and grants no capability. The signal detects
not only empty schedules but also dead workers, workers that are connected but
do not consume, database unavailability, or any other cause of stalled
processing. Runs still in progress (`status` is
`queued` or `running`) have `last_run.finished_at = null` and are covered by
the `last_run.stale` condition once the respective threshold is reached —
600 seconds for a `queued` run awaiting worker adoption,
`hard_time_limit_seconds + 60` seconds for a `running` run (where
`hard_time_limit_seconds` is the per-run effective hard limit persisted
at adoption — see `docs/features/platform/fetcher-infrastructure.md`,
Stale Run Detection). A manual run normally resolves from `queued` to
`running` within seconds of a healthy worker fleet, so a `queued` run
tripping its much shorter threshold is itself a useful early signal of
broker or worker unavailability, independent of any individual fetcher's
schedule.

**Why not `/health` or `/ready`**: these endpoints report API server
instance health for the load balancer. Returning non-200 for a Beat
problem would incorrectly remove healthy API instances from rotation.
Beat is a separate process — its liveness is the orchestrator's
responsibility, not the API server's.

**When the schedule is legitimately empty**: if an operator disables all
fetchers, the schedule is empty by design. The monitoring signal above
correctly handles this: with no enabled fetchers, the condition "at
least one enabled fetcher with stale last_run" is false → no alert.

### CVSS Recalculation Recovery

An interrupted, crashed, or uncertain all-CVE recalculation is recovered by a
complete explicit rerun through
`POST /api/v1/admin/settings/default-cvss-version/recalculate`. There is no
resume cursor and no persistent progress state; the run always restarts from
the beginning and converges idempotently. The behavioral contract is
`docs/features/platform/default-cvss-version-operations.md` (Complete-Run
Coordination).

Operator procedure:

1. **Identify the worker or pod** that may hold the PostgreSQL execution fence,
   using the coordination log events and platform metadata. A repeated `409
   CVSS_RECALC_ALREADY_IN_PROGRESS` from the manual trigger, without an active
   runner renewing its lease, is the recovery-required signal.
2. **Terminate the worker or pod if it is alive and wedged.** A live process
   that cannot make progress can retain the session-level fence; terminating it
   closes its connection and releases the fence automatically.
3. **Wait for the lease to expire, or remove it owner-safely only.** The lease
   has a 900-second TTL; waiting for TTL expiry is always sufficient. If an
   operator removes it earlier, they MUST do so owner-safely by comparing the
   complete expected value — never with an unconditional
   `DEL cvss_recalc_active`, which could remove a newer owner's record. When
   the stored value is unknown or malformed, there is no owner to compare
   against, so the only supported recovery is TTL expiry.
4. **Repeat the trigger.** Once the fence is released and the lease is absent or
   expired, the manual trigger admits a new run.
5. **The run restarts from the beginning.** Committed units reclassify
   `unchanged`; no persistent progress is restored.

For every interceptable runner outcome, a failed Redis cleanup delays
readmission only until the lease TTL; it never permits the task to retain the
PostgreSQL fence merely to wait for Redis. The owning coordination specification
defines the exact cleanup ordering.

A delivery can also be rejected during adoption before any worker becomes an
active runner, for example because its initial ownership confirmation failed or
was uncertain. That outcome creates no overlap and no terminal run event. If
the delivery's known admitted token remains exactly in the lease, wait for its
TTL or remove that exact token with owner-safe comparison, then repeat the
manual trigger. An absent or mismatched lease is never removed by the rejected
delivery; wait for the current owner or TTL. Do not restart or retry the
rejected Celery delivery automatically.

A Settings PATCH never publishes a run. A deterministic rejection (`401`,
`403`, `409`, or `422`) commits nothing. Any other failed or unconfirmed PATCH
response means the setting change may or may not have persisted; read the
current setting with `GET /api/v1/admin/settings` before deciding. A
successful effective change persists the value and its audit event, while a
successful no-op returns the persisted value and changes nothing. A successful
setting change converges existing derived state only after a manual trigger; if
the manual trigger fails or its publication outcome is uncertain, follow the
lease, task, and fence recovery above. Repeating the same PATCH starts no work
and never repairs a run; the recalculation is recovered exclusively through the
manual trigger.

No recovery procedure may treat logs, the absence of a terminal event, or a
missing Redis key as proof that the previous run completed or that its process
is gone. PostgreSQL is the source of truth for completed derived state. The
runner configures no automatic Celery retry; recovery is always the complete
manual rerun above.

### Log Aggregation

See `docs/features/platform/logging.md` for the application-side
contract (structured format, log levels, correlation IDs, standard
record schema). This section documents how the log stream surfaces
and is retained in each deployment context — the application itself
never writes, rotates, or persists log files; it only writes to
stdout/stderr.

#### Container runtimes

Logs are captured via the container engine's logging driver. For
local rotation without any external log shipper, configure the
runtime's bounded logging driver with rotation options. The repository-managed
Docker Compose environment uses `json-file` with `max-size`/`max-file` options
in `docker-compose.yml` — this is a platform/engine configuration concern, not
something Sentinel implements. Example:

```yaml
services:
  api:
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
```

#### Kubernetes

Use `kubectl logs <pod>` for ad hoc inspection. For persistent
aggregation, a cluster-level log shipper (e.g., Fluent Bit or Vector)
forwarding to an aggregator (e.g., Loki or an ELK stack) is the
operator's responsibility — Sentinel does not bundle or require any
specific shipper.

#### Process-role identification

Per `docs/features/platform/logging.md`, log records do not carry a
process-role field of their own. Which of the 5 runtime roles (`api`,
`celery-worker`, `git-worker`, `beat`, `ibs-consumer`) produced a given
line is identified via platform-provided metadata: Kubernetes pod/
container labels, or the Docker Compose service name
(`com.docker.compose.service`, attached automatically by the Compose
engine). Configuring the log collector to attach and propagate this
metadata when shipping logs to the aggregator is the operator's
responsibility.

#### `LOG_LEVEL=DEBUG` risk in production

Setting `LOG_LEVEL=DEBUG` causes third-party loggers (notably
`sqlalchemy.engine` and `httpcore`) to emit sensitive data — SQL result
rows, HTTP connection traces including response headers. It also logs
every SQL statement (without bound parameters), which SQLAlchemy does
not log at the default `INFO` level; their volume can push every other
event out of a size-rotated log within minutes
(`docs/features/platform/logging.md`, SQLAlchemy Echo). Full request
URLs are logged by `httpx` already at `INFO`. See
`docs/features/platform/logging.md` (Secrets and PII Discipline) for the
full policy. Operators should use
`LOG_LEVEL=DEBUG` in production only for time-bounded diagnostics and
revert promptly.

### Image Vulnerability Monitoring

A workflow (`.github/workflows/image-scan.yml`) scans the published
`ghcr.io/<repo>:latest` backend image for OS-level vulnerabilities using
Trivy. It runs on a weekly schedule, after every successful version-tag
run of `build-images.yml`, and on manual dispatch for on-demand checks.

**How Trivy runs.** The job pulls `latest` with its read-only `packages`
permission and exports it to an archive, which both scans read, so that they
cover the same image. Trivy runs from its official image, pinned by version
and digest (see Workflow Conventions), in a disposable container with the
runner's user and group IDs and without capabilities or privilege escalation,
which reads the archive read-only and receives neither the Docker socket, the
registry credentials, a token, nor an environment variable of the runner. The
container writes only into its cache directory, which the runner never reads;
the runner saves the reports that Trivy prints, so no file that a
later step reads comes from the container. The complete report reuses the
database that the fixable-only scan downloads, so both reports come from the
same database.

**Triggers.** `latest` changes only when a version-tag build pushes its
image (see Image Tag Semantics), and the release-metadata job of the same
run publishes the GitHub Release as its last step. The `workflow_run`
trigger therefore scans the image of a new release as soon as its
version-tag run succeeds, so a release that ships a remediated image
closes the tracking issue without waiting for the next weekly run. The
weekly run covers advisories published between releases against the
unchanged image. Other completions of `build-images.yml` do not run the
scan: `master` builds never move `latest`, and a failed run may not have
published its release. The trigger follows the workflow run rather than
the GitHub Release `published` event, because the release is published
with the workflow's `GITHUB_TOKEN`, whose events start no workflow runs.

**Why the OS layer needs its own visibility.** Python dependencies are
covered by GitHub Dependabot alerts, Renovate vulnerability-fix PRs, and
the `pip-audit` gate on dependency changes and Release PRs (see Workflow
Conventions, Python dependency updates and vulnerability response), but
the image is Debian-based (`python:<minor>-slim`) and the OS package layer
is not covered by any dependency scanner. Renovate proposes PRs refreshing
the `PYTHON_BASE_DIGEST` `ARG` (see Container Build Conventions, Base
image pinning) when a new base image digest is published, but that is
a forward-looking freshness mechanism — it does not scan the image
version already published to `ghcr.io` for currently known
vulnerabilities. The Trivy scan is the mechanism that detects those
vulnerabilities in the layer already shipped.

**Deliberately non-blocking.** A scan finding never fails the workflow
run, and the scan is not part of the publish path (`build-images.yml` is
untouched); an error does fail the run, for example a scan that does not
complete.
Its release trigger starts only after the version-tag run has completed,
so a scan result cannot delay or alter a publication.
Many Debian OS package CVEs are "will not fix" upstream, and even
fixable ones require a rebuild of the base image — a remediation the
project does not control on demand. Blocking image publication on a
layer with no available immediate remediation would stall the release
pipeline without a corresponding way to resolve it.

**Fixable/unfixable split.** Each run produces two Trivy outputs:

- A **fixable HIGH/CRITICAL** result — vulnerabilities with a known
  upstream fix available. This result drives issue creation, update,
  and closure (see below).
- A **complete report** — every finding regardless of fix
  availability, uploaded as a workflow artifact for awareness only.

**Delivery.** A fixable finding opens a new GitHub issue labeled
`security` (the label already exists in the repository), or updates
the existing open one if a prior run already opened it — the workflow
never creates a duplicate issue for the same ongoing condition. A scan
that finds no fixable HIGH/CRITICAL OS-level findings closes the open
tracking issue (with a comment linking the run), so a condition that has
been remediated does not leave a stale issue behind. If either scan does
not complete, the issue is left unchanged: only a run in which both scans
complete opens, updates, or closes it, and it closes the issue only when the
fixable-only scan reports zero fixable findings.

**Remediation path.** A fixable finding is usually resolved by merging
the latest open Renovate PR that refreshes `PYTHON_BASE_DIGEST` in
`backend/Dockerfile` (see Container Build Conventions, Base image
pinning) — Renovate proposes this PR automatically whenever the
upstream digest for the current `python:<minor>-slim` tag changes, which
in practice is often the same digest that resolves the finding. If no
pending Renovate PR resolves the specific finding (e.g. the upstream
fix has not yet propagated to a new digest), a maintainer resolves the
current digest manually (e.g. `docker buildx imagetools inspect
python:<minor>-slim` or an equivalent registry query) and opens a PR
directly.

A merged refresh reaches the scanned image only with the next release,
because `latest` moves only on a version-tag build. Renovate titles a
digest refresh `chore(deps):`, and a manually opened refresh PR uses the
same prefix in its title. It is a patch release signal (see Workflow
Conventions, Release signal of dependency updates), so release-please
proposes a release that ships the merged refresh, whether or not a tracking
issue is open; only a refresh that breaks consumers of earlier releases gets
another subject (see Squash Merge). The scan that runs after the release
confirms the remediation: it closes the tracking issue, or updates it if a
fixable finding remains.

Packages that `backend/Dockerfile` installs itself (the runtime stage's
`git` and its dependencies) are scanned too, but their layer is rebuilt only
when a build-cache input of that layer changes, in practice the base image
digest. A fixable finding in such a package is therefore resolved by the next
base-digest refresh, once a release ships it, and remains open until then;
this delay is accepted.

### Python Forward-Compatibility Check

A weekly scheduled workflow
(`.github/workflows/python-forward-compat.yml`) runs backend checks
against the **next** Python minor version — one above the
current `backend/.python-version` target — using `uv python install`
to fetch the interpreter (including the latest available pre-release
build, if that is the newest published build for that minor) and `uv
sync` / `uv run` with a `--python` override. It also supports manual
dispatch for on-demand checks between scheduled runs.

**Checks.** The workflow runs two of the checks the runtime bump must
pass:

- the default in-process suite and the local process system suite, in
  one parallel invocation with the worker options and PostgreSQL
  durability settings of the `ci.yml` backend-test job, without
  coverage measurement (see `docs/features/platform/testing-strategy.md`,
  Parallel Execution and Local Process System Testing); and
- the strict type check over the scope of the CI gate (see
  `docs/conventions.md`, Static Type Checking), which runs even when the
  test run fails.

It builds no image. The official `python:<minor>-slim` base image is
published only from a minor's final release, so an image check here
would run only between that release and the bump, whose pull request
builds and smoke-tests the image through the blocking image gate of
`ci.yml` (see `docs/features/platform/testing-strategy.md`, CI Pipeline;
`docs/conventions.md`, Version Bump Checklist).

**Why this exists.** Python runtime bumps follow the Version Bump
Checklist in `docs/conventions.md` (Runtime Version), which is a
manual, reactive procedure: incompatibilities in the interpreter or in
a dependency (particularly the Celery stack and packages with C/Rust
extensions) only surface when someone actually executes the bump. This
workflow turns that into an early-warning signal, surfacing breakage
weeks or months before the bump PR is opened.

**Deliberately non-blocking.** A compatibility failure makes the workflow
fail so its native Actions status and README badge reflect the result,
but the workflow is not part of the publish path (`build-images.yml` is
untouched) and is never a required status check. The next Python minor
version is frequently a pre-release during most of its development cycle,
so a red result is an early-warning signal rather than a merge, release, or
publication gate.

**Availability guard.** Right after a Runtime Version bump, the next
minor may have no published build at all yet (not even an alpha). The
workflow checks this first via `uv python list <next> --only-downloads`
before attempting anything else. If no build is available, the run
exits successfully with an informational `::notice::` — no check is
attempted. This avoids a false-positive
failure signal for a condition that carries no compatibility
information.

**Best-effort resolution.** Unlike the reproducible `backend-test` and
`backend-typecheck` jobs in `ci.yml` (which use `uv sync --locked`
against the committed lockfile), this workflow runs `uv sync` without `--locked` — it
intentionally allows dependency resolution to float against the new
interpreter, since the goal is to detect whether the current
dependency set *can* resolve and pass on the next version, not to
reproduce a pinned environment.

**Delivery.** Once a build is available, a failure during interpreter
installation, dependency resolution, the test run, or the type check
fails the workflow.
The native Actions status drives the README badge, while the workflow logs
provide the tested version and failure details. The workflow does not create
or update tracking issues.

See `docs/conventions.md` (Version Bump Checklist) for the manual
upgrade procedure this check complements.

### Troubleshooting

Log messages referenced below appear as structured `event` fields in
the JSON/console log output — see `docs/features/platform/logging.md`
for the record schema.

#### SSO Login Fails

1. Check that `SSO_REDIRECT_URI` matches exactly one of the URIs
   registered in the IdP client configuration
2. Check that `id.suse.com` is reachable from the Sentinel backend
   (network/firewall)
3. Check logs for `"SSO token exchange failed"` warnings — indicates
   the IdP rejected the authorization code
4. Check logs for `"SSO callback: expected claim ... not found"` — the
   configured `SSO_USER_CLAIM` does not exist in the ID token
5. Verify the user exists in the Sentinel database with a matching
   `username` and `external_id IS NOT NULL` (the user must be provisioned via external identity provider first — see `identity-provisioning.md`)

#### Celery Tasks Not Running

1. Verify Redis is reachable at `CELERY_BROKER_URL`
2. Check that Celery Beat is running (scheduler)
3. Check that at least one Celery worker is running
4. Check worker logs for task exceptions
5. Check Beat logs for the reconciliation summary message ("Beat
   schedule reconciliation complete: ..."). If absent, reconciliation
   failed — check for PostgreSQL connectivity errors above it
6. If Beat exits repeatedly after logging CRITICAL `beat_startup_failed`
   with `stage="bootstrap_and_reconciliation"`, check its `error_type` and
   `error`: for a PostgreSQL error, ensure the database is reachable before
   Beat can start successfully (Beat fails fast when PostgreSQL is
   unavailable at startup); for a `ValueError` whose `error` says that the
   schedule of a fetcher has no occurrence, which only a `schedule_override`
   written outside the API or accepted by a version whose PATCH validation
   did not check occurrences can cause, change that fetcher's
   `schedule_override` with `PATCH /api/v1/fetchers/{fetcher_name}/config`
   (`docs/features/platform/fetcher-infrastructure.md`, Scheduled Run
   Expiry, Schedule without occurrence)
7. If only the Git-based CVE fetchers (`sync_kernel_cves`,
   `sync_mitre_cves`) never run, check that a Git worker consuming the `git`
   queue is running (see [Container Images](#container-images)); the
   Celery worker does not consume it
8. If a worker runs but receives no task while its queue grows (`LLEN celery`
   or `LLEN git` in the broker database), and its log ends after a reconnection
   to the broker (`Connected to redis://…`, then a `mingle:` line) or with
   `dropping stale connection`, the worker is connected but does not consume,
   which should not occur with the locked dependencies (see
   [Kubernetes Workloads](#kubernetes-workloads), Worker recovery and probes).
   Take a stack dump of the worker's main process (see
   [Slow or Hung Process](#slow-or-hung-process)), restart the worker, and
   report the dump and the deployed version. After the restart, the worker
   discards the scheduled runs that expired in the meantime and logs
   `scheduled_run_expired` for each. Runs that a version without scheduled run
   expiry published never expire; to drop such a backlog, empty the queues,
   which
   [Task queue loss is acceptable](#redis-durability-memory-and-persistence)
   permits

#### Git Fetcher Runs Keep Failing

The messages below are the failed run's `error_message` (fetcher run list and
run detail), not log events. The run detail also carries `error_detail`, the
chained Git diagnostics, shown only to holders of the `manage_fetchers`
permission.

1. `External git repository unreachable — clone failed` or `— fetch failed`
   on every run: check outbound access to the repository host (see
   [Network Access](#network-access-stagingproduction)). Also check that
   `GIT_CLONE_BASE_DIR` is writable by the runtime user and not full (see
   [Git Worker Volume](#git-worker-volume)): `error_detail` then names the
   local cause, such as `No space left on device` or `pack temporaries
   could not be removed`
2. `fetch failed` on every run while the host is reachable, after the Git
   worker was killed without a graceful shutdown (for example SIGKILL or
   an out-of-memory kill): git may have left a stale lock file in the
   clone, which the run's `error_detail` reports as an existing `.lock`
   file. Confirm that no run of the
   affected fetcher is active, then delete its clone directory under
   `GIT_CLONE_BASE_DIR` (`vulns.git` for `sync_kernel_cves`, `cvelistV5`
   for `sync_mitre_cves`). The clone is a recoverable cache: the next run
   re-clones it and resumes from the stored cursor (see
   `docs/features/platform/git-fetcher-infrastructure.md`, Recovery)
3. `Local git clone directory could not be removed — manual intervention
   required`: check the volume's mount state and permissions, then remove
   the clone directory manually
4. `clone failed` on every run with `error_detail`
   `git timed out after 3000 seconds`: the clone does not end within the
   Clone timeout, and each run starts it again from the beginning. Check the
   CPU of the Git worker against
   [Git Worker Resources](#git-worker-resources), and whether the node lets
   it use its CPU limit
5. `fetch failed` on every run with `error_detail`
   `git timed out after 300 seconds`, after a long time without a
   successful fetch: the fetch indexes every object added since the last
   one, which no longer fits in the Fetch timeout. Confirm that no run of
   the affected fetcher is active, then delete its clone directory as in
   item 2: the next run clones within the Clone timeout and resumes from
   the stored cursor. Its delta is then large, so it and the next runs may
   end `failure` at the soft time limit until they converge
   (`docs/features/platform/git-fetcher-infrastructure.md`, Operational:
   large delta convergence)

#### Git Clone Maintenance

A Git fetcher run that fetched ends by maintaining its clone
(`docs/features/platform/git-fetcher-infrastructure.md`, Maintenance
Operations). The Git worker logs one of these events for each such run that
completes its items; a run that ends earlier, with `failure`, logs none:

1. `git_clone_maintenance_completed` (INFO): the normal case, with its
   `duration_seconds`
2. `git_clone_maintenance_skipped` (WARNING): the run had less time left
   before its soft time limit (`remaining_seconds`) than the maintenance
   may take (`required_seconds`). An occasional skip after a long run needs
   no action. A skip on every run means that `run_timeout` of the fetcher
   is too low for it (see the Run timeout rule in Runtime Dependencies of
   the same document)
3. `git_clone_maintenance_failed` (WARNING) with `reason`: `timeout` means
   that the maintenance did not end within its 20 minutes. It uses one CPU,
   so the usual causes are a slow volume or a Git worker with less than one
   CPU. `failed` means any other failure, for example a full volume, which needs
   free space of about the repository's size for the temporary pack of a
   full consolidation (see [Git Worker Volume](#git-worker-volume)). The
   run itself is unaffected, and the next run retries

The event carries no git output. When `failed` repeats on every run, run
the maintenance by hand in the Git worker's container, with no run of the
affected fetcher active, to see git's error:
`git --git-dir=<directory> repack -d -n --geometric=2 --threads=1`, where
`<directory>` is the clone under `GIT_CLONE_BASE_DIR` (by default
`/var/lib/sentinel/git`): `cvelistV5` for `sync_mitre_cves`, `vulns.git` for
`sync_kernel_cves`.
If the error names damaged objects, delete that clone directory: the clone is
a recoverable cache, and the next run re-clones it and resumes from the
stored cursor (`docs/features/platform/git-fetcher-infrastructure.md`,
Recovery).

When the Git worker restarts with an out-of-memory kill (`OOMKilled`, exit
code 137) during a Git fetcher run, and the run then stays `running` until
stale run detection finalizes it as `failure`, its memory limit may be below
what the clone's maintenance needs (see
[Git Worker Resources](#git-worker-resources)). Such a run keeps its
previous cursor although its items are committed, and the kill repeats on
every run that fetches, which processes
the same growing delta again, until the limit is raised. The interrupted
maintenance leaves the clone valid.

#### Slow or Hung Process

When a runtime process is slow or appears hung (requests time out, a fetcher
run or task stays `running`, Beat or the IBS RabbitMQ consumer makes no
progress), the standard library's sampling profiler in the image's Python,
`python -m profiling.sampling`, shows what it is doing without restarting it
or changing the image. It reads the target's memory from outside; the target
keeps running and is not paused. The profiler must run the same Python minor
version as the target, so it always runs from the target's own image. The
Python documentation of that minor (`profiling.sampling`) describes every
option.

**Finding the process.** The main process of a role is PID 1 of its
container, unless the runtime adds an init process or the containers of a pod
share one PID namespace; the image has no `ps`, so
`sh -c 'for p in /proc/[0-9]*; do echo "${p#/proc/} $(tr "\0" " " <"$p/cmdline")"; done'`
lists the processes. In the Celery worker and the Git worker, PID 1 only
dispatches: each task runs in a `prefork` child process.
`celery -A app.celery_app inspect active -d <node>`, run in the worker's
container, reports the `worker_pid` of each running task; the node is
`celery@<hostname>` for the Celery worker and `git@<hostname>` for the Git
worker (see [Container Images](#container-images)).

**Hung: one snapshot.** `python -m profiling.sampling dump --async-aware <pid>`
prints the `await` chain of every asyncio task of the API, the IBS RabbitMQ
consumer, or a worker child that executes a task, including tasks suspended
on a wait. Beat, the main process of a worker, and an idle child run no event
loop; for them `--async-aware` finds no stack, and `dump -a <pid>` prints the
stack of every thread instead. The two options cannot be combined. Take two or
three dumps a few seconds apart: a frame that persists is where the process
waits. The hard time limit of a fetcher run ends the child that executes it
(see [Celery Worker Pool Requirement](#celery-worker-pool-requirement)), so
dump a stuck run's child before then.

**Slow: a bounded sample.**
`python -m profiling.sampling attach -d 30 --async-aware --flamegraph -o /tmp/profile.html <pid>`
samples for 30 seconds and writes a flame graph, a self-contained HTML file
that loads nothing from the network and can be shared as is; `--async-mode all`
adds the tasks suspended on a wait, and omitting `--flamegraph` and `-o` prints
a text table instead. For a process without an event loop, replace
`--async-aware` with `-a`. Always pass `-d`: without it, sampling continues
until the target exits. Write the file under `/tmp` of the container that runs
the profiler and copy it out with `cat` through `docker exec` or
`kubectl exec` (`docker cp` cannot read a `tmpfs`).

**Privileges.** Linux lets the profiler read another process's memory only
with ptrace access to it. Use the first of these two ways that works:

1. **The target's own container, without added privilege.** Run the commands
   with `docker exec <container> ...` or `kubectl exec <pod> -c <container>
   -- ...`, as the image's user, like the target. This works only when the
   kernel of the host lets a process trace another process of the same user:
   Yama's `kernel.yama.ptrace_scope` is `0`, or Yama is absent. With `1`, the
   default of many distributions, or `2`, the profiler fails with "unable to
   access process memory". The setting belongs to the host, applies to every
   process on it, and is not changed for this procedure.
2. **A temporary debug container.** Start a container from the target's
   image that shares the target container's PID namespace and runs as root
   with `SYS_PTRACE` as its only capability, no privilege escalation, and no
   network. Root is required: Docker and containerd grant a capability that
   they add to a non-root process only in its bounding set, not as an
   effective capability, so a non-root debug container cannot attach even
   with `SYS_PTRACE`. This works with `ptrace_scope` up to `2`; `3` disables
   ptrace on the host. If neither way works, the procedure is unavailable on
   that host. Do not follow the profiler's error message, which suggests
   `--privileged` or changing `ptrace_scope`, and do not grant further
   capabilities or relax seccomp, AppArmor, or SELinux. With Docker, where
   `sleep 900` ends the session and `--rm` removes the container even if it
   is forgotten:

   ```bash
   docker run -d --rm --name sentinel-profiler --pid container:<target> \
     --user 0:0 --cap-drop ALL --cap-add SYS_PTRACE \
     --security-opt no-new-privileges --network none \
     "$(docker inspect --format '{{.Image}}' <target>)" sleep 900
   docker exec sentinel-profiler python -m profiling.sampling dump --async-aware 1
   docker rm -f sentinel-profiler
   ```

   In Kubernetes, an ephemeral container that targets the process container
   shares its PID namespace, for example
   `kubectl debug <pod> --target=<container> --image=<the pod's image digest>
   --profile=general --custom=profiler.yaml -c profiler -- sleep 900`, with a
   `profiler.yaml` that sets `securityContext` to `runAsUser: 0`,
   `runAsNonRoot: false`, `allowPrivilegeEscalation: false`,
   `capabilities: {drop: [ALL], add: [SYS_PTRACE]}`, and
   `seccompProfile: {type: RuntimeDefault}`; then run the commands with
   `kubectl exec <pod> -c profiler -- ...`. An ephemeral container shares the
   pod's network, which Kubernetes cannot remove, and it cannot be removed
   itself: it remains in the pod's specification, stopped, until the pod is
   replaced. A namespace that enforces the Pod Security `baseline` or
   `restricted` profile rejects it; whether an environment's admission and
   permissions allow it is part of the environment configuration, which is
   maintained outside this repository.

**Security.** Ptrace access to a process is full access to it: whoever runs
the profiler can read and change the target's memory, which holds every
secret of its configuration (`docs/configuration.md`) and the data it
processes, and can read its environment and files. Run the procedure only as
an operator who is already trusted with the environment's secrets, as a
time-boxed diagnostic session. It is never a default: no compose file or
deployment manifest grants `SYS_PTRACE`, root, or a shared PID namespace, and
every role keeps the [Security context](#kubernetes-workloads) of its
workload. The debug container departs from the Pod Security `restricted`
profile, which forbids root, and from both `restricted` and `baseline`, which
permit no added `SYS_PTRACE`; it exists only for the session. The profiler's
output shows code locations (functions, files, line numbers, and source
lines), not the values of variables.

#### Development PostgreSQL Does Not Start After a Major Version Change

After a change of the PostgreSQL major version that the development stack
pins (see Workflow Conventions, PostgreSQL and Redis images), the `postgres`
service of `./scripts/dev-env.sh up` exits at once, and its container log
(`./scripts/dev-env.sh logs`) reports
`there appears to be PostgreSQL data in: /var/lib/postgresql/<earlier major>/docker`.
The official image keeps the data of each major version in its own directory
of the `postgres_data` volume, a new major version cannot read the data of an
earlier one, and the image refuses to start an empty cluster beside them.
The volume holds development data only, so the usual remedy is to remove it
and migrate a new database:

```bash
./scripts/dev-env.sh down
docker volume rm sentinel_postgres_data
./scripts/dev-env.sh up
cd backend && uv run alembic upgrade head
```

Then create the first local user or load the example dataset again (see
[Local Development](#local-development)). To keep the data instead, dump it
with the earlier major version before removing the volume, which still holds
it: switch to a commit before the change of the pin
(`git switch --detach <commit>`), run `./scripts/dev-env.sh up`, dump each
database with
`docker exec <postgres-container> pg_dump -U sentinel <database> > /tmp/<database>.sql`
(outside the checkout, so that no dump is committed),
run `./scripts/dev-env.sh down`, and switch back (`git switch -`). After
removing the volume and starting the stack, restore each dump instead of
migrating, into a database of the same name (the stack creates `sentinel`;
create any other with `createdb` as in Loading the Example Dataset):
`docker exec -i <postgres-container> psql -v ON_ERROR_STOP=1 -U sentinel -d <database> < /tmp/<database>.sql`.
