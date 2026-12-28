# Role-Based Access Control (RBAC)

## Purpose

Control access to platform features using a capability-based authorization
model. Each predefined role grants a set of **capabilities** (what operations
a user can perform) and a **scope** (what resources a user can see). Users can
hold zero, one, or multiple roles. Capabilities and scopes are resolved at
request time from the user's roles.

## Authorization Model

### Capabilities

Capabilities are static enums defined in code. Each capability covers a
cohesive set of operations that are logically granted or denied together.
Endpoints are protected by capability checks applied according to their owning
endpoint contract.

#### Vulnerability Analyst Capabilities

| Capability | Operations Covered |
|---|---|
| `create_ticket` | Create ticket manually |
| `triage_ticket` | Assign/reassign ticket, unassign oneself from a ticket, change ticket status (all transitions: ignore, reopen, duplicate, revert-duplicate), associate CVE with ticket, set/update manual severity, set/change/clear the priority override, set/change/clear the ticket's own title and description, refetch an accessible CVE, rerun complete Ticket convergence, view the count of open SUSE Bugzilla needinfo requests to the security team |
| `manage_packages` | Add/remove packages from tickets, exclude/restore (package, track, product), change track affectedness to any non-`FIXED` status, set `FIXED` only on a locked-current CVE-less Ticket, override product eligibility |
| `manage_cvss` | Add/edit/delete SUSE CVSS assessments |
| `manage_references` | Add/edit/delete ticket references |
| `manage_confidentiality` | Set ticket confidentiality flag, grant/revoke access grants, set the Coordinated Release Date of a confidential ticket and change/clear the Coordinated Release Date of a ticket that has one |

#### Admin Capabilities

| Capability | Operations Covered |
|---|---|
| `manage_users` | List users and view their complete profiles, create local users, update user fields, manage user roles, reset password, deactivate/reactivate, unlock, view deactivation impact, view/revoke all API keys, view admin-scoped identity audit log |
| `manage_role_mappings` | Group-to-role mapping CRUD, preview role mapping. These operations belong to [identity-provisioning](identity-provisioning.md), a deferred specification |
| `manage_settings` | View/update system settings, preview the impact of a default-CVSS version change, trigger CVSS recalculation, view settings audit log, set the auto-ignore policy of a CNA, view the CNA audit log |
| `manage_fetchers` | Trigger manual fetcher run, rerun complete Ticket convergence for an accessible eligible Ticket, enable/disable fetchers, view/modify fetcher config, view fetcher audit log, view error details, view error tracebacks |
| `admin_ticket_ops` | Set track affectedness to `FIXED` from any status |

> **Design note — capability granularity**: capabilities are intentionally
> coarse (~11 total). The current three roles are well served by grouped
> capabilities. There is no foreseeable use case for partial grants within
> a group (e.g., "can assign but not change status"). Splitting a coarse
> capability later is a bounded, mechanical refactor (~12 endpoint
> decorators + tests for the two largest groups), not an architectural
> change. It is, however, a breaking API change, because the capability
> values are part of the API (see Capability Wire Format). The capability
> groupings may be refined in the future if a new role requires a subset of
> operations within an existing group.

#### Capability Wire Format

The capability names in the tables above are also their wire format:
lowercase with underscores, such as `create_ticket`. This applies to every
response that returns capability values, including the `capabilities` of
`GET /api/v1/users/me` (`docs/features/identity/authentication.md`, Get
Current User), where the list is informational and every operation keeps its
own authorization check.

**Deterministic ordering**: a response array of capability values lists each
value once, ordered alphabetically by the wire-format string.

**Response enum**: the OpenAPI document publishes the values as an `enum`
that lists every capability defined above, so they form a response enum
(`docs/api-spec.md`, Response Enums). It includes `manage_role_mappings`:
Predefined Roles grants it to the Admin role although the operations that it
covers belong to a deferred specification.

**Changes** follow `docs/api-spec.md` (Versioning):

- a new capability that covers only operations, or request body members of
  an operation, that earlier releases do not have is a new value of the
  response enum and therefore additive. Protecting such a new operation or
  member with an existing capability changes no value and is additive as
  well;
- every other change to what a capability covers is a breaking change, also
  when the capability keeps its name: removing or renaming a capability,
  splitting one into several, merging several into one, moving an operation
  from one capability to another, or making a request that the contract of
  an earlier release defines require or accept another capability. After any
  of these, a value no longer means what the contract of an earlier release
  states.

No earlier value is kept as an alias of the capabilities that replace it.

### Scope

Scope determines the default visibility of confidential tickets. It is
orthogonal to capabilities — scope controls *what you can see*, while
capabilities control *what you can do*.

| Scope | Meaning |
|---|---|
| `all` | Unrestricted — all tickets visible including confidential |
| `non_confidential` | Confidential tickets are invisible by default (see Scope and Confidential Ticket Visibility) |

**Scope resolution**: if any of the user's roles has scope `all`, the
effective scope is `all`. Otherwise, the effective scope is
`non_confidential`. Authenticated users with no roles have an effective
scope of `non_confidential`. Every consumer-facing operation that evaluates
Ticket visibility requires authentication (see Access Levels), so every such
caller has an effective scope.

> **Design note — consumer caller scope**: scope is part of the caller
> information consumed by service-owned, model-aware accessibility queries for
> consumer-facing operations. Thin API dependencies may resolve transport-level
> authentication, delegate to a service, and map a denial to HTTP, but API and
> Core do not build Ticket ORM predicates. Internal system workflows such as
> Celery workers, fetchers, and event consumers do not act as a consumer caller
> and do not use HTTP scope; their Ticket selection follows their owning
> workflow contracts. They MUST NOT be silently treated as a consumer caller,
> such as a role-less user, or routed through a consumer accessibility
> operation that would narrow their selection to non-confidential Tickets.
> Scope is an access-control concept, not a data-partitioning concept.

### Predefined Roles

Roles are static definitions mapping to a set of capabilities and a scope.
Adding a new access profile requires a code change (PR + deploy) — there
is no runtime role management by admins beyond assigning existing roles to
users.

| Role | Capabilities | Scope |
|---|---|---|
| `admin` | `manage_users`, `manage_role_mappings`, `manage_settings`, `manage_fetchers`, `admin_ticket_ops` | `all` |
| `vulnerability_analyst` | `create_ticket`, `triage_ticket`, `manage_packages`, `manage_cvss`, `manage_references`, `manage_confidentiality` | `all` |
| `restricted_analyst` | `create_ticket`, `triage_ticket`, `manage_packages`, `manage_cvss`, `manage_references` | `non_confidential` |

Design notes:

- `admin` does NOT inherit VA capabilities. A user needing both must hold
  both roles (unchanged from current design)
- `restricted_analyst` shares all VA capabilities except
  `manage_confidentiality` — this role cannot set the confidentiality
  flag or grant and revoke access grants
- A user holding multiple roles receives the **union** of all capabilities
  and the **least restrictive** scope (i.e., if any role has `all`, the
  effective scope is `all`). The admin is responsible for role assignments
  — the system does not enforce mutual exclusivity between roles
- A user with no roles has an effective scope of `non_confidential` and no
  capabilities. They can still access specific confidential tickets via
  `TicketAccessGrant` or package maintainership — these per-ticket mechanisms
  are independent of scope
- Capabilities and scope derive from roles only. The bot marker of a user
  (`docs/features/identity/user-management.md`, Bot Accounts) is not an
  authorization input: a bot account holds exactly the capabilities and scope
  of its roles. The marker is an input of assignment eligibility
  (Business Rule 10), which decides who can own the work on a Ticket, and of
  the picture URL, which a bot account never has
  (`docs/features/identity/user-avatars.md`); neither decides what a user can
  do or see

> **Design note — VA role granularity**: the VA role intentionally bundles
> triage, assessment, and package management into a single role. Sentinel
> targets a small security team where all analysts perform the full
> triage-to-resolution workflow. Introducing sub-roles would increase
> complexity for a scenario that has no current demand. The role can be
> split by adding new roles and redistributing capabilities — no
> architectural change is required.

## Access Levels

Access levels describe authentication state, not authorization. They do
not carry capabilities or scope.

### Public

No authentication required. A Public endpoint ignores request credentials
(`docs/api-spec.md`, Public Endpoints), so a stale credential cannot block it.
Public access is limited to:
- Liveness and readiness probes
- Local login, SSO authorization and callback, and authentication-provider
  discovery

The OpenAPI document (`/api/openapi.json`) and the interactive documentation
page (`/api/docs`) are also served without authentication; they are not
operations (`docs/api-spec.md`, OpenAPI Document and Interactive
Documentation). No other operation or document is served without
authentication.

**Criterion for Public access**: an operation is Public only when its caller
cannot hold a Sentinel credential yet (authentication bootstrap) or is
infrastructure that does not authenticate (orchestrator probes). Every other
operation, including every read of application data, requires at least
Authenticated access. A new Public operation requires an explicit contract in
its owning specification that meets this criterion.

> **Design note — no anonymous reads**: every legitimate reader of Sentinel
> holds a user account, and automation uses the API key of a user account.
> The application data includes personal data (the user directory),
> internal workflow state that is not published elsewhere (triage status,
> assignees, unfixed packages and codestreams, overdue deadlines, IBS
> requests), and operational metadata. Requiring authentication keeps this
> data out of reach of every unauthenticated client on the network, makes
> every read depend on a credential that an administrator can revoke, and
> leaves one authentication path for all application operations. A role-less
> user, for example the account behind a read-only automation API key, is the
> read-only profile (see Authenticated).

### Authenticated

Any logged-in user, regardless of role. A user with no roles is the
read-only profile (read-only for application data): effective scope
`non_confidential`, no capabilities, and visibility of confidential Tickets
only through an explicit grant or package maintainership (see Scope and
Confidential Ticket Visibility). Authenticated access covers:
- Logout (terminate own session)
- View own profile (`/api/v1/users/me`)
- Manage own API keys (list, create, revoke)
- View own identity audit log (`/api/v1/users/me/audit-log`)
- View maintainer workbench (own pending, in-progress, and completed packages)
- View the pending, in-progress, and completed packages of another user's
  maintainer workbench, on the tickets that the caller can see
- View the user directory (list and detail; the complete user profile requires
  `manage_users`)
- View tickets, CVEs, CNAs, products, packages, and ticket package trees
- View the users who are the assignee of a ticket that the user can see
- Search the names of the source packages that SMELT maintains
- View ticket references, CVSS assessments, submission/release requests, and
  pull requests
- Calculate the Base score of a CVSS vector without storing it
- View ticket audit logs and the users who acted on a ticket
- View own Ticket audit events across Tickets
  (`/api/v1/users/me/tickets/audit-log`)
- View the access grants of a confidential ticket
- View fetchers (list, run history, run detail, timeline, error messages, and
  the users who triggered runs or disabled and enabled a fetcher)
- View IBS consumer status
- View the platform version (`/api/v1/version`)

## Actor Identities

A response that includes a recorded action, such as an audit event, a fetcher
run, a disabled period of a fetcher, an API key revocation, or a role
assignment, identifies the user that the owning contract records as its actor
with the user reference object (`docs/api-spec.md`, User References in
Responses), or with `null` when no user is recorded. Every caller that can
read the response receives the same actor: no actor is masked, anonymized, or
replaced according to the caller's capabilities or the actor's roles, and an
administrator's action is attributed like any other user's. Which responses
include an action, and to whom, is decided by the access level or capability
of each operation, so this rule applies under every access level and exposes
no response to a caller that the operation does not already admit.

> **Design note — no anonymized administrators**: every authenticated user
> can list the holders of the Admin role through the user directory
> (`docs/features/identity/user-management.md`, Security Considerations), and
> only a few known members of the security team hold it. Withholding which
> administrator performed an action would therefore protect no one, while it
> would deny the reader whom to ask about the action, or which account to
> report when an action on their own account was unexpected, such as a
> password reset (`docs/features/identity/identity-audit-log.md`, List My
> Identity Audit Events).

## Permission Matrix

### Capability-Protected Operations

| Action | Required Capability |
|---|---|
| Create ticket manually | `create_ticket` |
| Assign/reassign ticket, or unassign oneself from it | `triage_ticket` |
| Change ticket status (ignore, reopen, duplicate, revert-duplicate) | `triage_ticket` |
| Associate CVE with ticket | `triage_ticket` |
| Set/update manual severity | `triage_ticket` |
| Set/change/clear priority override | `triage_ticket` |
| Set/change/clear the ticket's own title and description | `triage_ticket` |
| Refetch an accessible CVE | `triage_ticket` |
| View the count of open SUSE Bugzilla needinfo requests to the security team | `triage_ticket` |
| Add/remove packages from tickets | `manage_packages` |
| Exclude/restore package, track, or product | `manage_packages` |
| Change track affectedness to any non-`FIXED` status | `manage_packages` |
| Set track affectedness to `FIXED` when the locked-current Ticket has no CVE | `manage_packages` |
| Override product eligibility | `manage_packages` |
| Add/edit/delete SUSE CVSS assessments | `manage_cvss` |
| Add/edit/delete ticket references | `manage_references` |
| Set ticket confidentiality | `manage_confidentiality` |
| Grant/revoke access on confidential tickets | `manage_confidentiality` |
| Set the Coordinated Release Date of a confidential ticket; change/clear the Coordinated Release Date of a ticket that has one | `manage_confidentiality` |
| Set track affectedness to `FIXED` from any status | `admin_ticket_ops` |
| Rerun complete Ticket convergence | `triage_ticket` OR `manage_fetchers` |
| List users and view complete user profiles | `manage_users` |
| Create local user | `manage_users` |
| Update user fields | `manage_users` |
| Manage user roles | `manage_users` |
| Reset user password | `manage_users` |
| Deactivate/reactivate user | `manage_users` |
| Unlock user | `manage_users` |
| View deactivation impact | `manage_users` |
| View/revoke all API keys | `manage_users` |
| View admin-scoped identity audit log | `manage_users` |
| Group-to-role mapping CRUD (deferred) | `manage_role_mappings` |
| Preview role mapping (deferred) | `manage_role_mappings` |
| View/update system settings | `manage_settings` |
| Preview impact of a default-CVSS version change | `manage_settings` |
| Trigger CVSS recalculation | `manage_settings` |
| View settings audit log | `manage_settings` |
| Set the auto-ignore policy of a CNA | `manage_settings` |
| View CNA audit log | `manage_settings` |
| Trigger manual fetcher run | `manage_fetchers` |
| Enable/disable fetchers | `manage_fetchers` |
| View fetcher config | `manage_fetchers` |
| Modify fetcher config | `manage_fetchers` |
| View fetcher audit log | `manage_fetchers` |
| View fetcher error details | `manage_fetchers` |
| View fetcher error tracebacks | `manage_fetchers` |

> **Assignment target constraint**: the `triage_ticket` capability allows
> performing assignment operations, but the target user MUST be eligible to
> be the assignee of the Ticket (Business Rule 10): active, not a bot
> account, holding `triage_ticket`, and with effective scope `all` when the
> Ticket is confidential. Assigning to an inactive user is rejected with 409
> Conflict; assigning to any other ineligible user is rejected with 400 Bad
> Request. This is a business rule (who can own a ticket), not a capability
> check (who can invoke the endpoint). Assignment paths acquire a shared lock
> on the target User before any Ticket lock so the user's part of this
> eligibility is stable against concurrent deactivation, role-origin removal,
> or bot marking, and read the Ticket's confidentiality under the Ticket
> lock. See Business Rule 10.

### Authenticated Operations

| Action | Access |
|---|---|
| Logout | Authenticated |
| View own profile | Authenticated |
| Manage own API keys | Authenticated |
| View own identity audit log | Authenticated |
| View maintainer workbench | Authenticated |
| View another user's maintainer workbench | Authenticated |
| View ticket audit log | Authenticated |
| View the users who acted on a ticket | Authenticated |
| View own Ticket audit events across Tickets | Authenticated |
| View the access grants of a confidential ticket | Authenticated |
| View the user directory (list and detail) | Authenticated |
| View tickets / CVEs | Authenticated |
| View the users who are the assignee of a visible ticket | Authenticated |
| View CNAs | Authenticated |
| View packages and ticket package trees | Authenticated |
| View products | Authenticated |
| Search maintained package names | Authenticated |
| View ticket references | Authenticated |
| View CVSS assessments | Authenticated |
| Calculate the Base score of a CVSS vector | Authenticated |
| View submission/release requests and pull requests | Authenticated |
| View fetchers | Authenticated |
| View IBS consumer status | Authenticated |
| View platform version | Authenticated |

### Public Operations

| Action | Access |
|---|---|
| Liveness and readiness probes | Public |
| Local login | Public |
| SSO authorization and callback (deferred) | Public |
| Authentication-provider discovery (deferred) | Public |

These operations ignore request credentials, so their probe, bootstrap, and
recovery contracts remain independent of stale credentials.

## Scope and Confidential Ticket Visibility

This section is the single normative definition of Ticket visibility. Other
specifications identify consumers and atomicity requirements but MUST NOT define
another semantic predicate.

Every consumer-facing operation that consumes this predicate requires
authentication. For the authenticated caller, a Ticket is visible exactly when
at least one of these additive branches is true:

```text
Ticket.is_confidential IS FALSE
OR effective_scope = all
OR EXISTS TicketAccessGrant(
       ticket_id = Ticket.id,
       user_id = caller_user_id
   )
OR EXISTS TicketPackageMaintainer
   JOIN TicketPackage
     ON TicketPackage.id = TicketPackageMaintainer.ticket_package_id
   WHERE TicketPackage.ticket_id = Ticket.id
     AND TicketPackageMaintainer.user_id = caller_user_id
     AND TicketPackage.deleted_at IS NULL
```

There is no anonymous caller: a request without a credential, or with a
selected credential that fails validation, returns 401 before visibility
evaluation.

Authentication guarantees that an authenticated caller's current User is
active. Deactivation therefore makes an existing explicit grant temporarily
unusable without deleting it or changing this predicate; reactivation makes the
same retained grant usable on a later authenticated request. A successful
declassification deletes all explicit grants atomically, so re-enabling
confidentiality never revives those deleted rows. These lifecycle rules do not
add an activity term to the Ticket-side predicate.

Each branch is independently sufficient. Failure of one branch never disables
another qualifying branch. In particular, excluding the last qualifying
`TicketPackage` disables only its maintainership branch; restoring that package
reactivates the retained association without external I/O. Another included
qualifying package continues to provide visibility throughout.

The package-maintainer association is package-wide. Track exclusion, Product
exclusion, Product lifecycle or EOL, track affectedness, Product eligibility,
track delivery, Ticket status, and Ticket resolution do not affect this
predicate. Package exclusion affects it only through
`TicketPackage.deleted_at IS NULL`. Maintainership creates no
`TicketAccessGrant`.

User deactivation likewise does not delete a `TicketPackageMaintainer` row.
While inactive, the user cannot authenticate and therefore cannot exercise it;
after reactivation, an included-package association qualifies again normally.

Visibility never grants a capability. An explicit grant or maintainership
association changes only whether the consumer may observe the Ticket-derived
resource; the caller can perform only operations separately permitted by the
caller's capabilities.

This means a user with `manage_confidentiality` capability can grant
explicit access to a confidential ticket to a user with
`non_confidential` scope. The grant overrides the scope restriction for
that specific ticket only. The grant provides full access (read and
write) — the user can perform any operation their capabilities allow on
the granted ticket. There is no read-only vs read-write distinction in access
grants; this is consistent with how grants work for all users.

Note that visibility alone does not imply write access. An authenticated
user with no roles who receives a `TicketAccessGrant` can see the ticket
but cannot modify it — they have no capabilities. A `restricted_analyst`
with a grant can both see and modify the ticket because they have
capabilities like `triage_ticket` and `manage_packages`, but cannot be its
assignee (Business Rule 10). The two checks are independent:

- **Scope** (+ grant/maintainership) determines: *can you see this ticket?*
- **Capability** determines: *can you perform this operation?*

Both checks must pass for a write operation to succeed.

### Principal to Caller Context

Endpoints that depend on caller identity obtain the `AuthenticatedPrincipal`
from `get_current_user`, directly or through `require_capability()`, before
delegating visibility or field-level authorization to a consumer-facing
service. Resolve the user's current roles and effective scope once for the
request and provide that information, together with the authenticated user ID,
to every consumer-facing service operation that needs Ticket visibility.

Only a completely validated principal reaches this mapping. A missing or
invalid credential returns 401 at the authentication boundary before
confidentiality, resource accessibility, or field-level capability checks
execute.

The concrete in-memory representation of this caller information is an
implementation choice; this specification does not require a new caller-context
type. A request does not reconstruct or refresh the caller's roles, scope, or
identity between preliminary external-I/O authorization and a later locked
mutation. Ticket-side inputs are different: a read obtains them from the same
database view/result that supplies the response, and a mutation obtains them
from locked-current state. Consequently, committed role changes affect the next
request, while concurrent Ticket, grant, or package changes are observed at the
applicable database selection or lock boundary within the current request.

The canonical cross-cutting test matrix for this predicate, its service/API
consumers, concurrency, and anti-enumeration behavior is in
`docs/features/platform/testing-strategy.md` (Ticket Accessibility).

## Endpoint Authorization

### `require_capability()` Dependency

Capability-protected endpoints use the `require_capability()` dependency:

```python
@router.post("/tickets")
async def create_ticket(
    ...,
    principal: AuthenticatedPrincipal = Depends(
        require_capability(Capability.CREATE_TICKET)
    ),
):
```

The dependency:

1. Obtains the `AuthenticatedPrincipal` from `get_current_user`
2. Loads the user's current roles from the `UserRole` table
3. Checks if any of the user's roles includes the required capability
   (using the static role definition map)
4. If yes, returns the `AuthenticatedPrincipal`; if no, returns 403 with
   error code `AUTH_INSUFFICIENT_PERMISSION` and detail
   `"Insufficient permissions"`

The 403 response MUST NOT disclose which capability was required. The
generic message prevents information leakage about the internal
authorization model.

**Assumption**: this dependency assumes that the request has already
passed the authentication layer, which verifies `User.active` (step 5
of the authentication middleware). `require_capability()` does not
independently verify user active status. Any future authentication
mechanism that bypasses the standard middleware MUST replicate the
active-user check before the request reaches capability-protected
endpoints.

The return type is `AuthenticatedPrincipal` (defined in
`docs/features/identity/authentication.md`), preserving both the active
user and the credential kind for downstream dependencies that need to
distinguish JWT from API key authentication (e.g., the session-only
guard).

### Authorization Chain Evaluation Order

The exact authenticated read, capability-protected read, mutation without
external pre-lock I/O, and mutation with external pre-lock I/O flows are
defined in `docs/api-spec.md` (Authorization Chain Evaluation Order). They all
apply this section's one visibility predicate. Capability failure precedes
protected-resource lookup; reads constrain the selected result by visibility;
and mutations make locked-current accessibility authoritative before
operability, nested-resource, status, no-op, or write decisions.

For the track affectedness PATCH endpoint, `status = fixed` accepts
`admin_ticket_ops OR manage_packages` before Ticket accessibility. Under the
Ticket lock, `admin_ticket_ops` permits any Ticket while `manage_packages` alone
permits only a Ticket with `cve_id IS NULL`. Every other valid status requires
`manage_packages`. A caller lacking both alternatives receives the same generic
403 before accessibility; the CVE condition is never evaluated for that caller.

For Ticket convergence rerun, the capability step accepts `triage_ticket OR
manage_fetchers`. Neither capability grants visibility. The service then checks
locked-current accessibility before locked-current status eligibility; this
asynchronous dispatch action does not use `ensure_ticket_operable()`.

For CVE endpoints, a ticketless CVE is accessible to every caller and an
associated CVE consumes this exact Ticket predicate. Missing and inaccessible
outcomes return `CVE_NOT_FOUND`, never a Ticket code. See `docs/api-spec.md`
(CVE Accessibility Check).

CVE lists, `GET /api/v1/cves` and `GET /api/v1/cve-sources`, select only rows
of accessible CVEs, so no list discloses the ID of an inaccessible CVE. See
`docs/features/tickets/cve-service.md` (Global CVE Source Listing) and
`docs/api-spec.md` (Anti-Enumeration Boundary).

For CVE refetch, `triage_ticket` is checked before CVE lookup. The service then
locks CVE followed by optional Ticket and applies accessibility before source
or enabled-state validation. Refetch is dispatch-only and does not apply the
manual-zone mutability guard.

Non-Ticket, non-CVE endpoints (user management, settings, fetchers) follow their
declared authentication and capability requirements without a Ticket
accessibility step.

## Endpoint Permission Map

This section is a **derived summary index** of access control rules. The
authoritative source for each endpoint's authorization is the owning
specification linked in the last column. This table does NOT define
endpoint behavior, parameters, response schemas, or error codes.

When adding a new endpoint to any feature spec, add a corresponding row
here with the required authorization level and a link to the owning spec.

### Authentication

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| POST | `/api/v1/auth/login` | Public | [local-authentication](local-authentication.md#login) |
| GET | `/api/v1/auth/sso/authorize` | Public | [sso-authentication](sso-authentication.md#sso-authorize) (deferred) |
| POST | `/api/v1/auth/sso/callback` | Public | [sso-authentication](sso-authentication.md#sso-callback) (deferred) |
| GET | `/api/v1/auth/providers` | Public | [sso-authentication](sso-authentication.md#list-auth-providers) (deferred) |
| POST | `/api/v1/auth/logout` | Authenticated | [authentication](authentication.md#logout) |

### Users

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/users/me` | Authenticated | [authentication](authentication.md#get-current-user) |
| GET | `/api/v1/users/me/audit-log` | Authenticated | [identity-audit-log](identity-audit-log.md#list-my-identity-audit-events) |
| GET | `/api/v1/users` | Authenticated | [user-management](user-management.md#list-users) |
| GET | `/api/v1/users/{user}` | Authenticated | [user-management](user-management.md#get-user) |

### API Keys

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/api-keys` | Authenticated | [api-key-management](api-key-management.md#list-my-api-keys) |
| POST | `/api/v1/api-keys` | Authenticated (JWT session only) | [api-key-management](api-key-management.md#create-api-key) |
| POST | `/api/v1/api-keys/{key_id}/revoke` | Authenticated | [api-key-management](api-key-management.md#revoke-my-api-key) |

### Tickets

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/tickets` | Authenticated | [tickets](../tickets/tickets.md#list-tickets) |
| GET | `/api/v1/tickets/assignees` | Authenticated | [tickets](../tickets/tickets.md#list-ticket-assignees) |
| GET | `/api/v1/tickets/{ticket_id}` | Authenticated | [tickets](../tickets/tickets.md#get-ticket) |
| POST | `/api/v1/tickets` | `create_ticket` †manage_confidentiality | [tickets](../tickets/tickets.md#create-ticket) |
| PATCH | `/api/v1/tickets/{ticket_id}` | `triage_ticket` | [tickets](../tickets/tickets.md#update-ticket) |
| POST | `/api/v1/tickets/{ticket_id}/associate-cve` | `triage_ticket` | [tickets](../tickets/tickets.md#associate-cve) |
| PATCH | `/api/v1/tickets/{ticket_id}/severity` | `triage_ticket` | [tickets](../tickets/tickets.md#set-severity-manual) |
| PATCH | `/api/v1/tickets/{ticket_id}/priority` | `triage_ticket` | [tickets](../tickets/tickets.md#set-priority-override) |
| PATCH | `/api/v1/tickets/{ticket_id}/assignee` | `triage_ticket` | [tickets](../tickets/tickets.md#assign-ticket) |
| POST | `/api/v1/tickets/{ticket_id}/ignore` | `triage_ticket` | [tickets](../tickets/tickets.md#ignore-ticket) |
| POST | `/api/v1/tickets/{ticket_id}/reopen` | `triage_ticket` | [tickets](../tickets/tickets.md#reopen-ticket) |
| POST | `/api/v1/tickets/{ticket_id}/duplicate` | `triage_ticket` | [tickets](../tickets/tickets.md#mark-ticket-as-duplicate) |
| POST | `/api/v1/tickets/{ticket_id}/revert-duplicate` | `triage_ticket` | [tickets](../tickets/tickets.md#revert-duplicate-status) |
| POST | `/api/v1/tickets/{ticket_id}/rerun-reactivation` | `triage_ticket` OR `manage_fetchers` | [tickets](../tickets/tickets.md#rerun-ticket-convergence) |
| PATCH | `/api/v1/tickets/{ticket_id}/confidentiality` | `manage_confidentiality` | [tickets](../tickets/tickets.md#set-confidentiality) |
| PATCH | `/api/v1/tickets/{ticket_id}/coordinated-release-date` | `manage_confidentiality` | [tickets](../tickets/tickets.md#set-coordinated-release-date) |
| GET | `/api/v1/tickets/{ticket_id}/access` | Authenticated | [tickets](../tickets/tickets.md#list-access-grants) |
| POST | `/api/v1/tickets/{ticket_id}/access` | `manage_confidentiality` | [tickets](../tickets/tickets.md#grant-access) |
| DELETE | `/api/v1/tickets/{ticket_id}/access/{user}` | `manage_confidentiality` | [tickets](../tickets/tickets.md#revoke-access) |

### Ticket Packages

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/packages` | Authenticated | [package-model](../packages/package-model.md#search-packages-across-tickets) |
| GET | `/api/v1/tickets/{ticket_id}/packages` | Authenticated | [package-model](../packages/package-model.md#list-ticket-packages) |
| POST | `/api/v1/tickets/{ticket_id}/packages` | `manage_packages` | [package-model](../packages/package-model.md#add-package-to-ticket) |
| POST | `/api/v1/tickets/{ticket_id}/packages/{package_id}/exclude` | `manage_packages` | [package-model](../packages/package-model.md#soft-delete-package-from-ticket) |
| POST | `/api/v1/tickets/{ticket_id}/packages/{package_id}/restore` | `manage_packages` | [package-model](../packages/package-model.md#restore-package) |
| POST | `/api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/exclude` | `manage_packages` | [package-model](../packages/package-model.md#soft-delete-track) |
| POST | `/api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/restore` | `manage_packages` | [package-model](../packages/package-model.md#restore-track) |
| PATCH | `/api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}` | `manage_packages` for non-`fixed`; `admin_ticket_ops` OR `manage_packages` for `fixed` (the latter only when the locked Ticket is CVE-less) | [package-model](../packages/package-model.md#change-track-status) |
| POST | `/api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/products/{ticket_package_product_id}/exclude` | `manage_packages` | [package-model](../packages/package-model.md#soft-delete-product) |
| POST | `/api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/products/{ticket_package_product_id}/restore` | `manage_packages` | [package-model](../packages/package-model.md#restore-product) |
| PATCH | `/api/v1/tickets/{ticket_id}/packages/{package_id}/tracks/{track_id}/products/{ticket_package_product_id}` | `manage_packages` | [package-model](../packages/package-model.md#override-product-eligibility) |

### Products

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/products` | Authenticated | [product-catalog](../packages/product-catalog.md#list-products) |

### Maintained Packages

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/maintained-packages` | Authenticated | [maintained-package-names](../packages/maintained-package-names.md#search-maintained-packages) |

### Ticket References

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/tickets/{ticket_id}/references` | Authenticated | [references](../tickets/ticket-references.md#list-references) |
| POST | `/api/v1/tickets/{ticket_id}/references` | `manage_references` | [references](../tickets/ticket-references.md#add-reference) |
| PATCH | `/api/v1/tickets/{ticket_id}/references/{reference_id}` | `manage_references` | [references](../tickets/ticket-references.md#update-reference) |
| DELETE | `/api/v1/tickets/{ticket_id}/references/{reference_id}` | `manage_references` | [references](../tickets/ticket-references.md#delete-reference) |

### CVEs

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/cves` | Authenticated | [cve-tracking](../tickets/cve-tracking.md#list-cves) |
| GET | `/api/v1/cves/{cve_id}` | Authenticated | [cve-tracking](../tickets/cve-tracking.md#get-cve) |
| GET | `/api/v1/cves/{cve_id}/cvss` | Authenticated | [cvss-scoring](../tickets/cvss-scoring.md#get-cvss-assessments-for-a-cve) |
| GET | `/api/v1/cves/{cve_id}/affected-versions` | Authenticated | [cve-tracking](../tickets/cve-tracking.md#get-cve-affected-versions) |
| GET | `/api/v1/cves/{cve_id}/sources` | Authenticated | [cve-service](../tickets/cve-service.md#cve-source-status) |
| POST | `/api/v1/cves/{cve_id}/cvss/suse` | `manage_cvss` | [cvss-scoring](../tickets/cvss-scoring.md#set-or-update-suse-cvss-assessment) |
| DELETE | `/api/v1/cves/{cve_id}/cvss/suse/{cvss_version}` | `manage_cvss` | [cvss-scoring](../tickets/cvss-scoring.md#delete-suse-cvss-assessment) |
| POST | `/api/v1/cves/{cve_id}/refetch` | `triage_ticket` | [cve-tracking](../tickets/cve-tracking.md#re-fetch-cve-data) |
| GET | `/api/v1/cve-sources` | Authenticated | [cve-service](../tickets/cve-service.md#global-cve-source-listing) |

### CVSS

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/cvss/base-score` | Authenticated | [cvss-scoring](../tickets/cvss-scoring.md#calculate-cvss-base-score) |

### CNAs

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/cnas` | Authenticated | [cna](../tickets/cna.md#list-cnas) |
| GET | `/api/v1/cnas/{org_id}` | Authenticated | [cna](../tickets/cna.md#get-cna) |

### Ticket Events

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/tickets/{ticket_id}/audit-log` | Authenticated | [ticket-audit-log](../tickets/ticket-audit-log.md#list-ticket-events) |
| GET | `/api/v1/tickets/{ticket_id}/actors` | Authenticated | [ticket-audit-log](../tickets/ticket-audit-log.md#list-ticket-actors) |
| GET | `/api/v1/users/me/tickets/audit-log` | Authenticated | [ticket-audit-log](../tickets/ticket-audit-log.md#list-my-ticket-events) |

### Submission Tracking

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/tickets/{ticket_id}/submission-requests` | Authenticated | [ibs-submission-tracking](../packages/ibs-submission-tracking.md#list-submission-requests) |
| GET | `/api/v1/tickets/{ticket_id}/release-requests` | Authenticated | [ibs-submission-tracking](../packages/ibs-submission-tracking.md#list-release-requests) |
| GET | `/api/v1/tickets/{ticket_id}/pull-requests` | Authenticated | [git-track-release-detection](../packages/git-track-release-detection.md#list-pull-requests) |

### Fetchers

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/fetchers` | Authenticated | [fetcher-operations](../platform/fetcher-operations.md#list-fetchers) |
| GET | `/api/v1/fetchers/{fetcher_name}/runs` | Authenticated | [fetcher-operations](../platform/fetcher-operations.md#list-fetcher-runs) |
| GET | `/api/v1/fetchers/{fetcher_name}/runs/{run_id}` | Authenticated | [fetcher-operations](../platform/fetcher-operations.md#get-fetcher-run-detail) |
| GET | `/api/v1/fetchers/{fetcher_name}/timeline` | Authenticated | [fetcher-operations](../platform/fetcher-operations.md#get-fetcher-run-timeline-data) |
| POST | `/api/v1/fetchers/{fetcher_name}/trigger` | `manage_fetchers` | [fetcher-operations](../platform/fetcher-operations.md#trigger-fetcher) |
| GET | `/api/v1/fetchers/{fetcher_name}/config` | `manage_fetchers` | [fetcher-operations](../platform/fetcher-operations.md#get-fetcher-config) |
| PATCH | `/api/v1/fetchers/{fetcher_name}/config` | `manage_fetchers` | [fetcher-operations](../platform/fetcher-operations.md#update-fetcher-config) |
| GET | `/api/v1/fetchers/{fetcher_name}/audit-log` | `manage_fetchers` | [fetcher-operations](../platform/fetcher-operations.md#get-fetcher-audit-log) |

### IBS Consumer

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/ibs-consumer/status` | Authenticated | [ibs-rabbitmq-integration](../integrations/ibs-rabbitmq-integration.md#get-ibs-consumer-status) |

### Bugzilla

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/bugzilla/needinfo-count` | `triage_ticket` | [bugzilla-needinfo-count](../integrations/bugzilla-needinfo-count.md#get-bugzilla-needinfo-count) |

### Maintainer Operations

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/my/packages/pending` | Authenticated | [maintainer](../packages/maintainer.md#pending-packages) |
| GET | `/api/v1/my/packages/in-progress` | Authenticated | [maintainer](../packages/maintainer.md#in-progress-packages) |
| GET | `/api/v1/my/packages/completed` | Authenticated | [maintainer](../packages/maintainer.md#completed-packages) |
| GET | `/api/v1/my/packages/tickets/{ticket_id}` | Authenticated | [maintainer](../packages/maintainer.md#package-details-for-ticket) |
| GET | `/api/v1/users/{user}/packages/pending` | Authenticated | [maintainer](../packages/maintainer.md#another-users-pending-packages) |
| GET | `/api/v1/users/{user}/packages/in-progress` | Authenticated | [maintainer](../packages/maintainer.md#another-users-in-progress-packages) |
| GET | `/api/v1/users/{user}/packages/completed` | Authenticated | [maintainer](../packages/maintainer.md#another-users-completed-packages) |

### Administration

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/admin/settings` | `manage_settings` | [system-settings](../platform/system-settings.md#get-system-settings) |
| PATCH | `/api/v1/admin/settings` | `manage_settings` | [system-settings](../platform/system-settings.md#update-system-settings) |
| GET | `/api/v1/admin/settings/audit-log` | `manage_settings` | [system-settings](../platform/system-settings.md#list-settings-audit-events) |
| GET | `/api/v1/admin/settings/default-cvss-version/impact` | `manage_settings` | [default-cvss-version-operations](../platform/default-cvss-version-operations.md#get-default-cvss-impact-preview) |
| POST | `/api/v1/admin/settings/default-cvss-version/recalculate` | `manage_settings` | [default-cvss-version-operations](../platform/default-cvss-version-operations.md#trigger-cvss-recalculation) |
| PATCH | `/api/v1/admin/cnas/{org_id}` | `manage_settings` | [cna](../tickets/cna.md#set-cna-auto-ignore) |
| GET | `/api/v1/admin/cnas/audit-log` | `manage_settings` | [cna](../tickets/cna.md#list-cna-audit-events) |
| GET | `/api/v1/admin/identity/audit-log` | `manage_users` | [identity-audit-log](identity-audit-log.md#list-identity-audit-events) |
| GET | `/api/v1/admin/api-keys` | `manage_users` | [api-key-management](api-key-management.md#list-all-api-keys) |
| POST | `/api/v1/admin/api-keys/{key_id}/revoke` | `manage_users` | [api-key-management](api-key-management.md#revoke-api-key) |
| GET | `/api/v1/admin/users` | `manage_users` | [user-management](user-management.md#list-users-admin) |
| GET | `/api/v1/admin/users/{user}` | `manage_users` | [user-management](user-management.md#get-user-admin) |
| POST | `/api/v1/admin/users` | `manage_users` (JWT session only) | [user-management](user-management.md#create-user-admin) |
| PATCH | `/api/v1/admin/users/{user}` | `manage_users` | [user-management](user-management.md#update-user-admin) |
| POST | `/api/v1/admin/users/{user}/roles` | `manage_users` | [user-management](user-management.md#set-user-roles) |
| POST | `/api/v1/admin/users/{user}/password` | `manage_users` (JWT session only) | [user-management](user-management.md#reset-user-password) |
| POST | `/api/v1/admin/users/{user}/deactivate` | `manage_users` | [user-management](user-management.md#deactivate-user) |
| POST | `/api/v1/admin/users/{user}/reactivate` | `manage_users` | [user-management](user-management.md#reactivate-user) |
| GET | `/api/v1/admin/users/{user}/deactivation-impact` | `manage_users` | [user-management](user-management.md#get-deactivation-impact) |
| POST | `/api/v1/admin/users/{user}/unlock` | `manage_users` | [user-management](user-management.md#unlock-user) |
| GET | `/api/v1/admin/role-mappings` | `manage_role_mappings` | [identity-provisioning](identity-provisioning.md#list-role-mappings) (deferred) |
| POST | `/api/v1/admin/role-mappings` | `manage_role_mappings` | [identity-provisioning](identity-provisioning.md#create-role-mapping) (deferred) |
| POST | `/api/v1/admin/role-mappings/preview` | `manage_role_mappings` | [identity-provisioning](identity-provisioning.md#preview-role-mapping) (deferred) |
| DELETE | `/api/v1/admin/role-mappings/{id}` | `manage_role_mappings` | [identity-provisioning](identity-provisioning.md#delete-role-mapping) (deferred) |

### Platform

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/api/v1/version` | Authenticated | [platform-version](../platform/platform-version.md#get-platform-version) |

### Infrastructure

| Method | Endpoint | Authorization | Owning Spec |
|--------|----------|---------------|-------------|
| GET | `/health` | Public | [health-endpoints](../platform/health-endpoints.md#liveness--get-health) |
| GET | `/ready` | Public | [health-endpoints](../platform/health-endpoints.md#readiness--get-ready) |

**Notes**:
- "Public" = no authentication required; the endpoint ignores request
  credentials (see Access Levels)
- "Authenticated" = any logged-in user regardless of role
- Capability names (e.g., `create_ticket`, `manage_users`) = requires the
  specified capability; see Predefined Roles for which roles include each
  capability
- "(deferred)" = the owning specification is deferred (see its Status
  section): the operation or endpoint is not part of the API while that
  specification is deferred, and its row records the authorization that
  applies once it is active
- User creation: external users are created by the external sync process (see
  [identity-provisioning](identity-provisioning.md), a deferred
  specification); local users are created through the authenticated
  administrator API or the bootstrap/recovery CLI (see
  [user-management](user-management.md#create-user-admin))

† Field-level capability — the endpoint has a base access level, but
  this specific request body field requires an additional capability.
  If the field is present and the caller lacks the capability, the
  endpoint returns 403 (AUTH_INSUFFICIENT_PERMISSION). If the field is
  absent, the capability is not checked.

## Business Rules

1. An admin cannot remove their own final Admin role origin. This is
   enforced by `user_service.update_roles()` for any entry point where
   `acting_user_id` is set: the guard rejects the operation only when an
   effective deletion of the acting user's `_manual` Admin row would leave
   no other Admin origin (any `group_name`). A request to remove a missing
   manual Admin row is an idempotent no-op, and deleting the manual Admin
   row is allowed while another Admin origin remains. System actions
   (external sync, CLI) pass `acting_user_id = None` and are exempt. See
   `docs/features/identity/user-service.md`. This guard ensures that via
   the API, an authenticated actor cannot accidentally remove their own final
   Admin origin, so the acting admin always retains at least one Admin origin
   after their own operation. The system intentionally enforces no minimum
   admin count, and a concurrent removal performed by another admin is not
   prevented; see `docs/features/identity/user-management.md`, Business
   Rule 2, for the full "zero admins" scenario and recovery procedure
2. Only users with the `manage_users` capability can manage roles. They
   can manage any user's roles, including their own (subject to the
   self-removal guard in Business Rule 1)
3. An authenticated user cannot deactivate their own account: the
   self-deactivation guard rejects a self-target when `acting_user_id`
   identifies the acting user (enforced by
   `user_service.deactivate_user()` and
   `user_service.get_deactivation_impact()` — see
   `docs/features/identity/user-service.md`). Actor-NULL CLI and system
   callers do not represent an authenticated self-target and are exempt
4. External users cannot be manually deactivated or reactivated — their
   active status is controlled exclusively by the external identity
   provider via sync. `user_service.deactivate_user()` and
   `get_deactivation_impact()` reject an authenticated caller only for an
   active external target; an already-inactive external target is the same
   no-op as a local one, while `reactivate_user()` rejects unconditionally.
   The CLI applies its own equivalent guard because it calls with
   `acting_user_id = None`, which is indistinguishable from external
   synchronization at the service boundary. See
   `docs/features/identity/user-service.md` (External Active Status
   Ownership) and `docs/features/identity/user-management.md`
   (`manage-user deactivate`)
5. Deactivated users cannot authenticate. On deactivation, all API keys
   are revoked and all active sessions are invalidated (proactively,
   before marking the user inactive), and `User.active = false` is enforced
   on every authenticated request, so a stale session-liveness cache entry
   cannot extend access while the account remains inactive. See
   `docs/features/identity/authentication.md` (Deactivation ordering,
   Session liveness check) and
   `docs/features/identity/user-service.md`
6. Authentication outcomes are recorded as operational diagnostic logs that
   follow `docs/features/platform/logging.md`, never as audit events. Each
   event is owned by its specification: local login outcomes, including
   `login_failed` for every rejected login (401 or 429) and the lockout
   transition (`docs/features/identity/local-authentication.md`, Login
   outcome logging and Rate Limiting / Brute-Force Protection); session
   creation and invalidation, including logout
   (`docs/features/identity/authentication.md`, Session operational
   logging); API-key rejections, `api_key_validation_failed` for an unknown
   key and `api_key_rejected` for a revoked, expired, or inactive-owner key
   (`docs/features/identity/authentication.md`, API key validation); and SSO
   callback and identity-matching outcomes
   (`docs/features/identity/sso-authentication.md`, Step 3: Callback
   processing and Matching rules). A rejected Sentinel session JWT is not
   logged; see `docs/features/identity/authentication.md` (JWT validation)
7. Session duration: JWT expires after 72 hours without a request that
   processes authentication. Valid JWT requests processed by
   `get_current_user` refresh it transparently when eligible. Maximum session
   lifetime is `SESSION_MAX_LIFETIME_DAYS` (default 30 days) regardless of
   activity. See `docs/features/identity/authentication.md`
8. Authenticated users with no roles have an effective scope of
   `non_confidential` and no capabilities. They can read every
   non-confidential ticket and access specific confidential tickets via
   `TicketAccessGrant` or package maintainership. They are the read-only
   profile; unauthenticated clients read no application data (see Access
   Levels)
9. Admin bootstrap:
   - **Without external provisioning**: create a local admin via
     `sentinel manage-user create --username bootstrap-admin
     --email bootstrap@example.com --role admin`. This is the only
     bootstrap mechanism available when external provisioning is
     not active.
   - **With external provisioning** (when
     `docs/features/identity/identity-provisioning.md` is active): after
     the initial local admin is created, trigger the external
     provisioning sync (Bootstrap Sequence), then optionally promote an
     external user to admin via `sentinel manage-user update --username
     <username> --add-role admin` and deactivate the bootstrap account.
   For restricted analyst accounts, see Business Rule 14
10. **Assignment eligibility**: a user can be the assignee of a Ticket
    exactly when all of the following hold:
    - the user is active;
    - the user is not a bot account (`bot = false`;
      `docs/features/identity/user-management.md`, Bot Accounts);
    - the user's roles grant the `triage_ticket` capability; and
    - the Ticket is not confidential, or the user's effective scope is
      `all`.

    The `triage_ticket` capability controls who can *perform* an assignment;
    this rule controls who can *be the assignee*, the user who owns the work
    on the Ticket. Capabilities and effective scope are resolved from the
    user's current roles of every origin (Predefined Roles; Role Origins and
    Coexistence). With the predefined roles, an active non-bot user holding
    `vulnerability_analyst` can be the assignee of every Ticket; one holding
    `restricted_analyst` without a role whose scope is `all`, of every
    non-confidential Ticket; and one holding only `admin`, or no role, of no
    Ticket. Visibility does not make a user eligible: an explicit
    `TicketAccessGrant` or package maintainership lets a user whose
    effective scope is `non_confidential` see a confidential Ticket, and
    work on it with the capabilities of their roles, but never be its
    assignee. The rule is enforced at two levels:
    - **Prospective** (assignment time): every path that can make a user the
      assignee locks that User `FOR SHARE` before its CVE and Ticket roots,
      which stabilizes `active`, `bot`, and the role origins, and evaluates
      the confidentiality term from the locked-current Ticket, or, for
      manual creation, from the confidentiality requested for the new
      Ticket. Explicit assignment rejects an inactive target with
      `TICKET_ASSIGNEE_INACTIVE` and every other ineligible target with
      `TICKET_ASSIGNEE_NOT_ELIGIBLE`. Manual creation, auto-assignment, and
      embedded assignment skip the assignment when the locked-current actor
      is ineligible
    - **Retroactive** (eligibility loss): a change that makes the current
      assignee of a Ticket in `New`, `Analysis`, or `Analyzed` ineligible
      clears that assignment, with one system `assignment`
      `TicketAuditEvent` per effective clear. Ticket status is not changed
      and reconciliation is not invoked. The identity changes are
      deactivation, a role-origin removal that leaves the user ineligible
      for the Ticket, and setting the bot marker
      (`docs/features/identity/user-service.md`); the Ticket change is making
      the Ticket confidential (`docs/features/tickets/ticket-service.md`,
      `set_confidentiality`).
      For example, removing `vulnerability_analyst` from a user who keeps
      `restricted_analyst` clears only that user's confidential Tickets,
      while removing one of several origins of the same role clears
      nothing. A Ticket in `Resolved`, `Ignored`, or `Duplicated` retains
      its assignee; assignment-eligibility sanitation clears an ineligible
      assignee when the Ticket later returns to `Analysis` or `Analyzed`
      (`docs/features/tickets/ticket-mutations.md`). Adding a role,
      clearing the bot marker, reactivation, and declassification restore
      no prior assignment. The concurrency outcomes are owned by
      `user-service.md` (Assignment concurrent with eligibility loss) and
      `ticket-service.md` (`set_confidentiality`)

    The API reports the outcome of this rule for each user, without its
    inputs, as the user's assignment eligibility (Assignment Eligibility
    Wire Format).

    > **Design note — eligibility from capability and scope**: the rule
    > names no role. An assignee owns the work on a Ticket, so it needs the
    > capability of Ticket work and default visibility of that Ticket, which
    > `triage_ticket` and the effective scope already express; a new role
    > therefore obtains assignment eligibility from its capabilities and
    > scope, with no change to this rule. The bot marker excludes
    > automation, which performs Ticket work but owns none, so that its
    > operations neither take Tickets out of the unassigned queue nor move
    > them out of `New`. Per-Ticket visibility does not count: a grant is
    > revocable at any time and deleted by declassification, and
    > maintainership follows package exclusion, so tying ownership to
    > either would make every such change an unassignment. If a future role
    > must perform triage without being an assignee, `triage_ticket` is
    > split (Design note — capability granularity).
11. **Auto-assignment**: when a user modifies an unassigned ticket, the
    ticket is auto-assigned to the acting user **only if** the locked-current
    acting user is eligible to be its assignee (Business Rule 10).
    Otherwise auto-assignment is skipped — the operation proceeds but the
    ticket remains unassigned for an eligible user to claim. A bot account
    therefore never becomes an assignee, and neither does a user whose
    effective scope is `non_confidential` working on a confidential Ticket
    through a grant or maintainership. A `New` Ticket that only ineligible
    users work on stays `New` (`docs/features/tickets/tickets.md`,
    Architectural Invariant)
12. **Status transitions with embedded assignment**: the reopen and
    revert-duplicate flows embed a reassignment step: an acting user who is
    eligible to be the assignee of the locked-current Ticket (Business
    Rule 10) becomes the assignee even when the ticket is already assigned.
    The ignore and mark-as-duplicate flows apply only the auto-assignment of
    Business Rule 11, so they assign the acting user only to an unassigned
    ticket. When an ineligible user performs any of these operations (they
    have `triage_ticket` capability to do so), the assignment step is
    skipped — the ticket retains its current assignee. If the ticket was
    unassigned, it remains unassigned. Ineligible users can trigger status
    transitions but are never assigned as ticket owners
13. **Confidential ticket creation**: the `is_confidential` field in
    `POST /api/v1/tickets` requires the `manage_confidentiality` capability
    in addition to `create_ticket`. A user with only `create_ticket` (e.g.,
    `restricted_analyst`) can create tickets but cannot set
    `is_confidential: true`. If the field is present and the caller lacks
    `manage_confidentiality`, the endpoint returns 403 with error code
    `AUTH_INSUFFICIENT_PERMISSION`. This prevents users without
    `manage_confidentiality` from creating confidential tickets they
    cannot subsequently access.
    (This is a field-level capability check — see the † note under the
    Endpoint Permission Map and `docs/api-spec.md` § What belongs in an
    endpoint error table › Conditional authorization.)
14. **Restricted analyst accounts**: the `restricted_analyst` role serves
    people who work on Tickets without access to embargoed data, for example
    the members of an external group mapped to it (Role Origins and
    Coexistence), and automation accounts. An account that an automation
    operates is a local user created via CLI with the `restricted_analyst`
    role and marked as a bot account
    (`docs/features/identity/user-management.md`, Bot Accounts), which
    excludes it from assignment (Business Rule 10):

    ```
    sentinel manage-user create --username mybot --email mybot@example.com --role restricted_analyst --bot
    ```

    The `create` command prompts for a password interactively. After
    creation, authenticate with the account credentials to create an API
    key via `POST /api/v1/api-keys`. Non-interactive accounts should use
    API keys exclusively for ongoing operations. Rotation means creating a
    replacement key and revoking the old key; see
    `docs/features/identity/api-key-management.md`.

    The role holds `triage_ticket`, and with it the count of SUSE Bugzilla
    needinfo requests to the security team, which can include restricted
    bugs: the count discloses their number, never their content
    (`docs/features/integrations/bugzilla-needinfo-count.md`, Security and
    Privacy).

## Assignment Eligibility Wire Format

The assignment eligibility of a user states for which Tickets the user is
eligible to be the assignee under Business Rule 10. Its values are:

| Value | Meaning |
|---|---|
| `all` | The user is eligible to be the assignee of every Ticket |
| `non_confidential` | The user is eligible to be the assignee of every non-confidential Ticket and of no confidential Ticket |
| `none` | The user is eligible to be the assignee of no Ticket |

**Derivation**: the value applies Business Rule 10 to the user's current
`active`, `bot`, and roles of every origin:

1. `none` when the user is inactive, is a bot account, or holds no role
   that grants `triage_ticket`;
2. otherwise `all` when the user's effective scope is `all`;
3. otherwise `non_confidential`.

The three values cover every outcome of the rule. Its only Ticket input is
confidentiality, and eligibility for a confidential Ticket requires every
condition of eligibility for a non-confidential one, so a user who is
eligible for one confidential Ticket is eligible for every Ticket. With the
predefined roles, the value is `all` for an active non-bot user who holds
`vulnerability_analyst`, or `restricted_analyst` together with `admin`;
`non_confidential` for one who holds `restricted_analyst` without a role whose
scope is `all`; and `none` for one who holds only `admin` or no role, and for
every inactive user and every bot account, whatever their roles. An explicit
`TicketAccessGrant` and package maintainership do not change the value,
because they never confer eligibility.

**Current, never stored**: a response derives the value while it processes
the request, from the same `active`, `bot`, and roles that it renders, so the
value always agrees with the `active`, `bot`, and `roles` of the same
representation. No column or cache stores it. A committed change of the
user's active status, bot marker, or roles is therefore reflected by the next
request that reads the user.

**Informational**: like the `capabilities` of the authenticated user
(`docs/features/identity/authentication.md`, Get Current User), the value
grants, changes, and replaces nothing. Every assignment path still decides
eligibility under its own locks (Business Rule 10, Prospective), so a value
read earlier can be out of date: an explicit assignment can return `409
TICKET_ASSIGNEE_INACTIVE` or `400 TICKET_ASSIGNEE_NOT_ELIGIBLE` for a user
whose value admitted the Ticket, or succeed for one whose value did not.

**Where it appears**: the `assignment_eligibility` field of the
authenticated user's own profile (`docs/features/identity/authentication.md`,
Get Current User), of the user directory entry, and of the complete user
profile (`docs/features/identity/user-management.md`, Get User and Get User
(Admin)), and the `assignment_eligibility` filter of List Users and List
Users (Admin). The user reference object (`docs/api-spec.md`, User References
in Responses) and the `manager` of the complete user profile do not carry it.

**Response enum**: the three values form a response enum
(`docs/api-spec.md`, Response Enums). The OpenAPI document publishes them as
the `enum` of every `assignment_eligibility` field, which is required, and of
the filters (`docs/api-spec.md`, Enum Filter Validation).

**Changes**: a change of Business Rule 10 that made eligibility depend on
another property of a Ticket would make some users eligible for only part of
the Tickets that one of the values describes; reporting a new value in that
situation is a semantic change to existing behavior and therefore breaking
(`docs/api-spec.md`, Response Enums). A new role, by contrast, obtains its
value from its capabilities and scope with no change to the values (Business
Rule 10, Design note — eligibility from capability and scope).

> **Design note — outcome, not inputs**: a client that offers the assignees
> of a Ticket, or offers the authenticated user an assignment, needs the
> outcome of Business Rule 10. Deriving it from role values would copy the
> role definitions and a rule that names no role, and would break with a new
> role; deriving it from capabilities would still lack the effective scope.
> The value states the outcome instead and reveals nothing that a reader of
> the representation cannot already derive from its `active`, `bot`, and
> `roles` and from Predefined Roles. The effective scope itself remains
> unstated; stating it in a response later is an additive change.

## Implementation Details

### Authentication Mechanism

JWT with session-backed liveness checks plus API key credential validation.
See `docs/features/identity/authentication.md` for token, session, and
middleware behavior and `docs/features/identity/api-key-management.md` for
API key lifecycle behavior.

### Permission Checking

- Resource-independent authentication and capability checks are applied at the
  API boundary using FastAPI dependencies
- A `require_capability()` dependency factory returns a dependency that
  checks whether the current user holds the required capability through
  any of their roles
- Example: `Depends(require_capability(Capability.CREATE_TICKET))`
- Only the Public endpoints (probes and authentication bootstrap) skip
  authentication. Every other endpoint, including every read of application
  data, authenticates the caller through `get_current_user`, directly or
  through `require_capability()`; logout alone uses its own credential
  handling (`docs/features/identity/authentication.md`, Logout)
- The `require_capability()` check loads the user's roles from the
  `UserRole` junction table, then checks each role's static capability set
- Consumer-facing services apply this section's canonical Ticket visibility
  predicate in model-aware database queries. Boundary roles such as
  `require_accessible_ticket` and `require_accessible_cve` may be represented by
  thin API dependencies that delegate to those services and map the result;
  they are not Core ORM utilities
- Role changes take effect on the user's next request. A request already
  in progress continues with the permissions loaded at its start. This is
  the expected behavior and requires no additional synchronization

### Password Security

Sentinel stores bcrypt password hashes (with SHA-256 pre-hash) for local
users only. External users do not have local passwords. See
`docs/features/identity/local-authentication.md` for password policy and
hashing parameters.

## Data Model

See `docs/data-model.md`. Key tables:

- **User**: username, email, active status, external identity fields (external_id,
  manager_id, synced_at)
- **UserRole**: junction table linking users to roles with `group_name`
  (external group name or `_manual` for manual assignments)
- **RoleMapping**: maps external group names to Sentinel roles. It belongs to
  [identity-provisioning](identity-provisioning.md), a deferred specification,
  and has no table while that specification is deferred
- **Role** enum: `Admin`, `Vulnerability Analyst`, `Restricted Analyst`

The capability-to-role mapping and scope-to-role mapping are static
definitions in code (not stored in the database). No new tables are
required. The Role enum uses VARCHAR(30) columns protected by CHECK
constraints (`chk_user_role_role_valid`, and `chk_role_mapping_role_valid` on
the deferred `role_mapping` table) — Category A (state-machine,
security-critical). Adding a new role requires an Alembic migration (DROP +
ADD constraints — reversible). Values are never removed from the CHECK if
existing records reference them. Deprecated roles (if ever needed) would be
handled via a migration that reassigns affected users and then removes the
value from the constraints.

### Role Wire Format

All role values in API requests and responses use lowercase with
underscores:

- `admin`
- `vulnerability_analyst`
- `restricted_analyst`

This applies to every endpoint that accepts or returns role values,
including the `role` filter and the `roles` of the user directory and of the
administrator user reads (`GET /api/v1/users`, `GET /api/v1/users/{user}`,
`GET /api/v1/admin/users`, `GET /api/v1/admin/users/{user}`),
`GET /api/v1/users/me`, `POST /api/v1/admin/users/{user}/roles`, the CLI
`--role` parameter, and `RoleMapping` API payloads.

**Response enum**: the three values form a response enum
(`docs/api-spec.md`, Response Enums), so adding a role is a new value of the
response enum. The OpenAPI document publishes them as the `enum` of every
response field and request member whose values are role values, and of the
`role` filters (`docs/api-spec.md`, Enum Filter Validation).

**Deterministic ordering**: any response array of role values (e.g.,
the `roles` of `GET /api/v1/users/me` and of the user directory entry) is
ordered alphabetically by the wire-format string. Any response array of role
*assignment* objects that additionally carries an origin (e.g., the `roles`
of the complete user profile returned by `GET /api/v1/admin/users/{user}`,
each with `role`, `group_name`, `assigned_by`, `created_at`) is
ordered alphabetically by the wire-format role value, then by
`group_name`, then by `id` — deterministic regardless of assignment
order or database physical order.

## Role Origins and Coexistence

A user can acquire a role from two independent sources (origins):

- **Manual** (`group_name = '_manual'`): assigned by an admin via CLI
  or API through `user_service.update_roles()`. Removable by an admin
  through the same operation, subject to the self-Admin guard in Business
  Rule 1.
- **Externally-derived** (`group_name = <group name>`): derived from external group
  membership during external sync. Managed exclusively by the sync process
  — cannot be removed **per-user** via the API (only via role mapping deletion or external sync reconciliation). Manual role operations
  never insert, delete, or mutate these rows; the rows are only observed for
  effective-role evaluation, the self-Admin guard, and assignment
  eligibility.
  See `docs/features/identity/identity-provisioning.md`.

External groups can be mapped to `restricted_analyst` via `RoleMapping`. This
is a valid use case — for example, users who should perform ticket
operations but must not access embargoed (confidential) data. Such users can
be the assignee of non-confidential Tickets (Business Rule 10). The admin
is responsible for ensuring the mapping is intentional.

### Coexistence Rules

1. The same role can be held by a user from multiple origins
   simultaneously. Each origin creates a distinct `UserRole` record
   (unique constraint: `user_id, role, group_name`).
2. **Manual assignment when role already exists via external sync**: creates a new
   `UserRole` record with `group_name = '_manual'`. The user now holds
   the role from both sources. If the external group is later revoked, only
    the externally-derived record (identified by its `group_name` value) is removed — the manual assignment persists.
3. **External derivation when role already exists manually**: the external sync
   creates a new `UserRole` record with the external group's `group_name`.
   The user now holds the role from both sources. If the admin later
   removes the manual assignment, only the `_manual` record is removed
   — the externally-derived assignment persists.
4. A role is effectively held as long as **at least one** `UserRole`
   record exists for that `(user_id, role)` pair, regardless of origin.
5. Removing a manual role never affects externally-derived records; removing an
   externally-derived role (via sync) never affects manual records. The two
   lifecycles are fully independent.

## Cross-references

- `docs/features/tickets/tickets.md` — confidentiality rules, status transitions
- `docs/features/tickets/ticket-mutations.md` — service-layer mutation contracts
- `docs/features/identity/authentication.md` — authenticated principal,
  authentication dependencies, and the capabilities of the current user (Get
  Current User)
- `docs/features/identity/identity-provisioning.md` — external sync, role mappings
- `docs/features/identity/user-service.md` — centralized user lifecycle operations
- `docs/data-model.md` — Role enum, UserRole table
- `docs/api-spec.md` — API authorization conventions
- `docs/conventions.md` — FastAPI implementation conventions
