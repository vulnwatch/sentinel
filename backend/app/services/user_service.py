"""User identifier resolution, lifecycle, and role queries.

See `docs/features/identity/user-service.md` for the authoritative contract
this module implements. `create_user()`, `update_user()`, and
`reactivate_user()` are the ticket-independent core of the centralized user
lifecycle service. `reset_password()` and `unlock_user()` provide password
reset and lockout-counter clearing. `update_roles()` owns manual
(`_manual`) role mutation, with the identity-owned Ticket unassignment of
every assignment that a role removal leaves ineligible
(`docs/features/identity/rbac.md`, Business Rule 10); `update_user()`
likewise unassigns a User that becomes a bot account.
`deactivate_user()` revokes API keys, invalidates Sessions, marks the User
inactive, and unassigns active Tickets in one caller-owned transaction;
`get_deactivation_impact()` is its read-only advisory preview. The bulk
role-mapping operations (`sync_role_mapping()`,
`delete_role_mapping_roles()`) belong to the deferred external
provisioning (`docs/features/identity/identity-provisioning.md`) and are
not implemented. `resolve_user_identifier()` and `get_user_roles()` back
the shared authentication/authorization dependencies. `list_users()` and
`get_user()` provide the paginated list and detail reads behind both the
user directory and the administrator complete-profile reads;
`get_user_by_username()` is the username-only profile read used by CLI
commands.

Module-level defaults (`docs/conventions.md`, Function Specification
Completeness): every mutating function in this module participates in the
caller-owned transaction — it flushes when required and never commits or
rolls back (`docs/conventions.md`, Caller-Owned Service Transactions). Every
mutating function propagates the exceptions listed in its own docstring plus
any underlying database or `IdentityAuditLog.log_event()` exception. Read
functions are infallible except where documented, create no audit event, and
acquire no lock.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal
from uuid import UUID

import structlog
from email_validator import EmailNotValidError, validate_email
from pydantic import MISSING
from redis.exceptions import RedisError
from sqlalchemy import (
    ColumnElement,
    and_,
    delete,
    exists,
    func,
    nullslast,
    or_,
    select,
)
from sqlalchemy.exc import IntegrityError, NoResultFound
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from sqlalchemy.orm.interfaces import LoaderOption

from app.core.enums import (
    ACTIVE_TICKET_STATUSES,
    AssignmentEligibility,
    IdentityAuditEventType,
    Role,
    SessionInvalidationReason,
    SortOrder,
    TicketAuditEventType,
    UserSortField,
    UserType,
)
from app.core.exceptions import ServiceError, UserNotFoundError
from app.core.passwords import PasswordValidationError, hash_password, validate_password
from app.core.permissions import role_to_wire
from app.core.usernames import USERNAME_PATTERN, is_reserved_username
from app.models.session import Session
from app.models.ticket import Ticket
from app.models.user import User
from app.models.user_role import UserRole
from app.services.api_key_service import count_non_revoked_keys, revoke_all_user_keys
from app.services.assignment_eligibility import (
    SCOPE_ALL_ROLES,
    TRIAGE_TICKET_ROLES,
    assignee_ineligibility,
)
from app.services.identity_audit_log import IdentityAuditLog
from app.services.local_auth_service import delete_login_attempts
from app.services.session_service import invalidate_user_sessions
from app.services.ticket_audit_log import TicketAuditLog

# Re-exported as this service's composable matching form (see
# `docs/features/identity/user-service.md`, `resolve_user_identifier()`).
# The builder lives in the leaf module so `BaseAuditLog` can reuse it
# without the `user_service` -> `identity_audit_log` -> `base_audit_log`
# import cycle.
from app.services.user_identifier import (
    user_identifier_condition as user_identifier_condition,
)

logger = structlog.get_logger(__name__)

# The three UNIQUE constraints on `user` that a conflicting create/update can
# violate (docs/data-model.md, User) — verified against the actual database
# (see the PR description for the verification note).
ConflictField = Literal["username", "email", "external_id"]

_CONSTRAINT_TO_FIELD: Final[frozendict[str, ConflictField]] = frozendict(
    {
        "user_username_key": "username",
        "user_email_key": "email",
        "user_external_id_key": "external_id",
    }
)

_CONFLICT_MESSAGES: Final[frozendict[ConflictField, str]] = frozendict(
    {
        "username": "Username already exists.",
        "email": "Email already exists.",
        "external_id": "External ID already exists.",
    }
)

_MANUAL_GROUP: Final = "_manual"
"""`UserRole.group_name` of manual role assignments
(`docs/features/identity/rbac.md`, Role Origins and Coexistence)."""

# Identity-owned system unassignment reasons (user-service.md, Private
# Helpers; ticket-audit-log.md, Canonical Automatic Comment Vocabulary).
# The reasons of the assignee eligibility observation (`inactive assignee`,
# `confidential ticket`) are deliberately absent.
LifecycleUnassignmentReason = Literal["user deactivated", "bot account"]
RoleRemovalReason = Literal[
    "role removed",
    "role removed by external sync",
    "role removed after role mapping deletion",
]
_LIFECYCLE_UNASSIGNMENT_REASONS: Final[frozenset[str]] = frozenset(
    {"user deactivated", "bot account"}
)
_ROLE_REMOVAL_REASONS: Final[frozenset[str]] = frozenset(
    {
        "role removed",
        "role removed by external sync",
        "role removed after role mapping deletion",
    }
)


class UserServiceError(ServiceError):
    """Base for all `user_service`-specific exceptions."""


class UserConflictError(UserServiceError):
    """A normalized username, email, or external ID is already in use.

    `conflict_field` identifies which uniqueness constraint was violated —
    never the conflicting value itself, to avoid enabling username or email
    enumeration through the response (see
    `docs/features/identity/user-service.md`, Service Exceptions).
    """

    def __init__(self, conflict_field: ConflictField) -> None:
        self.conflict_field = conflict_field
        super().__init__(_CONFLICT_MESSAGES[conflict_field])


class UsernameFormatError(UserServiceError):
    """A candidate username does not match the Username Format rules or is
    reserved.

    The message never includes the rejected value. Unreachable through the
    API in practice — the request schema already rejects a malformed
    username with the global 422 `VALIDATION_ERROR` response (see
    `docs/features/identity/user-service.md`, System-internal exceptions).
    """

    def __init__(self) -> None:
        super().__init__("Username format is invalid.")


class EmailFormatError(UserServiceError):
    """A candidate email fails `email-validator` format validation.

    The message never includes the rejected value. Unreachable through the
    API in practice for the same reason as `UsernameFormatError` — see
    `docs/features/identity/user-service.md`, System-internal exceptions.
    """

    def __init__(self) -> None:
        super().__init__("Email format is invalid.")


class ExternalUserPasswordError(UserServiceError):
    """A password was supplied for an external (`external_id IS NOT NULL`) user."""

    def __init__(self) -> None:
        super().__init__(
            "Cannot set password for external user. "
            "External users authenticate via SSO."
        )


class ExternalUserFieldReadOnlyError(UserServiceError):
    """An identity field managed by external sync was targeted by a human
    caller, or an external-provider-only field was targeted for a local user.

    See `docs/features/identity/user-service.md` (External User Data
    Ownership).
    """

    def __init__(self) -> None:
        super().__init__(
            "Cannot modify identity fields for external users. "
            "These fields are managed by the external identity provider."
        )


class ExternalUserStatusReadOnlyError(UserServiceError):
    """A human caller attempted to change an external user's active status:
    any reactivation, or the deactivation of an active external user.

    See `docs/features/identity/user-service.md` (External Active Status
    Ownership).
    """

    def __init__(self) -> None:
        super().__init__(
            "Cannot manually activate or deactivate an external user. "
            "Active status is managed by the external identity provider."
        )


class SelfRoleRemovalError(UserServiceError):
    """An authenticated actor's own role request would effectively delete
    their final Admin origin.

    See `docs/features/identity/user-service.md` (`update_roles()`,
    Business Rule 2). The message never echoes request input.
    """

    def __init__(self) -> None:
        super().__init__("Cannot remove your own final admin role.")


class SelfDeactivationError(UserServiceError):
    """An authenticated actor attempted to deactivate their own active
    account.

    See `docs/features/identity/user-service.md` (`deactivate_user()`,
    Guard and no-op ordering). The message never echoes request input.
    """

    def __init__(self) -> None:
        super().__init__("Cannot deactivate your own account.")


USER_UNLOCK_REDIS_UNAVAILABLE_MESSAGE: Final = (
    "Account could not be unlocked because Redis is unavailable."
)
"""Fixed message of `UserUnlockRedisUnavailableError` and the 503 detail of
Unlock User (`docs/features/identity/user-management.md`)."""


class UserUnlockRedisUnavailableError(UserServiceError):
    """The lockout counter deletion of `unlock_user()` raised `RedisError`
    or its completion is uncertain.

    Maps to `503 REDIS_UNAVAILABLE` (`docs/features/identity/user-service.md`,
    Service Exceptions). The message is fixed and never contains the Redis
    exception text, the username, or the Redis key. It does not prove that
    the counter still exists: a timed-out deletion may have been applied.
    """

    def __init__(self) -> None:
        super().__init__(USER_UNLOCK_REDIS_UNAVAILABLE_MESSAGE)


@dataclass(frozen=True)
class DeactivationResult:
    """Data returned by `deactivate_user()`.

    See `docs/features/identity/user-service.md` (Mutation Result Types).
    `deactivated` is `true` only when the invocation performed the effective
    `active → inactive` transition and `false` for an already-inactive or
    concurrent-loser no-op. `invalidated_session_ids` is empty on a no-op and
    otherwise carries the identifiers for the post-commit
    `session_service.purge_session_cache()`. The flag is a service result
    field only; the HTTP payload does not expose it.
    """

    user: User
    deactivated: bool
    invalidated_session_ids: list[UUID]


@dataclass(frozen=True)
class DeactivationImpact:
    """Data returned by `get_deactivation_impact()`.

    See `docs/features/identity/user-service.md`
    (`get_deactivation_impact()`). When `already_inactive` is true every
    other field is zeroed. The counts are what a deactivation would affect
    at observation time: non-revoked API keys (including expired ones),
    active Sessions, and active-status assigned Tickets.
    """

    already_inactive: bool
    is_last_active_admin: bool
    api_keys_count: int
    sessions_count: int
    tickets_count: int


@dataclass(frozen=True)
class PasswordResetResult:
    """Data returned by `reset_password()` for the caller's post-commit phase.

    See `docs/features/identity/user-service.md` (Mutation Result Types).
    `username` is the stored normalized username needed for the post-commit
    lockout-counter cleanup (`clear_login_attempts()`); `invalidated_session_ids`
    is passed to `session_service.purge_session_cache()`.
    """

    user: User
    invalidated_session_ids: list[UUID]
    username: str


@dataclass(frozen=True)
class UserUpdateResult:
    """Data returned by `update_user()`.

    See `docs/features/identity/user-service.md` (Mutation Result Types).
    `changed_fields` is the deterministic sequence of field names effectively
    changed by one invocation relative to the locked-current row, in the fixed
    order `username`, `email`, `full_name`, `bot`, `manager_id`, `synced_at`.
    An empty sequence is a no-op: no field was persisted and no audit event
    was created.
    """

    user: User
    changed_fields: list[str]


@dataclass(frozen=True)
class ReactivationResult:
    """Data returned by `reactivate_user()`.

    See `docs/features/identity/user-service.md` (Mutation Result Types).
    `reactivated` is `true` only when the invocation performed the effective
    `inactive → active` transition and `false` for an already-active no-op.
    """

    user: User
    reactivated: bool


@dataclass(frozen=True)
class RoleUpdateResult:
    """Data returned by `update_roles()`.

    See `docs/features/identity/user-service.md` (Mutation Result Types).
    `added_roles` and `removed_roles` list exactly the `_manual` `UserRole`
    rows inserted and deleted by one invocation, each ordered by wire-format
    role value — not the difference of effective roles across all origins.
    Both are empty for a no-op.
    """

    user: User
    added_roles: list[Role]
    removed_roles: list[Role]


@dataclass(frozen=True)
class UserPage:
    """A page of `User` rows returned by `list_users()`, with `roles` and
    `manager` eagerly loaded for direct profile serialization."""

    items: list[User]
    total: int
    page: int
    per_page: int


async def get_user_by_id(session: AsyncSession, user_id: UUID) -> User | None:
    """Return the `User` row for `user_id`, or ``None`` if no row exists.

    A trivial single-row PK lookup used by the authentication boundary
    (`get_current_user`) to load the already-resolved `user_id` from a
    validated JWT or API key, keeping all ORM queries in the Service
    layer per `docs/architecture.md` (Backend Layer Architecture).

    Q6: propagates any underlying database exception.  Never raises
    `UserNotFoundError` — the caller decides how to react to ``None``.
    """
    return await session.get(User, user_id)


async def resolve_user_identifier(session: AsyncSession, identifier: str) -> User:
    """Resolve a UUID-or-username identifier to its `User` row.

    Q1: `identifier` is the raw path/query/body value supplied by a
    caller — see `docs/api-spec.md` (User Identifier Resolution).

    Q3: if `identifier` is a UUID in the hyphenated form, look up
    `User.id`; otherwise look up the exact stored `username`
    (case-sensitive), through
    `user_identifier_condition()`. Returns the matching row without
    loading response-specific relationships (roles, manager) — callers
    needing those load them explicitly. Deterministic for a fixed
    database snapshot.

    Q6: raises `UserNotFoundError` when no row matches either lookup.
    Propagates any underlying database exception.
    """
    result = await session.execute(
        select(User).where(user_identifier_condition(identifier))
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()
    return user


async def get_user_roles(session: AsyncSession, user_id: UUID) -> list[Role]:
    """Return the distinct `Role` values currently held by `user_id`.

    Q1: `user_id` identifies the user; the caller has already resolved
    it (e.g. via `resolve_user_identifier()` or a validated JWT/API-key
    principal) — an unknown `user_id` is not an error here, it simply
    yields an empty list.

    Q3: queries every `UserRole` row for `user_id` (regardless of
    `group_name`/origin — a role held from multiple origins still
    counts once) and returns the distinct `Role` values. Used by
    `require_capability()` to union capabilities on every request, so
    role changes take effect on the immediately following request (see
    `docs/features/identity/rbac.md`, Permission Checking).

    Q6: propagates any underlying database exception. Infallible
    otherwise — never raises `UserNotFoundError` (an unknown or
    role-less user simply has zero roles).
    """
    result = await session.execute(
        select(UserRole.role).where(UserRole.user_id == user_id).distinct()
    )
    return [Role(value) for value in result.scalars().all()]


def _user_sort_clauses(
    sort_by: UserSortField, sort_order: SortOrder
) -> list[ColumnElement[Any]]:
    """Deterministic ORDER BY clauses: the requested field plus the
    primary-key tiebreaker in the same direction (`docs/api-spec.md`,
    Deterministic Pagination Ordering). `full_name` NULLs sort last in
    both directions (`docs/features/identity/user-management.md`, List
    Users); the other three fields are never NULL, so `nullslast()` is a
    no-op there.

    `sort_by=created_at` is translated to `User.id` alone: `id` is a
    UUIDv7 value, so it is monotonically time-ordered and reproduces
    `created_at` ordering while querying the primary-key index directly
    instead of the separate `created_at` column (`docs/conventions.md`,
    SQLAlchemy Conventions). The API contract is unchanged — `created_at`
    remains a valid `sort_by` value and the tiebreaker is redundant with
    the sort column itself, so it is omitted.
    """
    if sort_by is UserSortField.CREATED_AT:
        return [User.id.asc()] if sort_order is SortOrder.ASC else [User.id.desc()]
    column = {
        UserSortField.USERNAME: User.username,
        UserSortField.FULL_NAME: User.full_name,
        UserSortField.EMAIL: User.email,
    }[sort_by]
    if sort_order is SortOrder.ASC:
        return [nullslast(column.asc()), User.id.asc()]
    return [nullslast(column.desc()), User.id.desc()]


def _holds_any_role(roles: frozenset[Role]) -> ColumnElement[bool]:
    """`EXISTS` a `UserRole` row of the user, of any origin, whose role is
    in `roles`; a role held from several origins never duplicates the
    user row."""
    return exists().where(
        UserRole.user_id == User.id,
        UserRole.role.in_(sorted(role.value for role in roles)),
    )


def _assignment_eligibility_condition(
    values: list[AssignmentEligibility],
) -> ColumnElement[bool]:
    """The users whose assignment eligibility is one of `values` (OR).

    The SQL form of `assignment_eligibility.assignment_eligibility()`
    (`docs/features/identity/user-service.md`, `list_users()`): eligible
    for a non-confidential Ticket means active, not a bot account, and a
    role in `TRIAGE_TICKET_ROLES`; `ALL` additionally needs a role in
    `SCOPE_ALL_ROLES`, which can be another row than the first. Access
    grants and package maintainership are never consulted.
    """
    eligible = and_(
        User.active.is_(True),
        User.bot.is_(False),
        _holds_any_role(TRIAGE_TICKET_ROLES),
    )
    scope_all = _holds_any_role(SCOPE_ALL_ROLES)
    by_value: dict[AssignmentEligibility, ColumnElement[bool]] = {
        AssignmentEligibility.ALL: and_(eligible, scope_all),
        AssignmentEligibility.NON_CONFIDENTIAL: and_(eligible, ~scope_all),
        AssignmentEligibility.NONE: ~eligible,
    }
    return or_(*(by_value[value] for value in dict.fromkeys(values)))


def user_search_condition(search: str) -> ColumnElement[bool]:
    """Build the user search condition of the user directory.

    Category B query builder: the single owner of the search of List
    Users (`docs/features/identity/user-management.md`, List Users;
    `docs/features/identity/user-service.md`, `list_users()`), in the
    composable form that `list_users()` and a consumer listing users in
    its own statement, such as `ticket_service.list_ticket_assignees()`,
    both apply, so that a term finds the same users in every read.

    Q1: `search` is the term as the caller supplied it.

    Q3: matches a user whose `username`, `email`, or `full_name` contains
    `search` as a case-insensitive substring (SQL `ILIKE '%search%'`, OR
    across the three fields). Builds an expression only: performs no I/O.

    Q6: infallible.
    """
    pattern = f"%{search}%"
    return or_(
        User.username.ilike(pattern),
        User.email.ilike(pattern),
        User.full_name.ilike(pattern),
    )


async def list_users(
    session: AsyncSession,
    *,
    search: str | None = None,
    user_type: UserType | None = None,
    active: bool | None = None,
    roles: list[Role] | None = None,
    has_role: bool | None = None,
    assignment_eligibility: list[AssignmentEligibility] | None = None,
    page: int = 1,
    per_page: int = 20,
    sort_by: UserSortField = UserSortField.USERNAME,
    sort_order: SortOrder = SortOrder.ASC,
) -> UserPage:
    """Return one page of users for the directory and administrator lists.

    Q1: `search` is a case-insensitive substring matched against
    `username`, `email`, and `full_name` (OR); `user_type` restricts to
    local (`external_id IS NULL`) or external (`external_id IS NOT
    NULL`) users; `roles`, when non-empty, restricts to users holding at
    least one of the given roles (OR, via an `EXISTS` subquery — a role
    held from multiple origins never duplicates the user row or the
    total); `has_role` additionally restricts to users with at least one
    role (`True`) or none (`False`); `assignment_eligibility`, when
    non-empty, restricts to users whose assignment eligibility is one of
    the given values (OR; `docs/features/identity/rbac.md`, Assignment
    Eligibility Wire Format). All provided filter categories combine with
    AND
    (`docs/features/identity/user-management.md`, List Users (Admin));
    the directory read (List Users) passes no `user_type` and never sorts
    by `created_at`. `page`/`per_page`/`sort_by`/`sort_order` have
    already passed API schema validation.

    Q3: returns `UserPage(items, total, page, per_page)` with `roles`
    and `manager` eagerly loaded on every item, ordered per `sort_by`/
    `sort_order` with the deterministic `User.id` tiebreaker and
    `full_name` NULL-last placement. An out-of-range page returns an
    empty `items` list with the correct `total`. No row lock or audit
    event is created.

    Q6: propagates any underlying database exception. Infallible
    otherwise.
    """
    conditions: list[ColumnElement[bool]] = []
    if search:
        conditions.append(user_search_condition(search))
    if user_type is not None:
        conditions.append(
            User.external_id.is_not(None)
            if user_type is UserType.EXTERNAL
            else User.external_id.is_(None)
        )
    if active is not None:
        conditions.append(User.active.is_(active))
    if roles:
        conditions.append(
            exists().where(
                UserRole.user_id == User.id,
                UserRole.role.in_([role.value for role in roles]),
            )
        )
    if has_role is not None:
        role_exists = exists().where(UserRole.user_id == User.id)
        conditions.append(role_exists if has_role else ~role_exists)
    if assignment_eligibility:
        conditions.append(_assignment_eligibility_condition(assignment_eligibility))

    total = (
        await session.execute(select(func.count()).select_from(User).where(*conditions))
    ).scalar_one()

    data_query = (
        select(User)
        .where(*conditions)
        .options(*_profile_relationship_options())
        .order_by(*_user_sort_clauses(sort_by, sort_order))
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    items = list((await session.execute(data_query)).scalars().all())
    return UserPage(items=items, total=total, page=page, per_page=per_page)


async def get_user(session: AsyncSession, identifier: str) -> User:
    """Return the complete profile for a UUID-or-username identifier.

    Q1: `identifier` is the raw path value supplied by a caller — see
    `docs/api-spec.md` (User Identifier Resolution).

    Q3: resolves `identifier` via `resolve_user_identifier()`, then
    returns the matching `User` with `roles` and `manager` eagerly
    loaded for the complete user profile
    (`docs/features/identity/user-management.md`, Get User (Admin)); the
    directory read (Get User) serializes only its entry from it.

    Q6: propagates `UserNotFoundError` when `identifier` resolves to no
    user, and any underlying database exception.
    """
    user = await resolve_user_identifier(session, identifier)
    return await _load_user_profile(session, user.id)


async def get_user_by_username(session: AsyncSession, username: str) -> User:
    """Return the complete profile for a username, never resolving a UUID.

    Q1: `username` is the raw value an operator supplied to a CLI command
    (`docs/conventions.md`, CLI Conventions — Username normalization and
    resolution). It is trimmed and lowercased here; no format validation
    is applied, so a value that cannot be a stored username matches no row.

    Q3: looks up the `User` whose stored `username` equals the normalized
    value exactly and returns it with `roles` and `manager` eagerly loaded,
    the same profile as `get_user()`. The value is never parsed as a UUID:
    a user's UUID matches no row, since Username Format reserves the
    hyphenated UUID form (`docs/features/identity/user-service.md`,
    `get_user_by_username()`).

    Q6: raises `UserNotFoundError` when no user has that username.
    Propagates any underlying database exception.
    """
    normalized = username.strip().lower()
    user_id = (
        await session.execute(select(User.id).where(User.username == normalized))
    ).scalar_one_or_none()
    if user_id is None:
        raise UserNotFoundError()
    return await _load_user_profile(session, user_id)


async def get_deactivation_impact(
    session: AsyncSession,
    user_id: UUID,
    *,
    acting_user_id: UUID | None,
) -> DeactivationImpact:
    """Preview what `deactivate_user()` would affect for one User.

    Q1: `user_id` identifies the target; `acting_user_id` is the
    authenticated administrator for API callers and `None` for CLI and
    other system callers, which are exempt from the external-status and
    self guards.

    Q2 (classified in the same order as `deactivate_user()`): a missing
    target raises `UserNotFoundError`; an already-inactive target, local or
    external, returns the zeroed result without evaluating the guards below
    or reading any counted resource; an active external target with an
    actor UUID raises `ExternalUserStatusReadOnlyError`; an active
    self-target raises `SelfDeactivationError`.

    Q3: reads the target without a lock, then observes, each in its own
    query: non-revoked API keys including expired ones
    (`api_key_service.count_non_revoked_keys()`), active Sessions, Tickets
    in `New`, `Analysis`, or `Analyzed` assigned to the target, and whether
    the target holds Admin through any origin while no other active User
    does. The values are independent advisory observations, not one
    snapshot (user-service.md, `get_deactivation_impact()`, Advisory
    consistency). Explicit Ticket grants and package-maintainer rows are
    never observed: deactivation retains them.

    Q4: none — no audit event, database mutation, reservation, or Redis
    operation.

    Q5: read-only and repeatable; nothing is remembered between calls.

    Q6: propagates `UserNotFoundError`, `ExternalUserStatusReadOnlyError`,
    `SelfDeactivationError`, and any database or
    `count_non_revoked_keys()` exception unchanged.
    """
    user = (
        await session.execute(
            select(User)
            .where(User.id == user_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()

    if not user.active:
        return DeactivationImpact(
            already_inactive=True,
            is_last_active_admin=False,
            api_keys_count=0,
            sessions_count=0,
            tickets_count=0,
        )

    if user.external_id is not None and acting_user_id is not None:
        raise ExternalUserStatusReadOnlyError()
    if acting_user_id is not None and acting_user_id == user.id:
        raise SelfDeactivationError()

    api_keys_count = await count_non_revoked_keys(session, user.id)
    sessions_count = (
        await session.execute(
            select(func.count())
            .select_from(Session)
            .where(Session.user_id == user.id, Session.is_active.is_(True))
        )
    ).scalar_one()
    tickets_count = (
        await session.execute(
            select(func.count())
            .select_from(Ticket)
            .where(
                Ticket.assignee_id == user.id,
                Ticket.status.in_(ACTIVE_TICKET_STATUSES),
            )
        )
    ).scalar_one()
    other_active_admin = (
        select(UserRole.user_id)
        .join(User, User.id == UserRole.user_id)
        .where(
            UserRole.role == Role.ADMIN.value,
            UserRole.user_id != user.id,
            User.active.is_(True),
        )
    )
    is_last_active_admin = (
        await session.execute(
            select(
                exists().where(
                    UserRole.user_id == user.id, UserRole.role == Role.ADMIN.value
                )
                & ~exists(other_active_admin)
            )
        )
    ).scalar_one()

    return DeactivationImpact(
        already_inactive=False,
        is_last_active_admin=is_last_active_admin,
        api_keys_count=api_keys_count,
        sessions_count=sessions_count,
        tickets_count=tickets_count,
    )


def _normalize_username(username: str) -> str:
    """Trim, lowercase, and validate `username` against the Username Format.

    Raises `UsernameFormatError` for a value that is empty after trimming,
    exceeds 64 characters, does not start with a letter, contains any
    character outside `[a-z0-9._-]`, or is reserved.
    """
    normalized = username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(normalized) or is_reserved_username(normalized):
        raise UsernameFormatError()
    return normalized


def _normalize_and_validate_email(email: str) -> str:
    """Trim, fully lowercase, and format-validate `email`.

    The entire string — local part and domain alike — is lowercased before
    validation and before being returned (`docs/data-model.md`, `User.email`:
    stored as lowercase). `email-validator` is used for format validation
    only (`check_deliverability=False`, no DNS lookup); its own
    `.normalized` result is intentionally discarded because it lowercases
    only the domain, preserving local-part case per RFC convention — see
    `docs/features/identity/user-service.md`, `create_user()` step 2.

    Raises `EmailFormatError` when the fully-lowercased value is not a
    syntactically valid email address.
    """
    normalized = email.strip().lower()
    try:
        validate_email(normalized, check_deliverability=False)
    except EmailNotValidError as exc:
        raise EmailFormatError() from exc
    return normalized


def _conflict_field(exc: IntegrityError) -> ConflictField | None:
    """Whether `exc` originates from one of the three UNIQUE constraints
    on `user` (username, email, external ID), and which one.

    Inspects the underlying DBAPI exception's `constraint_name` (populated
    by asyncpg for integrity constraint violations) rather than matching on
    message text, so an unrelated integrity error (e.g. a foreign key
    violation on `manager_id`) is never misclassified as a conflict.
    The raw `asyncpg.exceptions.PostgresError` that carries
    `constraint_name` is read through SQLAlchemy's public
    `DBAPIError.driver_exception`, which resolves the asyncpg dialect's
    emulated DBAPI wrapper (mirrors `api_key_service._is_name_conflict()`).
    """
    constraint_name = getattr(exc.driver_exception, "constraint_name", None)
    if isinstance(constraint_name, str):
        return _CONSTRAINT_TO_FIELD.get(constraint_name)
    return None


async def _username_taken(
    session: AsyncSession, username: str, exclude_user_id: UUID | None
) -> bool:
    """Whether a user other than `exclude_user_id` already has `username`."""
    filters: list[ColumnElement[bool]] = [User.username == username]
    if exclude_user_id is not None:
        filters.append(User.id != exclude_user_id)
    result = await session.execute(select(User.id).where(*filters))
    return result.scalar_one_or_none() is not None


async def _email_taken(
    session: AsyncSession, email: str, exclude_user_id: UUID | None
) -> bool:
    """Whether a user other than `exclude_user_id` already has `email`."""
    filters: list[ColumnElement[bool]] = [User.email == email]
    if exclude_user_id is not None:
        filters.append(User.id != exclude_user_id)
    result = await session.execute(select(User.id).where(*filters))
    return result.scalar_one_or_none() is not None


async def _external_id_taken(
    session: AsyncSession, external_id: UUID, exclude_user_id: UUID | None
) -> bool:
    """Whether a user other than `exclude_user_id` already has `external_id`.

    `exclude_user_id` mirrors `_username_taken()`'s/`_email_taken()`'s
    signature for consistency. It is currently always `None` in practice:
    `external_id` is immutable after creation (no `update_user()` parameter
    changes it — see External User Data Ownership), so no caller today
    needs to exclude a user from its own uniqueness check. Kept
    non-`None`-capable for a future update path.
    """
    filters: list[ColumnElement[bool]] = [User.external_id == external_id]
    if exclude_user_id is not None:
        filters.append(User.id != exclude_user_id)
    result = await session.execute(select(User.id).where(*filters))
    return result.scalar_one_or_none() is not None


def _audit_bool(value: bool) -> str:
    """The `bot_changed` value format: `"true"` or `"false"`
    (identity-audit-log.md, IdentityAuditEventType Enum)."""
    return "true" if value else "false"


async def _resolve_username(session: AsyncSession, user_id: UUID | None) -> str | None:
    """Return the stored username for `user_id`, or `None` if `user_id`
    is `None`. Used to build `manager_changed`'s human-readable
    old/new values from `manager_id` UUIDs."""
    if user_id is None:
        return None
    result = await session.execute(select(User.username).where(User.id == user_id))
    return result.scalar_one_or_none()


def _profile_relationship_options() -> tuple[LoaderOption, ...]:
    """Eager loads for the complete user profile: `roles` with each role's
    assigning user (`roles[].assigned_by`) and `manager`
    (`docs/features/identity/user-management.md`, Get User (Admin))."""
    return (
        selectinload(User.roles).selectinload(UserRole.assigning_user),
        selectinload(User.manager),
    )


async def _find_user_profile(session: AsyncSession, user_id: UUID) -> User | None:
    """Select one `User` with the complete profile's relationships eagerly
    populated, or `None` when no User has `user_id`.

    An identity-map copy of the User first has only `roles` and `manager`
    expired, so the eager loaders repopulate them from the database and a
    profile read after a flushed mutation never serves a stale collection
    or manager. Callers flush before loading.

    The statement deliberately does not use `populate_existing`: the nested
    load of the role assigners inherits it, and a role assigned by the
    profile's own User (an administrator changing their own roles) would
    then repopulate the root User from that nested load and reset its
    just-loaded `roles` and `manager` to unloaded, so serialization would
    attempt a lazy load (issue #1458).
    """
    cached = session.identity_map.get(session.identity_key(User, user_id))
    if cached is not None:
        session.expire(cached, ["roles", "manager"])
    statement = (
        select(User).where(User.id == user_id).options(*_profile_relationship_options())
    )
    return (await session.execute(statement)).scalar_one_or_none()


async def _load_user_profile(session: AsyncSession, user_id: UUID) -> User:
    """Load one existing `User` with `roles` (and their assigning users) and
    `manager` eagerly populated, for API profile serialization after a
    lifecycle mutation (see `docs/features/identity/user-service.md`,
    Mutation Result Types)."""
    user = await _find_user_profile(session, user_id)
    if user is None:
        raise NoResultFound(f"No User with id {user_id}")
    return user


async def create_user(
    session: AsyncSession,
    *,
    username: str,
    email: str,
    full_name: str | None = None,
    active: bool = True,
    external_id: UUID | None = None,
    manager_id: UUID | None = None,
    password: str | None = None,
    roles: list[tuple[Role, str]] | None = None,
    bot: bool = False,
    acting_user_id: UUID | None,
) -> User:
    """Create a new `User` with optional initial roles.

    Q1: `username`/`email` are the raw candidate values (normalized here);
    `external_id` is the external provider's stable UUID (`None` for a local
    user); `password` is the plaintext password, required for a local user
    and forbidden for an external one (hashed here, never persisted or
    logged in plaintext); `roles` is an optional list of `(role,
    group_name)` pairs for initial role assignment; `bot` is the bot marker
    (`docs/features/identity/user-management.md`, Bot Accounts), allowed for
    local and external users; `acting_user_id` is the audit actor (`None`
    for CLI/external-sync system callers).

    Q2 (guards, in this order): invalid `username` format raises
    `UsernameFormatError`; invalid `email` format raises `EmailFormatError`;
    `external_id` and `password` both provided raises
    `ExternalUserPasswordError`; `external_id` is `None` and `password` is
    `None` raises `PasswordValidationError`; `external_id` is `None` and
    `manager_id` is provided raises `ExternalUserFieldReadOnlyError`
    (`manager_id` has no source of truth for local users — see External
    User Data Ownership); a normalized `username`, `email`, or `external_id`
    already in use raises `UserConflictError` (both as a sequential
    pre-check here and, when concurrently lost, via the UNIQUE constraints
    below); an out-of-policy `password` length raises
    `PasswordValidationError`.

    Q3: normalizes `username` (trim, lowercase) and `email` (trim, fully
    lowercase — see `_normalize_and_validate_email()`). Validates the
    guards above in order. Hashes `password` via `hash_password()` off the
    event loop (`asyncio.to_thread()`) — bcrypt is CPU-bound and must never
    block the event loop (see `docs/features/identity/local-authentication.md`).
    Inserts the `User` row inside a `SAVEPOINT` (`session.begin_nested()`)
    so a concurrent same-value winner's `IntegrityError` on one of the three
    UNIQUE constraints can be translated to `UserConflictError` without
    discarding other pending work in the caller's transaction. Sets
    `synced_at = datetime.now(UTC)` when `external_id` is provided,
    otherwise `None`. For each `(role, group_name)` pair in `roles`,
    deduplicated by exact pair (only one `UserRole` per unique pair — same
    idempotency as `update_roles()`), creates the `UserRole` with
    `assigned_by = acting_user_id` and one `role_added` event
    (`detail = None` for `group_name == "_manual"`; otherwise
    `detail = {"source": "external_sync", "mapping": group_name}`). Then
    creates one `user_created` event (`new_value` = the created user's
    username; `detail = {"source": "external_sync"}` when `external_id` is
    provided, otherwise `None` — a creation with `external_id` set is
    always performed by external sync per the External User Data Ownership
    contract). Flushes every mutation and audit event, then returns the
    created `User` with `roles` and `manager` eagerly loaded.

    Q4: creates exactly one `user_created` event plus one `role_added`
    event per deduplicated initial role, all in this transaction. The
    initial `bot` value creates no `bot_changed` event.

    Q5: not idempotent. Repeating a successful creation with the same
    normalized username, email, or external ID raises `UserConflictError`
    and creates no additional record.

    Q6: propagates `UsernameFormatError`, `EmailFormatError`,
    `ExternalUserPasswordError`, `PasswordValidationError`,
    `ExternalUserFieldReadOnlyError`, `UserConflictError`, and any
    underlying database or audit-service exception not translated above.
    """
    normalized_username = _normalize_username(username)
    normalized_email = _normalize_and_validate_email(email)

    if external_id is not None and password is not None:
        raise ExternalUserPasswordError()
    if external_id is None and password is None:
        raise PasswordValidationError("Password is required for local users.")

    if external_id is None and manager_id is not None:
        raise ExternalUserFieldReadOnlyError()

    if await _username_taken(session, normalized_username, None):
        raise UserConflictError("username")
    if await _email_taken(session, normalized_email, None):
        raise UserConflictError("email")
    if external_id is not None and await _external_id_taken(session, external_id, None):
        raise UserConflictError("external_id")

    password_hash: str | None = None
    if password is not None:
        validate_password(password)
        password_hash = await asyncio.to_thread(hash_password, password)

    new_user = User(
        username=normalized_username,
        email=normalized_email,
        full_name=full_name,
        active=active,
        bot=bot,
        external_id=external_id,
        manager_id=manager_id,
        password_hash=password_hash,
        synced_at=datetime.now(UTC) if external_id is not None else None,
    )

    try:
        async with session.begin_nested():
            session.add(new_user)
            await session.flush()
    except IntegrityError as exc:
        field = _conflict_field(exc)
        if field is None:
            raise
        raise UserConflictError(field) from exc

    deduped_roles: dict[tuple[Role, str], None] = {}
    for role, group_name in roles or []:
        deduped_roles.setdefault((role, group_name), None)

    for role, group_name in deduped_roles:
        session.add(
            UserRole(
                user_id=new_user.id,
                role=role.value,
                group_name=group_name,
                assigned_by=acting_user_id,
            )
        )
    await session.flush()

    for role, group_name in deduped_roles:
        is_manual = group_name == "_manual"
        await IdentityAuditLog.log_event(
            session,
            event_type=IdentityAuditEventType.ROLE_ADDED,
            user_id=acting_user_id,
            target_user_id=new_user.id,
            new_value=role_to_wire(role),
            detail=None
            if is_manual
            else {"source": "external_sync", "mapping": group_name},
        )

    await IdentityAuditLog.log_event(
        session,
        event_type=IdentityAuditEventType.USER_CREATED,
        user_id=acting_user_id,
        target_user_id=new_user.id,
        new_value=new_user.username,
        detail={"source": "external_sync"} if external_id is not None else None,
    )

    return await _load_user_profile(session, new_user.id)


async def update_user(
    session: AsyncSession,
    user_id: UUID,
    *,
    acting_user_id: UUID | None,
    username: str | MISSING = MISSING,
    email: str | MISSING = MISSING,
    full_name: str | MISSING | None = MISSING,
    bot: bool | MISSING = MISSING,
    manager_id: UUID | MISSING | None = MISSING,
    synced_at: datetime | MISSING | None = MISSING,
) -> UserUpdateResult:
    """Update mutable identity fields and the bot marker of an existing `User`.

    Q1: `user_id` identifies the target; `acting_user_id` is the audit actor
    (`None` for CLI/external-sync system callers). Every other field
    defaults to `MISSING` (`docs/conventions.md`, Omitted Values), which
    leaves it unchanged; an explicit `None` clears a nullable field.
    `username`, `email`, and `bot` exclude `None` from their types entirely
    — a caller passing `None` violates the type contract and is caught by
    static type checking, not a runtime guard.

    Q2 (guards, in this order): missing `user_id` raises `UserNotFoundError`;
    a human caller (`acting_user_id is not None`) targeting an external user
    (`external_id IS NOT NULL`) raises `ExternalUserFieldReadOnlyError` for
    the entire operation; `manager_id` or `synced_at` provided (not
    `MISSING`) for a local user (`external_id IS NULL`) raises
    `ExternalUserFieldReadOnlyError` (see External User Data Ownership);
    invalid `username` format raises `UsernameFormatError`; invalid `email`
    format raises `EmailFormatError`; a normalized `username` or `email`
    already used by a different user raises `UserConflictError` (both as a
    sequential pre-check and, when concurrently lost, via the UNIQUE
    constraints below).

    Q3: acquires `SELECT ... FOR NO KEY UPDATE` on the target `User` as the
    first database operation (`populate_existing=True` refreshes any stale
    identity-map state after waiting for the lock). The mode conflicts with
    the `FOR SHARE` of every assignment path while staying compatible with
    foreign-key `FOR KEY SHARE` validation (`docs/conventions.md`,
    Cross-Domain Root Lock Order). Evaluates the guards above against the
    locked row. For each of `username`/`email`/
    `full_name`/`bot`/`manager_id`/`synced_at` whose requested value differs from
    the current stored value (using the normalized value for `username` and
    `email`), stages the change; a requested value equal to the current one is
    a no-op for that field (no write). Each
    changed field except `synced_at` also stages its audit event;
    `synced_at` is operational metadata and never produces an audit event
    (see Inactive User Management Principle). If no field was staged, this is
    a total no-op: returns `UserUpdateResult` with an empty `changed_fields`
    and the unchanged locked row (with `roles`/`manager` eagerly loaded)
    without issuing an UPDATE. When `bot` changes from `false` to `true`,
    unassigns the User from every `New`, `Analysis`, and `Analyzed` Ticket
    (`_unassign_active_tickets(..., "bot account")`: a bot account is
    eligible for no Ticket, rbac.md, Business Rule 10) while the User row
    is still unwritten, so the Ticket locks precede the row lock that a
    `username` or `email` write takes, which would conflict with the
    foreign-key validation of a transaction holding one of those Tickets;
    the Ticket events therefore record the pre-update username. A change
    to `false` unassigns and restores nothing. Then flushes every staged
    field inside a
    `SAVEPOINT`, so a concurrent same-value winner's `IntegrityError` on the
    username or email UNIQUE constraint is translated to `UserConflictError`.
    Then creates one `username_changed`/`email_changed`/`full_name_changed`/
    `bot_changed` event per changed field (`bot_changed` renders both values
    as `"true"` or `"false"`; `detail = {"source": "external_sync"}` when
    `external_id IS NOT NULL` — every mutation reaching this point for an
    external user is by construction performed by external sync, since
    guard 2 already blocks every human caller — otherwise `detail = None`),
    and one `manager_changed` event when `manager_id` changed (`user_id =
    None` always, per the intrinsically system-only contract in
    `docs/features/identity/identity-audit-log.md`; `old_value`/`new_value`
    are the previous/new manager's username, resolved via `_resolve_username()`,
    or `None`). An effective change of `email`, or of `bot` to `true`, also
    clears `avatar_url` in the same flush, without a changed field or an
    audit event (user-avatars.md, Invariants and Writers). Returns
    `UserUpdateResult` whose `user` carries `roles` and `manager` eagerly
    loaded.

    Q4: creates one event per effectively changed field among
    `username_changed`, `email_changed`, `full_name_changed`, `bot_changed`,
    `manager_changed`; zero events when every field is a no-op or omitted.
    `synced_at` never produces an audit event. A change of `bot` to `true`
    first creates one system Ticket `assignment` event (reason
    `bot account`) per cleared Ticket.

    Q5: conditionally idempotent. A request whose normalized values already
    match the stored state (or that omits every field) is a no-op and
    creates no audit event; only effective field changes are persisted and
    audited.

    Q6: propagates `UserNotFoundError`, `ExternalUserFieldReadOnlyError`,
    `UsernameFormatError`, `EmailFormatError`, `UserConflictError`, and any
    underlying database or audit-service exception not translated above.

    Q7: returns `UserUpdateResult(user, changed_fields)`, where
    `changed_fields` lists every effective change in the fixed order
    `username`, `email`, `full_name`, `bot`, `manager_id`, `synced_at`, and
    is empty for a no-op.
    """
    result = await session.execute(
        select(User)
        .where(User.id == user_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()

    is_external = user.external_id is not None

    if is_external and acting_user_id is not None:
        raise ExternalUserFieldReadOnlyError()
    if not is_external and (manager_id is not MISSING or synced_at is not MISSING):
        raise ExternalUserFieldReadOnlyError()

    sync_detail = {"source": "external_sync"} if is_external else None

    # Phase 1 — normalize, validate format, and pre-check uniqueness for
    # every field WITHOUT mutating `user` yet. `_username_taken()` and
    # `_email_taken()` each run a `session.execute()`, which triggers
    # SQLAlchemy autoflush; keeping `user` clean here ensures that call
    # cannot flush an earlier field's pending mutation. Actual mutation
    # is deferred to Phase 2, inside the SAVEPOINT below — `begin_nested()`
    # itself flushes any *already* pending dirty state before the SAVEPOINT
    # is established (see `SessionTransaction._take_snapshot()`), so any
    # mutation applied before entering that block would be flushed
    # unprotected by the SAVEPOINT, exactly like a mutation applied before
    # Phase 1. Only mutations applied *inside* the block are covered.
    pending_username: str | MISSING = MISSING
    if username is not MISSING:
        normalized_username = _normalize_username(username)
        if normalized_username != user.username:
            if await _username_taken(session, normalized_username, user_id):
                raise UserConflictError("username")
            pending_username = normalized_username

    pending_email: str | MISSING = MISSING
    if email is not MISSING:
        normalized_email = _normalize_and_validate_email(email)
        if normalized_email != user.email:
            if await _email_taken(session, normalized_email, user_id):
                raise UserConflictError("email")
            pending_email = normalized_email

    pending_full_name: str | MISSING | None = MISSING
    if full_name is not MISSING and full_name != user.full_name:
        pending_full_name = full_name

    pending_bot: bool | MISSING = MISSING
    if bot is not MISSING and bot != user.bot:
        pending_bot = bot

    pending_manager_id: UUID | MISSING | None = MISSING
    if manager_id is not MISSING and manager_id != user.manager_id:
        pending_manager_id = manager_id

    pending_synced_at: datetime | MISSING | None = MISSING
    if synced_at is not MISSING and synced_at != user.synced_at:
        pending_synced_at = synced_at

    if (
        pending_username is MISSING
        and pending_email is MISSING
        and pending_full_name is MISSING
        and pending_bot is MISSING
        and pending_manager_id is MISSING
        and pending_synced_at is MISSING
    ):
        return UserUpdateResult(
            user=await _load_user_profile(session, user.id),
            changed_fields=[],
        )

    # A bot account is eligible for no Ticket. Its Tickets are locked and
    # cleared while `user` is still clean, before any staged value is
    # assigned below: a `username` or `email` write takes a row lock that
    # conflicts with the foreign-key validation of a transaction holding
    # one of those Tickets (`docs/conventions.md`, Cross-Domain Root Lock
    # Order).
    if pending_bot is True:
        await _unassign_active_tickets(session, user, "bot account")

    # Phase 2 — apply every staged mutation and build the audit payload
    # together, inside the SAVEPOINT-protected block, so a concurrent
    # same-value winner's `IntegrityError` is translated to
    # `UserConflictError` without leaving the caller's transaction aborted.
    audit_events: list[
        tuple[IdentityAuditEventType, str | None, str | None, dict[str, str] | None]
    ] = []
    changed_fields: list[str] = []
    manager_changed = False
    old_manager_id: UUID | None = None
    new_manager_id: UUID | None = None

    try:
        async with session.begin_nested():
            if pending_username is not MISSING:
                old_username = user.username
                user.username = pending_username
                audit_events.append(
                    (
                        IdentityAuditEventType.USERNAME_CHANGED,
                        old_username,
                        pending_username,
                        sync_detail,
                    )
                )
                changed_fields.append("username")

            if pending_email is not MISSING:
                old_email = user.email
                user.email = pending_email
                audit_events.append(
                    (
                        IdentityAuditEventType.EMAIL_CHANGED,
                        old_email,
                        pending_email,
                        sync_detail,
                    )
                )
                changed_fields.append("email")

            if pending_full_name is not MISSING:
                old_full_name = user.full_name
                user.full_name = pending_full_name
                audit_events.append(
                    (
                        IdentityAuditEventType.FULL_NAME_CHANGED,
                        old_full_name,
                        pending_full_name,
                        sync_detail,
                    )
                )
                changed_fields.append("full_name")

            if pending_bot is not MISSING:
                old_bot = user.bot
                user.bot = pending_bot
                audit_events.append(
                    (
                        IdentityAuditEventType.BOT_CHANGED,
                        _audit_bool(old_bot),
                        _audit_bool(pending_bot),
                        sync_detail,
                    )
                )
                changed_fields.append("bot")

            if pending_manager_id is not MISSING:
                old_manager_id = user.manager_id
                new_manager_id = pending_manager_id
                user.manager_id = pending_manager_id
                manager_changed = True
                changed_fields.append("manager_id")

            if pending_synced_at is not MISSING:
                user.synced_at = pending_synced_at
                changed_fields.append("synced_at")

            # The picture URL was looked up with the previous address, and a
            # bot account has no picture. The clear is operational metadata:
            # no changed field and no audit event
            # (docs/features/identity/user-avatars.md, Invariants and Writers).
            if pending_email is not MISSING or pending_bot is True:
                user.avatar_url = None

            await session.flush()
    except IntegrityError as exc:
        field = _conflict_field(exc)
        if field is None:
            raise
        raise UserConflictError(field) from exc

    for event_type, old_value, new_value, detail in audit_events:
        await IdentityAuditLog.log_event(
            session,
            event_type=event_type,
            user_id=acting_user_id,
            target_user_id=user.id,
            old_value=old_value,
            new_value=new_value,
            detail=detail,
        )

    if manager_changed:
        old_manager_username = await _resolve_username(session, old_manager_id)
        new_manager_username = await _resolve_username(session, new_manager_id)
        await IdentityAuditLog.log_event(
            session,
            event_type=IdentityAuditEventType.MANAGER_CHANGED,
            user_id=None,
            target_user_id=user.id,
            old_value=old_manager_username,
            new_value=new_manager_username,
            detail=None,
        )

    return UserUpdateResult(
        user=await _load_user_profile(session, user.id),
        changed_fields=changed_fields,
    )


async def _clear_assigned_tickets(
    db: AsyncSession,
    user: User,
    reason: str,
    *,
    retains: Callable[[Ticket], bool],
) -> None:
    """Clear the User's active-status Ticket assignments that `retains`
    does not keep.

    Category A core of `_unassign_active_tickets()` and
    `_unassign_ineligible_tickets()` (user-service.md, Private Helpers,
    `_unassign_active_tickets()` steps 1-5).

    Q1: `user` is already locked `FOR NO KEY UPDATE` by the caller; its `id`
    and `username` are the authoritative target and audit snapshot.
    `reason` is a validated identity-owned reason. `retains` decides, from
    a locked-current candidate, whether the User remains eligible for it.

    Q2: the caller holds the User lock. This core never acquires or
    upgrades it.

    Q3: selects the IDs of every Ticket whose current `assignee_id` is the
    User, without a status or confidentiality prefilter, then locks
    exactly those Tickets `FOR UPDATE` in ascending UUID order and
    revalidates each from the locked-current row. The candidate set can
    only shrink after selection: every path that could assign a Ticket to
    this User holds the User `FOR SHARE`, which conflicts with the
    caller's lock. A Ticket no longer assigned to the User, in `Resolved`,
    `Ignored`, or `Duplicated`, or kept by `retains`, is preserved without
    an event. Every other candidate gets `assignee_id = NULL` only.
    Flushes; never changes status, reconciles, assigns a replacement,
    commits, or rolls back.

    Q4: one system `assignment` event per effective clear, in Ticket UUID
    order: `old_value` = the locked username, `new_value = NULL`,
    `comment = "Unassigned from {username}: {reason}"`, `detail = NULL`.
    """
    candidate_ids = list(
        (
            await db.execute(
                select(Ticket.id)
                .where(Ticket.assignee_id == user.id)
                .order_by(Ticket.id)
            )
        ).scalars()
    )
    if not candidate_ids:
        return

    locked = (
        (
            await db.execute(
                select(Ticket)
                .where(Ticket.id.in_(candidate_ids))
                .order_by(Ticket.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    username = user.username
    for ticket in locked:
        if ticket.assignee_id != user.id or ticket.status not in ACTIVE_TICKET_STATUSES:
            continue
        if retains(ticket):
            continue
        ticket.assignee_id = None
        await TicketAuditLog.log_event(
            db,
            ticket_id=ticket.id,
            event_type=TicketAuditEventType.ASSIGNMENT,
            user_id=None,
            old_value=username,
            new_value=None,
            comment=f"Unassigned from {username}: {reason}",
        )
    await db.flush()


async def _unassign_active_tickets(
    db: AsyncSession, user: User, reason: LifecycleUnassignmentReason
) -> None:
    """Clear every active-status Ticket assignment of the User.

    Category A helper (user-service.md, Private Helpers,
    `_unassign_active_tickets()`).

    Q1: `user` is already locked `FOR NO KEY UPDATE` by the caller; its `id`
    and `username` are the authoritative target and audit snapshot.
    `reason` is `user deactivated` (`deactivate_user()`) or `bot account`
    (`update_user()` on a change of `bot` to `true`): the caller invokes it
    only for a change after which the User is eligible for no Ticket
    (rbac.md, Business Rule 10).

    Q2: the caller holds the User lock. This helper never acquires or
    upgrades it, and applies no role, `active`, or bot-marker guard.

    Q3: the shared selection, ordered Ticket locking, and locked-current
    revalidation of `_clear_assigned_tickets()`: every Ticket in `New`,
    `Analysis`, or `Analyzed` still assigned to the User is cleared;
    `Resolved`, `Ignored`, `Duplicated`, and no-longer-assigned candidates
    are preserved without an event.

    Q4: one system `assignment` event per effective clear, in Ticket UUID
    order.

    Q5: conditionally idempotent; already-cleared, reassigned, and
    inactive-status candidates create no event.

    Q6: raises `ValueError` for any other `reason` before any query.
    Database, lock-timeout, cancellation, audit, and flush exceptions
    propagate unchanged.
    """
    if reason not in _LIFECYCLE_UNASSIGNMENT_REASONS:
        raise ValueError("reason is not a lifecycle unassignment reason.")
    await _clear_assigned_tickets(db, user, reason, retains=lambda _ticket: False)


async def _unassign_ineligible_tickets(
    db: AsyncSession, user: User, reason: RoleRemovalReason
) -> None:
    """Clear the active-status assignments that a role-origin removal
    leaves ineligible.

    Category A helper (user-service.md, Private Helpers,
    `_unassign_ineligible_tickets()`).

    Q1: `user` is already locked `FOR NO KEY UPDATE` by the caller, which
    has applied its `UserRole` deletions in this transaction. `reason` is
    one of the three role-removal reasons.

    Q2: never acquires or upgrades the User lock.

    Q3: resolves the User's side of assignment eligibility (rbac.md,
    Business Rule 10) from the locked `active` and `bot` values and every
    transaction-visible `UserRole` origin. A User eligible for every Ticket
    (active, not a bot account, holding `triage_ticket`, effective scope
    `all`) returns without a Ticket query. Otherwise applies
    `_clear_assigned_tickets()`, which keeps every locked-current
    candidate for which the User remains eligible: with `triage_ticket`
    and effective scope `non_confidential`, a Ticket whose
    `is_confidential` is `false`.

    Q4: one system `assignment` event per effective clear, in Ticket UUID
    order.

    Q5: idempotent; removing one of several origins of a role, or a role
    whose capabilities and scope a remaining role also grants, changes no
    Ticket, and a re-invocation finds nothing left to clear.

    Q6: raises `ValueError` for any other `reason` before any query.
    Database, lock-timeout, cancellation, audit, and flush exceptions
    propagate unchanged.
    """
    if reason not in _ROLE_REMOVAL_REASONS:
        raise ValueError("reason is not a role-removal unassignment reason.")

    roles = frozenset(
        Role(value)
        for value in (
            await db.execute(select(UserRole.role).where(UserRole.user_id == user.id))
        ).scalars()
    )

    def eligible(*, is_confidential: bool) -> bool:
        return (
            assignee_ineligibility(
                active=user.active,
                bot=user.bot,
                roles=roles,
                is_confidential=is_confidential,
            )
            is None
        )

    if eligible(is_confidential=True):
        return
    await _clear_assigned_tickets(
        db,
        user,
        reason,
        retains=lambda ticket: eligible(is_confidential=ticket.is_confidential),
    )


async def update_roles(
    session: AsyncSession,
    user_id: UUID,
    *,
    add: list[Role] | None = None,
    remove: list[Role] | None = None,
    acting_user_id: UUID | None,
) -> RoleUpdateResult:
    """Add or remove manual (`_manual`) role assignments of a User.

    Q1: `user_id` identifies the target; `add`/`remove` are Role values
    (`None` is an empty collection); `acting_user_id` is the audit actor
    (`None` for CLI/system callers, which are exempt from the self-Admin
    guard). Inactive targets are accepted like active ones.

    Q2 (guards, in this order): a missing target raises `UserNotFoundError`;
    an actor removing their own `_manual` Admin row while no other Admin
    origin remains raises `SelfRoleRemovalError` before any write.

    Q3: deduplicates both lists and cancels their intersection in memory,
    before any persistent access. When both resolved sets are empty, loads
    the profile without a lock and returns. Otherwise acquires
    `FOR NO KEY UPDATE` on the User as the first database operation and
    classifies against the locked-current `UserRole` rows: an effective
    insertion is a resolved addition without a `_manual` row, an effective
    deletion a resolved removal with one. Rows of any other `group_name` are
    only observed. Applies the self-Admin guard, inserts the `_manual` rows
    (`assigned_by = acting_user_id`), then deletes the `_manual` rows, each
    in ascending wire-format order. After the deletions, any effective
    deletion calls `_unassign_ineligible_tickets()`, which unassigns
    exactly the active-status Tickets for which the remaining origins no
    longer make the User eligible (rbac.md, Business Rule 10). Then
    creates the Identity events and flushes. A UNIQUE violation from a
    non-conforming writer propagates.

    Q4: one `role_added` per effective insertion, then one `role_removed`
    per effective deletion, each group in wire-format order, with
    `user_id = acting_user_id`, the wire-format role as `new_value` or
    `old_value`, and `detail = NULL`. An eligibility-losing deletion
    additionally creates the system `assignment` events of the helper
    (reason `role removed`).

    Q5: conditionally idempotent; a repeated invocation returns empty
    result lists and creates no row, event, or Ticket change.

    Q6: propagates `UserNotFoundError`, `SelfRoleRemovalError`, and any
    database, lock-timeout, audit, or flush exception unchanged.

    Q7: returns `RoleUpdateResult(user, added_roles, removed_roles)` with the
    profile's `roles` and `manager` loaded and both lists wire-ordered.
    """
    add_set = set(add or ())
    remove_set = set(remove or ())
    resolved_add = add_set - remove_set
    resolved_remove = remove_set - add_set

    if not resolved_add and not resolved_remove:
        profile = await _find_user_profile(session, user_id)
        if profile is None:
            raise UserNotFoundError()
        return RoleUpdateResult(user=profile, added_roles=[], removed_roles=[])

    user = (
        await session.execute(
            select(User)
            .where(User.id == user_id)
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()

    origins = (
        await session.execute(
            select(UserRole.role, UserRole.group_name).where(
                UserRole.user_id == user.id
            )
        )
    ).all()
    manual_roles = {
        Role(row.role) for row in origins if row.group_name == _MANUAL_GROUP
    }
    insertions = sorted(
        (role for role in resolved_add if role not in manual_roles), key=role_to_wire
    )
    deletions = sorted(
        (role for role in resolved_remove if role in manual_roles), key=role_to_wire
    )

    if (
        acting_user_id is not None
        and acting_user_id == user.id
        and Role.ADMIN in deletions
        and not any(
            row.role == Role.ADMIN.value and row.group_name != _MANUAL_GROUP
            for row in origins
        )
    ):
        raise SelfRoleRemovalError()

    for role in insertions:
        session.add(
            UserRole(
                user_id=user.id,
                role=role.value,
                group_name=_MANUAL_GROUP,
                assigned_by=acting_user_id,
            )
        )
    if insertions:
        await session.flush()

    for role in deletions:
        await session.execute(
            delete(UserRole).where(
                UserRole.user_id == user.id,
                UserRole.role == role.value,
                UserRole.group_name == _MANUAL_GROUP,
            )
        )

    if deletions:
        await _unassign_ineligible_tickets(session, user, "role removed")

    for role in insertions:
        await IdentityAuditLog.log_event(
            session,
            event_type=IdentityAuditEventType.ROLE_ADDED,
            user_id=acting_user_id,
            target_user_id=user.id,
            old_value=None,
            new_value=role_to_wire(role),
            detail=None,
        )
    for role in deletions:
        await IdentityAuditLog.log_event(
            session,
            event_type=IdentityAuditEventType.ROLE_REMOVED,
            user_id=acting_user_id,
            target_user_id=user.id,
            old_value=role_to_wire(role),
            new_value=None,
            detail=None,
        )
    await session.flush()

    return RoleUpdateResult(
        user=await _load_user_profile(session, user.id),
        added_roles=insertions,
        removed_roles=deletions,
    )


async def deactivate_user(
    session: AsyncSession,
    user_id: UUID,
    *,
    acting_user_id: UUID | None,
    reason: str,
) -> DeactivationResult:
    """Deactivate a User and apply every deactivation side effect.

    Q1: `user_id` identifies the target; `acting_user_id` is the audit actor
    (`None` for CLI/external-sync system callers, which are exempt from the
    external-status and self guards); `reason` is identity-lifecycle context
    stored in `user_deactivated.detail` and never copied into Ticket audit
    comments.

    Q2 (classified from the locked-current row, in this order): a missing
    target raises `UserNotFoundError`; an already-inactive target, local or
    external, is a no-op without evaluating the guards below; an active
    external target with an actor UUID raises
    `ExternalUserStatusReadOnlyError`; an active self-target raises
    `SelfDeactivationError`.

    Q3: acquires `FOR NO KEY UPDATE` on the User as the first database
    operation, so no pre-read is authoritative. For an active eligible
    target, in this fixed order: revokes every non-revoked API key,
    including expired keys (`api_key_service.revoke_all_user_keys()`);
    invalidates every active Session (`session_service`, reason
    `deactivation`); sets `User.active = False` and clears `avatar_url`
    without an audit event (user-avatars.md, Invariants and Writers);
    unassigns active-status Tickets via
    `_unassign_active_tickets(..., "user deactivated")`; creates
    `user_deactivated`; flushes. Never mutates a `TicketAccessGrant` or
    `TicketPackageMaintainer` row, commits, rolls back, or performs Redis
    I/O — the workflow owner purges the session cache after its commit.

    Q4: the delegated `api_key_revoked` events, then one system
    `assignment` event per effective Ticket clear, then one
    `user_deactivated` event (`old_value = "active"`,
    `new_value = "inactive"`). Its `detail` always carries `reason` and adds
    `source = "external_sync"` exactly when the actor is `None` and the
    target is external (user-service.md, Audit attribution). No grant or
    maintainer event.

    Q5: conditionally idempotent. A repeated or concurrent-loser invocation
    observes the committed inactive state and returns
    `DeactivationResult(user, False, [])` with no mutation or event.

    Q6: propagates `UserNotFoundError`, `ExternalUserStatusReadOnlyError`,
    `SelfDeactivationError`, and any database, lock-timeout, audit, or flush
    exception unchanged; the caller's rollback then discards every effect.

    Q7: returns `DeactivationResult(user, deactivated,
    invalidated_session_ids)` with the profile's `roles` and `manager`
    loaded.
    """
    user = (
        await session.execute(
            select(User)
            .where(User.id == user_id)
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()

    if not user.active:
        return DeactivationResult(
            user=await _load_user_profile(session, user.id),
            deactivated=False,
            invalidated_session_ids=[],
        )

    is_external = user.external_id is not None
    if is_external and acting_user_id is not None:
        raise ExternalUserStatusReadOnlyError()
    if acting_user_id is not None and acting_user_id == user.id:
        raise SelfDeactivationError()

    await revoke_all_user_keys(session, user.id, acting_user_id=acting_user_id)
    invalidated_session_ids = await invalidate_user_sessions(
        session, user.id, SessionInvalidationReason.DEACTIVATION
    )
    user.active = False
    user.avatar_url = None
    await _unassign_active_tickets(session, user, "user deactivated")

    detail: dict[str, str] = {"reason": reason}
    if acting_user_id is None and is_external:
        detail["source"] = "external_sync"
    await IdentityAuditLog.log_event(
        session,
        event_type=IdentityAuditEventType.USER_DEACTIVATED,
        user_id=acting_user_id,
        target_user_id=user.id,
        old_value="active",
        new_value="inactive",
        detail=detail,
    )
    await session.flush()

    return DeactivationResult(
        user=await _load_user_profile(session, user.id),
        deactivated=True,
        invalidated_session_ids=invalidated_session_ids,
    )


async def reactivate_user(
    session: AsyncSession,
    user_id: UUID,
    *,
    acting_user_id: UUID | None,
) -> ReactivationResult:
    """Reactivate a previously deactivated `User`.

    Q1: `user_id` identifies the target; `acting_user_id` is the audit actor
    (`None` for CLI/external-sync system callers).

    Q2 (guards, in this order): missing `user_id` raises
    `UserNotFoundError`; a human caller (`acting_user_id is not None`)
    targeting an external user (`external_id IS NOT NULL`) raises
    `ExternalUserStatusReadOnlyError` regardless of the user's current
    `active` value (see External Active Status Ownership) — this guard is
    evaluated before the already-active no-op check, so it is never
    bypassed by an already-active external user; only then does an
    already-active user short-circuit as a no-op (see Q3).

    Q3: acquires `SELECT ... FOR UPDATE` on the target `User` as the first
    database operation. Evaluates the external-status guard first —
    unconditional on `active` for a human caller. Only then does an
    already-active user return `ReactivationResult(user, false)` (with
    `roles`/`manager` eagerly loaded) without creating an audit event.
    Otherwise sets `User.active = True`, flushes, creates one
    `user_reactivated` event (`detail = {"source": "external_sync"}` when
    `external_id IS NOT NULL` — reaching the mutation for an external user is
    by construction performed by external sync, since the guard above already
    blocks every human caller — otherwise `detail = None`), and returns
    `ReactivationResult(user, true)` whose `user` carries `roles` and
    `manager` eagerly loaded. Roles, tickets, sessions, and API keys are left
    untouched.

    Q4: creates exactly one `user_reactivated` event on the first effective
    reactivation; the idempotent no-op path creates none.

    Q5: idempotent for local users. Once active, another call returns
    `ReactivationResult(user, false)` and creates no audit event. For an
    external user, every human-caller invocation raises
    `ExternalUserStatusReadOnlyError` regardless of the current `active`
    value — there is no no-op path for a human caller on an external user.

    Q6: propagates `UserNotFoundError`, `ExternalUserStatusReadOnlyError`,
    and any underlying database or audit-service exception.
    """
    result = await session.execute(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()

    if user.external_id is not None and acting_user_id is not None:
        raise ExternalUserStatusReadOnlyError()

    if user.active:
        return ReactivationResult(
            user=await _load_user_profile(session, user.id),
            reactivated=False,
        )

    user.active = True
    await session.flush()

    await IdentityAuditLog.log_event(
        session,
        event_type=IdentityAuditEventType.USER_REACTIVATED,
        user_id=acting_user_id,
        target_user_id=user.id,
        old_value="inactive",
        new_value="active",
        detail={"source": "external_sync"} if user.external_id is not None else None,
    )

    return ReactivationResult(
        user=await _load_user_profile(session, user.id),
        reactivated=True,
    )


async def reset_password(
    session: AsyncSession,
    user_id: UUID,
    new_password: str,
    *,
    acting_user_id: UUID | None,
) -> PasswordResetResult:
    """Reset the password of a local `User` and invalidate its active sessions.

    Q1: `user_id` identifies the target; `new_password` is the new plain-text
    password (validated and hashed internally, never persisted or logged as
    plaintext); `acting_user_id` is the audit actor (`None` for CLI/system
    callers).

    Q2 (guards, in this order): password length outside 16-128 characters
    raises `PasswordValidationError` — evaluated before any database
    operation, using only the input. A missing `user_id` raises
    `UserNotFoundError`; an external target (`external_id IS NOT NULL`)
    raises `ExternalUserPasswordError`: "Cannot set password for external
    user. External users authenticate via SSO." Both are evaluated after
    validation and hashing, as the first database operation.

    Q3: validates and hashes `new_password` (bcrypt, off the event loop via
    `asyncio.to_thread()`) before acquiring any lock. Then acquires
    `SELECT ... FOR UPDATE` on the target `User` as the first database
    operation, evaluates the guards above, replaces `User.password_hash`
    with the new hash, invalidates all active sessions via
    `session_service.invalidate_user_sessions()` (DB only), creates one
    `password_reset` `IdentityAuditEvent` (`old_value`, `new_value`, and
    `detail` all `None`), flushes, and returns
    `PasswordResetResult(user, invalidated_session_ids, username)`. This
    function performs only the database phase — it does not commit or
    execute Redis I/O. The caller invokes
    `session_service.purge_session_cache()` and
    `local_auth_service.clear_login_attempts()` after its own commit
    succeeds (`docs/conventions.md`, Transaction Hygiene Rules).

    Q4: creates exactly one `password_reset` event per successful
    invocation, with `user_id = acting_user_id` and
    `target_user_id = user_id`.

    Q5: not idempotent. Each successful invocation hashes and stores the
    supplied password anew, invalidates the sessions active at that
    invocation, and creates one new audit event.

    Q6: propagates `PasswordValidationError`, `UserNotFoundError`,
    `ExternalUserPasswordError`, and any underlying database or
    audit-service exception.
    """
    validate_password(new_password)
    new_password_hash = await asyncio.to_thread(hash_password, new_password)

    result = await session.execute(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise UserNotFoundError()
    if user.external_id is not None:
        raise ExternalUserPasswordError()

    user.password_hash = new_password_hash

    invalidated_session_ids = await invalidate_user_sessions(
        session, user.id, SessionInvalidationReason.PASSWORD_RESET
    )

    await IdentityAuditLog.log_event(
        session,
        event_type=IdentityAuditEventType.PASSWORD_RESET,
        user_id=acting_user_id,
        target_user_id=user.id,
        old_value=None,
        new_value=None,
        detail=None,
    )

    await session.flush()

    return PasswordResetResult(
        user=user,
        invalidated_session_ids=invalidated_session_ids,
        username=user.username,
    )


async def unlock_user(
    session: AsyncSession,
    user_id: UUID,
    *,
    acting_user_id: UUID | None,
) -> None:
    """Clear the login lockout counter for a user.

    Q1: `user_id` identifies the target. `acting_user_id` is accepted for
    lifecycle-call signature uniformity and has no persisted effect —
    unlock creates no audit event.

    Q2: a missing `user_id` raises `UserNotFoundError`. No other guard
    applies — active, inactive, local, and external users are all eligible.

    Q3: loads the user by `user_id` (read-only, no row lock). Deletes the
    Redis key `login_attempts:{username}` (where `username` is the user's
    current stored username) via
    `local_auth_service.delete_login_attempts()`. The deletion is the
    operation's only work, so a `RedisError` from it — a timeout after
    which Redis may or may not have applied it included — logs one
    `user_unlock_redis_unavailable` WARNING with `user_id` and the
    exception class name only (never the username, the Redis key, or the
    exception text) and raises `UserUnlockRedisUnavailableError`, without
    `user_unlocked`. After a confirmed deletion, logs `user_unlocked` at
    INFO with `user_id` (no username or other personal identifier, per
    `docs/features/platform/logging.md`). Performs no database mutation,
    flush, commit, rollback, session invalidation, or audit event.

    Q4: None. Lockout is transient Redis-only state, not a persistent
    identity mutation (see
    `docs/features/identity/user-service.md`, `unlock_user()`).

    Q5: idempotent. If the user is not currently locked out (Redis key
    absent or counter zero), the operation completes successfully as a
    no-op. Re-invocation after `UserUnlockRedisUnavailableError` has the
    effect of a first invocation.

    Q6: propagates `UserNotFoundError` and any underlying database
    exception from the user lookup, and raises
    `UserUnlockRedisUnavailableError` (with suppressed context) for every
    `RedisError` from the lockout deletion.
    """
    user = await get_user_by_id(session, user_id)
    if user is None:
        raise UserNotFoundError()

    try:
        await delete_login_attempts(user.username)
    except RedisError as exc:
        logger.warning(
            "user_unlock_redis_unavailable",
            user_id=str(user.id),
            error_type=type(exc).__name__,
        )
        raise UserUnlockRedisUnavailableError() from None

    logger.info("user_unlocked", user_id=str(user.id))
