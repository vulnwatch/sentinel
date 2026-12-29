"""Ticket-scoped list of the pull requests of Git tracks.

See `docs/features/packages/git-track-release-detection.md` (Public API,
List Pull Requests; Security and Privacy) for the authoritative contract and
`docs/features/identity/rbac.md` (Scope and Confidential Ticket Visibility)
for the canonical predicate applied here.

`list_pull_requests()` executes exactly one SQL statement, so the parent
accessibility decision, the candidate set, its total, and the page come
from one PostgreSQL snapshot:

1. the parent Ticket, selected by `sequence_id` under
   `ticket_visibility_condition()`;
2. every `GitTrackPullRequest` of a track of a package of that Ticket, one
   item per row: a pull request that counts for two tracks appears once for
   each. Package and track exclusion, affectedness, actionability, and
   Ticket status are deliberately absent: the rows are returned whatever
   they are;
3. the client filters, combined with AND;
4. the total of that candidate set and the requested page, ordered by the
   selected upstream time (`NULL` last in both directions), then
   `GitTrackPullRequest.id`, both in the requested direction;
5. the projection of each row with its package name and track reference.

A malformed locator (including a Ticket UUID), a missing Ticket, and an
inaccessible Ticket raise `TicketNotFoundError`, never an empty page. The
read is Category B: it acquires no lock, writes or flushes nothing, creates
no audit event, and performs no external, Redis, or broker I/O. Database
exceptions propagate unchanged.

No author, reviewer, title, body, branch, commit, or local row timestamp
exists in the rows or is projected. The link uses the fixed `src.suse.de`
origin and the stored repository and number.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from sqlalchemy import ColumnElement, UnaryExpression, false, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    GitPullRequestSortField,
    GitPullRequestState,
    GitPullRequestType,
    SortOrder,
)
from app.core.exceptions import TicketNotFoundError
from app.core.identifiers import parse_ticket_id
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_track import TicketPackageTrack
from app.services.packages.suse_git_client import SUSE_GIT_ORIGIN
from app.services.ticket_visibility import TicketCaller, ticket_visibility_condition

MAX_PER_PAGE: Final = 100
"""Largest accepted `per_page` (docs/api-spec.md, Pagination)."""


@dataclass(frozen=True, slots=True)
class GitPullRequestItem:
    """One pull request of one Git track of the Ticket."""

    id: uuid.UUID
    pull_request_type: GitPullRequestType
    package_name: str
    codestream_name: str
    repository: str
    number: int
    state: GitPullRequestState
    url: str
    upstream_created_at: datetime
    upstream_closed_at: datetime | None


@dataclass(frozen=True, slots=True)
class GitPullRequestPage:
    """One page of pull requests and the total of the candidate set."""

    items: tuple[GitPullRequestItem, ...]
    total: int
    page: int
    per_page: int


def pull_request_url(repository: str, number: int) -> str:
    """The `src.suse.de` web link of a pull request
    (git-track-release-detection.md, List Pull Requests: `url`)."""
    return f"{SUSE_GIT_ORIGIN}/{repository}/pulls/{number}"


async def list_pull_requests(
    db: AsyncSession,
    *,
    ticket_id: str,
    caller: TicketCaller,
    package_name: str | None = None,
    codestream_name: str | None = None,
    pull_request_type: GitPullRequestType | None = None,
    pull_request_type_was_supplied: bool = False,
    state: GitPullRequestState | None = None,
    state_was_supplied: bool = False,
    sort_by: GitPullRequestSortField = GitPullRequestSortField.UPSTREAM_CREATED_AT,
    sort_order: SortOrder = SortOrder.DESC,
    page: int = 1,
    per_page: int = 20,
) -> GitPullRequestPage:
    """List the pull requests of the Git tracks of one accessible Ticket
    (git-track-release-detection.md, List Pull Requests).

    Q1: `ticket_id` is the public `SNTL-{n}` locator and `caller` the
    request-resolved authenticated caller. `package_name` and
    `codestream_name` are exact, case-sensitive filters on the package name
    and the track reference. `pull_request_type` and `state` are exact
    filters; `*_was_supplied = True` with the filter `None` represents a
    supplied value that is not a member of its enum, which matches no row
    (docs/api-spec.md, Enum Filter Validation). `page` is positive and
    `per_page` is 1-100.

    Q3: the one-statement read described in the module docstring.

    Q6: `TicketNotFoundError` for a malformed, missing, or inaccessible
    Ticket, before any filter outcome. `ValueError` before any query for
    `page < 1` or `per_page` outside 1-100. Database errors propagate.
    """
    if page < 1:
        raise ValueError("page must be at least 1")
    if not 1 <= per_page <= MAX_PER_PAGE:
        raise ValueError(f"per_page must be between 1 and {MAX_PER_PAGE}")
    sequence_id = parse_ticket_id(ticket_id)
    if sequence_id is None:
        raise TicketNotFoundError()

    parent = (
        select(Ticket.id.label("ticket_id"))
        .where(Ticket.sequence_id == sequence_id, ticket_visibility_condition(caller))
        .cte("parent")
    )

    conditions: list[ColumnElement[bool]] = []
    if package_name is not None:
        conditions.append(TicketPackage.package_name == package_name)
    if codestream_name is not None:
        conditions.append(TicketPackageTrack.reference == codestream_name)
    if pull_request_type is not None:
        conditions.append(
            GitTrackPullRequest.pull_request_type == pull_request_type.value
        )
    elif pull_request_type_was_supplied:
        conditions.append(false())
    if state is not None:
        conditions.append(GitTrackPullRequest.state == state.value)
    elif state_was_supplied:
        conditions.append(false())

    filtered = (
        select(
            GitTrackPullRequest.id,
            GitTrackPullRequest.pull_request_type,
            TicketPackage.package_name,
            TicketPackageTrack.reference,
            GitTrackPullRequest.repository,
            GitTrackPullRequest.number,
            GitTrackPullRequest.state,
            GitTrackPullRequest.upstream_created_at,
            GitTrackPullRequest.upstream_closed_at,
        )
        .select_from(GitTrackPullRequest)
        .join(
            TicketPackageTrack,
            TicketPackageTrack.id == GitTrackPullRequest.ticket_package_track_id,
        )
        .join(TicketPackage, TicketPackage.id == TicketPackageTrack.ticket_package_id)
        .join(parent, parent.c.ticket_id == TicketPackage.ticket_id)
        .where(*conditions)
        .cte("filtered")
    )

    total = select(func.count().label("total")).select_from(filtered).cte("total")
    # The sort-field values are the column names of the two upstream times.
    ascending = sort_order is SortOrder.ASC
    page_rows = (
        select(filtered)
        .order_by(
            *_ordering(filtered.c[sort_by.value], filtered.c.id, ascending=ascending)
        )
        .limit(per_page)
        .offset((page - 1) * per_page)
        .cte("page")
    )
    statement = (
        select(
            total.c.total,
            page_rows.c.id.label("pull_request_id"),
            page_rows.c.pull_request_type,
            page_rows.c.package_name,
            page_rows.c.reference,
            page_rows.c.repository,
            page_rows.c.number,
            page_rows.c.state,
            page_rows.c.upstream_created_at,
            page_rows.c.upstream_closed_at,
        )
        .select_from(parent)
        .join(total, true())
        .outerjoin(page_rows, true())
        .order_by(
            *_ordering(page_rows.c[sort_by.value], page_rows.c.id, ascending=ascending)
        )
    )

    # The read neither flushes the caller's pending state (autoflush is
    # suspended) nor writes anything itself.
    with db.no_autoflush:
        rows = (await db.execute(statement)).all()
    if not rows:
        raise TicketNotFoundError()

    items = tuple(
        GitPullRequestItem(
            id=row.pull_request_id,
            pull_request_type=GitPullRequestType(row.pull_request_type),
            package_name=row.package_name,
            codestream_name=row.reference,
            repository=row.repository,
            number=row.number,
            state=GitPullRequestState(row.state),
            url=pull_request_url(row.repository, row.number),
            upstream_created_at=row.upstream_created_at,
            upstream_closed_at=row.upstream_closed_at,
        )
        for row in rows
        if row.pull_request_id is not None
    )
    return GitPullRequestPage(
        items=items, total=rows[0].total, page=page, per_page=per_page
    )


def _ordering(
    primary: ColumnElement[datetime | None],
    tie_breaker: ColumnElement[uuid.UUID],
    *,
    ascending: bool,
) -> tuple[UnaryExpression[datetime | None], UnaryExpression[uuid.UUID]]:
    """The primary key with `NULL` last in both directions, then the row ID,
    both in the same direction (docs/api-spec.md, Deterministic Pagination
    Ordering; Nullable Sort Field Ordering)."""
    if ascending:
        return primary.asc().nulls_last(), tie_breaker.asc()
    return primary.desc().nulls_last(), tie_breaker.desc()
