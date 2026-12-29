"""Ticket pull request list endpoint for Git tracks.

See `docs/features/packages/git-track-release-detection.md` (Public API,
List Pull Requests) for the authoritative endpoint contract.

The read follows `docs/api-spec.md` (Authorization Chain Evaluation Order,
flow 1): authentication resolves the caller once, and the service selects
the accessible parent Ticket, its pull request rows, their total, and the
page in one visibility-constrained statement, so there is no preliminary
accessibility dependency. The handler stays thin: it resolves the
transport input, delegates to `git_pull_request_lists`, and maps the result
or the shared `TicketNotFoundError` to HTTP. No business logic or database
query lives here.
"""

from __future__ import annotations

from typing import Annotated, Final

from fastapi import APIRouter, Query

from app.api.dependencies import (
    AuthenticatedTicketCaller,
    TicketIdPath,
    ticket_not_found_error,
)
from app.api.openapi import enum_filter_schema
from app.core.enums import (
    GitPullRequestSortField,
    GitPullRequestState,
    GitPullRequestType,
    SortOrder,
)
from app.core.exceptions import TicketNotFoundError
from app.database import DatabaseSession
from app.schemas.common import PaginationMeta
from app.schemas.errors import ErrorResponse
from app.schemas.git_pull_request import GitPullRequestItem, GitPullRequestListResponse
from app.services.packages import git_pull_request_lists

router = APIRouter(prefix="/api/v1", tags=["Git Track Release Detection"])

# Wire value -> filter member (`docs/api-spec.md`, Enum Filter Validation).
_TYPE_FILTER: Final[frozendict[str, GitPullRequestType]] = frozendict(
    {member.value: member for member in GitPullRequestType}
)
_STATE_FILTER: Final[frozendict[str, GitPullRequestState]] = frozendict(
    {member.value: member for member in GitPullRequestState}
)

_TICKET_NOT_FOUND_DESCRIPTION: Final = (
    "`TICKET_NOT_FOUND`: Ticket identifier is malformed, does not exist, or "
    "identifies a Ticket inaccessible to the caller."
)


@router.get(
    "/tickets/{ticket_id}/pull-requests",
    response_model=GitPullRequestListResponse,
    summary="List pull requests",
    description=(
        "Returns the paginated pull requests that carry the fix of the Ticket "
        "CVE in the Git tracks of the Ticket. One item is one pull request of "
        "one track: a pull request that counts for two tracks appears once for "
        "each. Items are returned whatever the Ticket status and the "
        "affectedness, exclusion, or actionability of the track. Filters "
        "combine with AND; an invalid `pull_request_type` or `state` returns an "
        "empty page. Sorted by the selected upstream time of the pull request "
        "(default `upstream_created_at`, `desc`); a `null` `upstream_closed_at` "
        "sorts last in both directions. The submission and release requests of "
        "IBS tracks have their own endpoints. The Ticket is identified by its "
        "canonical SNTL-{n} identity. Requires authentication (JWT session or "
        "API key); the caller's scope, grants, and package maintainership "
        "determine access to confidential Tickets."
    ),
    responses={
        404: {"model": ErrorResponse, "description": _TICKET_NOT_FOUND_DESCRIPTION}
    },
)
async def list_pull_requests(
    ticket_id: TicketIdPath,
    db: DatabaseSession,
    caller: AuthenticatedTicketCaller,
    package_name: Annotated[
        str | None, Query(description="Exact, case-sensitive package name.")
    ] = None,
    codestream_name: Annotated[
        str | None, Query(description="Exact, case-sensitive track reference.")
    ] = None,
    pull_request_type: Annotated[
        str | None,
        Query(
            description=(
                "Exact pull request type: `package` or `codestream`. Any other "
                "value matches no pull request."
            ),
            json_schema_extra=enum_filter_schema(_TYPE_FILTER, repeatable=False),
        ),
    ] = None,
    state: Annotated[
        str | None,
        Query(
            description=(
                "Exact state at the last observation: `open`, `merged`, or "
                "`closed`. Any other value matches no pull request."
            ),
            json_schema_extra=enum_filter_schema(_STATE_FILTER, repeatable=False),
        ),
    ] = None,
    sort_by: Annotated[
        GitPullRequestSortField,
        Query(
            description=(
                "Sort field (default `upstream_created_at`): "
                "`upstream_created_at` or `upstream_closed_at`, whose `null` "
                "sorts last."
            )
        ),
    ] = GitPullRequestSortField.UPSTREAM_CREATED_AT,
    sort_order: Annotated[
        SortOrder, Query(description="`asc` or `desc` (default `desc`).")
    ] = SortOrder.DESC,
    page: Annotated[int, Query(ge=1, le=2_147_483_647, description="Page number.")] = 1,
    per_page: Annotated[
        int, Query(ge=1, le=100, description="Items per page; maximum 100.")
    ] = 20,
) -> GitPullRequestListResponse:
    """List Pull Requests — see
    `docs/features/packages/git-track-release-detection.md` (List Pull
    Requests). An invalid `sort_by`, `sort_order`, or pagination value fails
    its declared type with the global `422 VALIDATION_ERROR`."""
    try:
        result = await git_pull_request_lists.list_pull_requests(
            db,
            ticket_id=ticket_id,
            caller=caller,
            package_name=package_name,
            codestream_name=codestream_name,
            pull_request_type=(
                None
                if pull_request_type is None
                else _TYPE_FILTER.get(pull_request_type)
            ),
            pull_request_type_was_supplied=pull_request_type is not None,
            state=None if state is None else _STATE_FILTER.get(state),
            state_was_supplied=state is not None,
            sort_by=sort_by,
            sort_order=sort_order,
            page=page,
            per_page=per_page,
        )
    except TicketNotFoundError:
        raise ticket_not_found_error() from None
    return GitPullRequestListResponse(
        data=[
            GitPullRequestItem(
                id=item.id,
                pull_request_type=item.pull_request_type,
                package_name=item.package_name,
                codestream_name=item.codestream_name,
                repository=item.repository,
                number=item.number,
                state=item.state,
                url=item.url,
                upstream_created_at=item.upstream_created_at,
                upstream_closed_at=item.upstream_closed_at,
            )
            for item in result.items
        ],
        meta=PaginationMeta(
            total=result.total, page=result.page, per_page=result.per_page
        ),
    )
