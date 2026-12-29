"""Response schemas for the Ticket pull request list.

See `docs/features/packages/git-track-release-detection.md` (List Pull
Requests) for the authoritative item schema. Each item is one pull request
of one Git track of the Ticket. No author, reviewer, title, body, branch,
commit, or local row timestamp is exposed. Timestamps are UTC.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field

from app.core.enums import GitPullRequestState, GitPullRequestType
from app.schemas.common import PaginationMeta


class GitPullRequestItem(BaseModel):
    """One pull request that carries the fix of the Ticket CVE in one Git
    track of the Ticket."""

    id: UUID = Field(
        description=(
            "Local identifier of the pull request of this track; the stable "
            "identity of this item."
        )
    )
    pull_request_type: GitPullRequestType = Field(
        description=(
            "`package`: the maintainer submits the fix to the package "
            "repository. `codestream`: the fix enters the codestream, a pull "
            "request of the maintenance update team (UM) to the codestream "
            "repository."
        )
    )
    package_name: str = Field(description="Source package of the track.")
    codestream_name: str = Field(
        description=(
            "Reference of the track. The pull request can target another "
            "codestream that serves the same Products."
        ),
        examples=["SUSE:SLFO:1.2"],
    )
    repository: str = Field(
        description="Owner and repository on `src.suse.de`.",
        examples=["pool/example-package"],
    )
    number: int = Field(
        description="Number of the pull request in its repository.", examples=[12]
    )
    state: GitPullRequestState = Field(
        description=(
            "State at the last observation: `open` (a draft included), "
            "`merged`, or `closed` (closed without a merge)."
        )
    )
    url: str = Field(
        description=(
            "Link to the pull request: "
            "`https://src.suse.de/{repository}/pulls/{number}`."
        )
    )
    upstream_created_at: datetime = Field(
        description="Time (UTC) the pull request was opened."
    )
    upstream_closed_at: datetime | None = Field(
        description=(
            "Time (UTC) the pull request was merged or closed; `null` while "
            "it is `open`."
        )
    )


class GitPullRequestListResponse(BaseModel):
    """Response body for `GET /api/v1/tickets/{ticket_id}/pull-requests`."""

    data: list[GitPullRequestItem]
    meta: PaginationMeta
