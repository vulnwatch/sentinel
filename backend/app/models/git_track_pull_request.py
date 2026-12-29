"""GitTrackPullRequest model — one `src.suse.de` pull request of one Git track.

See `docs/data-model.md` (GitTrackPullRequest, GitPullRequestType Enum,
GitPullRequestState Enum) and
`docs/features/packages/git-track-release-detection.md` (Data Model >
GitTrackPullRequest, Pull Requests) for the full specification. This module
implements only the persistence record; discovery, the upsert, the deletion
of open rows that no longer carry the fix, and delivery derivation belong to
Git track release detection.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import GitPullRequestState
from app.database import Base

if TYPE_CHECKING:
    from app.models.ticket_package_track import TicketPackageTrack


class GitTrackPullRequest(Base):
    """One pull request that carries, or carried when it was last observed,
    the fix of the Ticket CVE for one Git `TicketPackageTrack`.

    A pull request that counts for several tracks has one row for each of
    them, unique by `(ticket_package_track_id, repository, number)`, so a row
    is written only under the lock of its own Ticket. The unique constraint
    leads with the track and serves every documented lookup, so there is no
    standalone index. `pull_request_type` (`GitPullRequestType`) is
    Category B and validated by the writing service; `state`
    (`GitPullRequestState`) is Category A, protected by
    `chk_git_track_pull_request_state_valid`. `upstream_closed_at` is `NULL`
    exactly while the pull request is `open`.

    Only the detector deletes a row, and only an `open` one that no longer
    carries the fix; merged and closed rows are retained. The FK uses
    `ON DELETE RESTRICT`: tracks are soft-deleted only. No author, reviewer,
    title, body, branch name, or commit is stored.
    """

    __tablename__ = "git_track_pull_request"
    __table_args__ = (
        # The conventional full-column name exceeds PostgreSQL's 63-character
        # identifier limit, so the track column is abbreviated, as in
        # `uq_ibs_request_action_track_track_id_action_id`.
        UniqueConstraint(
            "ticket_package_track_id",
            "repository",
            "number",
            name="uq_git_track_pull_request_track_id_repository_number",
        ),
        CheckConstraint(
            "number > 0",
            name="chk_git_track_pull_request_number_positive",
        ),
        CheckConstraint(
            f"state IN ({', '.join(repr(e.value) for e in GitPullRequestState)})",
            name="chk_git_track_pull_request_state_valid",
        ),
        CheckConstraint(
            f"(state = '{GitPullRequestState.OPEN.value}') = "
            "(upstream_closed_at IS NULL)",
            name="chk_git_track_pull_request_closed_at_coherence",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid7,
        server_default=text("uuidv7()"),
    )
    ticket_package_track_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("ticket_package_track.id", ondelete="RESTRICT"),
        nullable=False,
    )
    pull_request_type: Mapped[str] = mapped_column(String(20), nullable=False)
    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False)
    upstream_created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    upstream_closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    ticket_package_track: Mapped[TicketPackageTrack] = relationship(
        "TicketPackageTrack", back_populates="git_pull_requests"
    )
