"""add git track pull request

Creates the `git_track_pull_request` table and adds
`TicketPackageTrack.fix_evidence_count` (docs/data-model.md,
TicketPackageTrack, GitTrackPullRequest, GitPullRequestState Enum;
docs/features/packages/git-track-release-detection.md, Data Model):

- `git_track_pull_request`: the `ticket_package_track_id` foreign key with
  `ON DELETE RESTRICT`; the track-leading UNIQUE
  `(ticket_package_track_id, repository, number)`, which serves every
  documented lookup, so there is no standalone index;
  `chk_git_track_pull_request_number_positive`,
  `chk_git_track_pull_request_state_valid`, and
  `chk_git_track_pull_request_closed_at_coherence`;
- `ticket_package_track.fix_evidence_count`: `INTEGER`, nullable, with
  `chk_ticket_package_track_fix_evidence_count_coherence`. Every existing
  track receives `NULL`, which the CHECK accepts.

Revision ID: 0a878574cf87
Revises: 69d323aea3d6
Create Date: 2026-12-28 19:17:44.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0a878574cf87"
down_revision: str | None = "69d323aea3d6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FIX_EVIDENCE_CHECK = "chk_ticket_package_track_fix_evidence_count_coherence"


def upgrade() -> None:
    """Upgrade database schema.

    No row changes: no pull request row is created, every existing track
    keeps `fix_evidence_count` `NULL`, and no audit event is created.
    """
    op.create_table(
        "git_track_pull_request",
        sa.Column("id", sa.UUID(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("ticket_package_track_id", sa.UUID(), nullable=False),
        sa.Column("pull_request_type", sa.String(length=20), nullable=False),
        sa.Column("repository", sa.String(length=255), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column("upstream_created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("upstream_closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "number > 0", name="chk_git_track_pull_request_number_positive"
        ),
        sa.CheckConstraint(
            "state IN ('open', 'merged', 'closed')",
            name="chk_git_track_pull_request_state_valid",
        ),
        sa.CheckConstraint(
            "(state = 'open') = (upstream_closed_at IS NULL)",
            name="chk_git_track_pull_request_closed_at_coherence",
        ),
        sa.ForeignKeyConstraint(
            ["ticket_package_track_id"],
            ["ticket_package_track.id"],
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "ticket_package_track_id",
            "repository",
            "number",
            name="uq_git_track_pull_request_track_id_repository_number",
        ),
    )
    op.add_column(
        "ticket_package_track",
        sa.Column("fix_evidence_count", sa.Integer(), nullable=True),
    )
    op.create_check_constraint(
        _FIX_EVIDENCE_CHECK,
        "ticket_package_track",
        "fix_evidence_count IS NULL OR "
        "(workflow_type = 'git' AND fix_evidence_count > 0)",
    )


def downgrade() -> None:
    """Downgrade database schema.

    Drops the CHECK, the column, and the table: every stored fix evidence
    count and Git pull request row is discarded, and every track is
    otherwise unchanged. The downgrade exists for development only
    (docs/conventions.md, Enum Storage Strategy, migration reversibility
    note).
    """
    op.drop_constraint(_FIX_EVIDENCE_CHECK, "ticket_package_track", type_="check")
    op.drop_column("ticket_package_track", "fix_evidence_count")
    op.drop_table("git_track_pull_request")
