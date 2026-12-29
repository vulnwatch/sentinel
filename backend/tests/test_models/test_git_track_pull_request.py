"""Integration tests for the GitTrackPullRequest model
(backend/app/models/git_track_pull_request.py).

See docs/data-model.md (GitTrackPullRequest, GitPullRequestType Enum,
GitPullRequestState Enum) and
docs/features/packages/git-track-release-detection.md (Data Model >
GitTrackPullRequest). Only the persistence contract is covered here;
discovery, the upsert, the deletion of open rows, and delivery derivation
are Git track release detection behavior.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import (
    CheckConstraint,
    UniqueConstraint,
    delete,
    insert,
    inspect,
    select,
    text,
)
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import RelationshipProperty

from app.core.enums import GitPullRequestState, GitPullRequestType, WorkflowType
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.ticket_package_track import TicketPackageTrack

TicketPackageTrackFactory = Callable[..., Awaitable[TicketPackageTrack]]
GitTrackPullRequestFactory = Callable[..., Awaitable[GitTrackPullRequest]]

_DOCUMENTED_COLUMNS = {
    "id",
    "ticket_package_track_id",
    "pull_request_type",
    "repository",
    "number",
    "state",
    "upstream_created_at",
    "upstream_closed_at",
    "created_at",
    "updated_at",
}
_NOT_NULL_COLUMNS = _DOCUMENTED_COLUMNS - {"upstream_closed_at"}

# Documented VARCHAR lengths (docs/data-model.md, GitTrackPullRequest).
# `state` is bounded more tightly by its CHECK.
_COLUMN_LENGTHS = {"pull_request_type": 20, "repository": 255}

_UNIQUE = "uq_git_track_pull_request_track_id_repository_number"
_TRACK_FK = "git_track_pull_request_ticket_package_track_id_fkey"
_NUMBER_CHECK = "chk_git_track_pull_request_number_positive"
_STATE_CHECK = "chk_git_track_pull_request_state_valid"
_CLOSED_AT_CHECK = "chk_git_track_pull_request_closed_at_coherence"

_OPENED_AT = datetime(2099, 3, 1, 8, 0, tzinfo=UTC)
_CLOSED_AT = datetime(2099, 3, 2, 17, 30, tzinfo=UTC)


async def _git_track(factory: TicketPackageTrackFactory) -> TicketPackageTrack:
    return await factory(
        workflow_type=WorkflowType.GIT.value, reference="EXAMPLE:Git:1.0"
    )


def _row(track_id: uuid.UUID, **overrides: Any) -> dict[str, Any]:
    """Core INSERT values of a valid open pull request."""
    values: dict[str, Any] = {
        "ticket_package_track_id": track_id,
        "pull_request_type": GitPullRequestType.PACKAGE.value,
        "repository": "pool/example",
        "number": 1,
        "state": GitPullRequestState.OPEN.value,
        "upstream_created_at": _OPENED_AT,
        "upstream_closed_at": None,
    }
    values.update(overrides)
    return values


@pytest.mark.integration
class TestGitTrackPullRequestCreation:
    async def test_create_with_defaults(
        self, git_track_pull_request_factory: GitTrackPullRequestFactory
    ) -> None:
        pull_request = await git_track_pull_request_factory()

        assert pull_request.id.version == 7
        assert pull_request.ticket_package_track_id is not None
        assert pull_request.pull_request_type == "package"
        assert pull_request.repository.startswith("pool/example-")
        assert pull_request.number > 0
        assert pull_request.state == "open"
        assert pull_request.upstream_created_at is not None
        assert pull_request.upstream_closed_at is None
        assert pull_request.created_at is not None
        assert pull_request.updated_at is not None

    async def test_create_with_every_column(
        self,
        db_session: AsyncSession,
        ticket_package_track_factory: TicketPackageTrackFactory,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        track = await _git_track(ticket_package_track_factory)
        pull_request = await git_track_pull_request_factory(
            ticket_package_track_id=track.id,
            pull_request_type=GitPullRequestType.CODESTREAM.value,
            repository="products/EXAMPLE",
            number=42,
            state=GitPullRequestState.MERGED.value,
            upstream_created_at=_OPENED_AT,
            upstream_closed_at=_CLOSED_AT,
        )
        pull_request_id = pull_request.id
        db_session.expunge(pull_request)

        reloaded = await db_session.get(GitTrackPullRequest, pull_request_id)
        assert reloaded is not None
        assert reloaded.ticket_package_track_id == track.id
        assert reloaded.pull_request_type == "codestream"
        assert reloaded.repository == "products/EXAMPLE"
        assert reloaded.number == 42
        assert reloaded.state == "merged"
        assert reloaded.upstream_created_at == _OPENED_AT
        assert reloaded.upstream_closed_at == _CLOSED_AT

    async def test_raw_insert_applies_server_defaults(
        self,
        db_session: AsyncSession,
        ticket_package_track_factory: TicketPackageTrackFactory,
    ) -> None:
        """A raw SQL INSERT bypasses every Python-side default, so the
        database must supply `id` and the timestamps."""
        track = await _git_track(ticket_package_track_factory)
        result = await db_session.execute(
            text(
                "INSERT INTO git_track_pull_request (ticket_package_track_id, "
                "pull_request_type, repository, number, state, upstream_created_at) "
                "VALUES (:track_id, 'package', 'pool/example', 1, 'open', :opened) "
                "RETURNING id, created_at, updated_at, now() AS transaction_time"
            ),
            {"track_id": track.id, "opened": _OPENED_AT},
        )
        row = result.one()
        assert isinstance(row.id, uuid.UUID)
        assert row.id.version == 7
        assert row.created_at.tzinfo is not None
        assert row.created_at == row.transaction_time
        assert row.updated_at == row.created_at


@pytest.mark.unit
class TestGitTrackPullRequestSchemaShape:
    """Exactly the documented columns, constraints, and index set
    (docs/data-model.md, GitTrackPullRequest): no author, title, body, branch,
    or commit column, no CHECK on Category B `pull_request_type`, and no
    standalone index."""

    def test_columns_match_documented_set(self) -> None:
        assert set(GitTrackPullRequest.__table__.columns.keys()) == _DOCUMENTED_COLUMNS

    def test_nullability(self) -> None:
        assert {
            c.name for c in GitTrackPullRequest.__table__.columns if not c.nullable
        } == _NOT_NULL_COLUMNS

    def test_unique_constraint(self) -> None:
        table = GitTrackPullRequest.metadata.tables["git_track_pull_request"]
        uniques = {
            (constraint.name, tuple(column.name for column in constraint.columns))
            for constraint in table.constraints
            if isinstance(constraint, UniqueConstraint)
        }
        assert uniques == {
            (_UNIQUE, ("ticket_package_track_id", "repository", "number"))
        }

    def test_exact_check_constraint_set(self) -> None:
        table = GitTrackPullRequest.metadata.tables["git_track_pull_request"]
        checks = {c.name for c in table.constraints if isinstance(c, CheckConstraint)}
        assert checks == {_NUMBER_CHECK, _STATE_CHECK, _CLOSED_AT_CHECK}

    def test_no_standalone_index(self) -> None:
        """The unique constraint leads with the track and serves every
        documented lookup."""
        table = GitTrackPullRequest.metadata.tables["git_track_pull_request"]
        assert table.indexes == set()

    def test_foreign_key_uses_ondelete_restrict(self) -> None:
        (fk,) = GitTrackPullRequest.__table__.c.ticket_package_track_id.foreign_keys
        assert fk.target_fullname == "ticket_package_track.id"
        assert fk.ondelete == "RESTRICT"

    @pytest.mark.parametrize(
        ("owner", "name", "target", "reverse", "uselist"),
        [
            (
                TicketPackageTrack,
                "git_pull_requests",
                GitTrackPullRequest,
                "ticket_package_track",
                True,
            ),
            (
                GitTrackPullRequest,
                "ticket_package_track",
                TicketPackageTrack,
                "git_pull_requests",
                False,
            ),
        ],
    )
    def test_relationships_back_populate(
        self, owner: type, name: str, target: type, reverse: str, uselist: bool
    ) -> None:
        relationship: RelationshipProperty[Any] = inspect(owner).relationships[name]
        assert relationship.mapper.class_ is target
        assert relationship.back_populates == reverse
        assert relationship.uselist is uselist

    def test_git_pull_requests_use_passive_deletes_all(self) -> None:
        """The ORM never nulls or deletes a pull request row; the RESTRICT FK
        rejects a track delete instead."""
        relationship = TicketPackageTrack.git_pull_requests.property
        assert relationship.passive_deletes == "all"
        assert not relationship.cascade.delete


@pytest.mark.integration
class TestGitTrackPullRequestDatabaseIndexes:
    async def test_only_the_unique_constraint_index_exists(
        self, db_session: AsyncSession
    ) -> None:
        result = await db_session.execute(
            text(
                "SELECT indexname, indexdef FROM pg_indexes "
                "WHERE tablename = 'git_track_pull_request' "
                "AND indexname <> 'git_track_pull_request_pkey'"
            )
        )
        definitions: dict[str, str] = dict(result.all())
        assert set(definitions) == {_UNIQUE}
        assert definitions[_UNIQUE].startswith("CREATE UNIQUE INDEX")
        assert definitions[_UNIQUE].endswith(
            "USING btree (ticket_package_track_id, repository, number)"
        )


@pytest.mark.integration
class TestGitTrackPullRequestColumnLengths:
    @pytest.mark.parametrize(("column", "length"), list(_COLUMN_LENGTHS.items()))
    async def test_documented_maximum_accepted(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        column: str,
        length: int,
    ) -> None:
        pull_request = await git_track_pull_request_factory(**{column: "a" * length})
        assert len(getattr(pull_request, column)) == length

    @pytest.mark.parametrize(("column", "length"), list(_COLUMN_LENGTHS.items()))
    async def test_value_over_documented_maximum_rejected(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        column: str,
        length: int,
    ) -> None:
        with pytest.raises(DataError, match="value too long"):
            await git_track_pull_request_factory(**{column: "a" * (length + 1)})


@pytest.mark.integration
class TestGitTrackPullRequestUniqueness:
    async def test_same_pull_request_on_same_track_rejected(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        existing = await git_track_pull_request_factory(
            repository="pool/example", number=7
        )
        db_session.add(
            GitTrackPullRequest(
                **_row(
                    existing.ticket_package_track_id,
                    pull_request_type=GitPullRequestType.CODESTREAM.value,
                    repository="pool/example",
                    number=7,
                )
            )
        )
        with pytest.raises(IntegrityError, match=_UNIQUE):
            await db_session.flush()

    async def test_same_pull_request_on_different_tracks_accepted(
        self, git_track_pull_request_factory: GitTrackPullRequestFactory
    ) -> None:
        """One pull request can count for several tracks: one row each."""
        first = await git_track_pull_request_factory(
            repository="pool/example", number=7
        )
        second = await git_track_pull_request_factory(
            repository="pool/example", number=7
        )
        assert first.ticket_package_track_id != second.ticket_package_track_id

    @pytest.mark.parametrize(
        ("repository", "number"), [("pool/example", 8), ("pool/other", 7)]
    )
    async def test_other_pull_request_on_same_track_accepted(
        self,
        ticket_package_track_factory: TicketPackageTrackFactory,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        repository: str,
        number: int,
    ) -> None:
        track = await _git_track(ticket_package_track_factory)
        await git_track_pull_request_factory(
            ticket_package_track_id=track.id, repository="pool/example", number=7
        )
        await git_track_pull_request_factory(
            ticket_package_track_id=track.id, repository=repository, number=number
        )


@pytest.mark.integration
class TestGitTrackPullRequestNotNullConstraints:
    @pytest.mark.parametrize("column", sorted(_NOT_NULL_COLUMNS - {"id"}))
    async def test_explicit_null_rejected(
        self,
        db_session: AsyncSession,
        ticket_package_track_factory: TicketPackageTrackFactory,
        column: str,
    ) -> None:
        """A Core INSERT with an explicit NULL bypasses the ORM, which
        would otherwise omit a `None` server-defaulted column."""
        track = await _git_track(ticket_package_track_factory)
        with pytest.raises(IntegrityError, match="not-null"):
            await db_session.execute(
                insert(GitTrackPullRequest).values(_row(track.id, **{column: None}))
            )


@pytest.mark.integration
class TestGitTrackPullRequestNumberCheckConstraint:
    @pytest.mark.parametrize("number", [0, -1])
    async def test_non_positive_number_rejected(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        number: int,
    ) -> None:
        with pytest.raises(IntegrityError, match=_NUMBER_CHECK):
            await git_track_pull_request_factory(number=number)

    async def test_number_one_accepted(
        self, git_track_pull_request_factory: GitTrackPullRequestFactory
    ) -> None:
        pull_request = await git_track_pull_request_factory(number=1)
        assert pull_request.number == 1


@pytest.mark.integration
class TestGitTrackPullRequestStateCheckConstraint:
    """`state` is Category A, protected by
    `chk_git_track_pull_request_state_valid` (docs/data-model.md,
    GitPullRequestState Enum)."""

    @pytest.mark.parametrize("state", list(GitPullRequestState), ids=lambda s: s.name)
    async def test_every_member_accepted(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        state: GitPullRequestState,
    ) -> None:
        pull_request = await git_track_pull_request_factory(state=state.value)
        await db_session.refresh(pull_request)
        assert pull_request.state == state.value

    @pytest.mark.parametrize("value", ["OPEN", "Merged", "draft", "reopened", ""])
    async def test_invalid_value_rejected_on_insert(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        value: str,
    ) -> None:
        with pytest.raises(IntegrityError, match=_STATE_CHECK):
            await git_track_pull_request_factory(
                state=value, upstream_closed_at=_CLOSED_AT
            )

    async def test_invalid_value_rejected_on_update(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory(
            state=GitPullRequestState.MERGED.value
        )
        with pytest.raises(IntegrityError, match=_STATE_CHECK):
            await db_session.execute(
                text(
                    "UPDATE git_track_pull_request SET state = 'declined' "
                    "WHERE id = :id"
                ),
                {"id": pull_request.id},
            )


@pytest.mark.integration
class TestGitTrackPullRequestPullRequestType:
    """`pull_request_type` is Category B: no CHECK constraint; the writing
    service validates against `GitPullRequestType` (docs/data-model.md,
    GitPullRequestType Enum)."""

    @pytest.mark.parametrize(
        "pull_request_type", list(GitPullRequestType), ids=lambda t: t.name
    )
    async def test_every_member_accepted(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        pull_request_type: GitPullRequestType,
    ) -> None:
        pull_request = await git_track_pull_request_factory(
            pull_request_type=pull_request_type.value
        )
        assert pull_request.pull_request_type == pull_request_type.value

    async def test_arbitrary_value_accepted_at_model_layer(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory(
            pull_request_type="uncategorized"
        )
        await db_session.refresh(pull_request)
        assert pull_request.pull_request_type == "uncategorized"


@pytest.mark.integration
class TestGitTrackPullRequestClosedAtCoherence:
    """`upstream_closed_at` is `NULL` exactly while the pull request is
    `open` (`chk_git_track_pull_request_closed_at_coherence`)."""

    async def test_open_with_closed_at_rejected(
        self, git_track_pull_request_factory: GitTrackPullRequestFactory
    ) -> None:
        with pytest.raises(IntegrityError, match=_CLOSED_AT_CHECK):
            await git_track_pull_request_factory(
                state=GitPullRequestState.OPEN.value, upstream_closed_at=_CLOSED_AT
            )

    @pytest.mark.parametrize(
        "state",
        [GitPullRequestState.MERGED, GitPullRequestState.CLOSED],
        ids=lambda s: s.name,
    )
    async def test_merged_or_closed_without_closed_at_rejected(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        state: GitPullRequestState,
    ) -> None:
        with pytest.raises(IntegrityError, match=_CLOSED_AT_CHECK):
            await git_track_pull_request_factory(
                state=state.value, upstream_closed_at=None
            )

    @pytest.mark.parametrize(
        "state",
        [GitPullRequestState.MERGED, GitPullRequestState.CLOSED],
        ids=lambda s: s.name,
    )
    async def test_merged_or_closed_with_closed_at_accepted(
        self,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
        state: GitPullRequestState,
    ) -> None:
        pull_request = await git_track_pull_request_factory(
            state=state.value, upstream_closed_at=_CLOSED_AT
        )
        assert pull_request.upstream_closed_at == _CLOSED_AT

    async def test_reopen_keeping_closed_at_rejected(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        """A closed pull request can be reopened; its row becomes `open`
        again only together with a `NULL` close time."""
        pull_request = await git_track_pull_request_factory(
            state=GitPullRequestState.CLOSED.value, upstream_closed_at=_CLOSED_AT
        )

        with pytest.raises(IntegrityError, match=_CLOSED_AT_CHECK):
            await db_session.execute(
                text("UPDATE git_track_pull_request SET state = 'open' WHERE id = :id"),
                {"id": pull_request.id},
            )

    async def test_reopen_with_null_closed_at_accepted(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory(
            state=GitPullRequestState.CLOSED.value, upstream_closed_at=_CLOSED_AT
        )
        pull_request.state = GitPullRequestState.OPEN.value
        pull_request.upstream_closed_at = None
        await db_session.flush()
        await db_session.refresh(pull_request)

        assert pull_request.state == "open"
        assert pull_request.upstream_closed_at is None


@pytest.mark.integration
class TestGitTrackPullRequestForeignKey:
    async def test_nonexistent_track_rejected(self, db_session: AsyncSession) -> None:
        db_session.add(GitTrackPullRequest(**_row(uuid.uuid7())))
        with pytest.raises(IntegrityError, match=_TRACK_FK):
            await db_session.flush()


@pytest.mark.integration
class TestTrackDeleteRestrictedWhilePullRequestsExist:
    """Tracks are soft-deleted only. The FK uses `ON DELETE RESTRICT` and
    `TicketPackageTrack.git_pull_requests` uses `passive_deletes="all"`, so
    deleting a track with pull request rows fails on the FK instead of the
    ORM nulling their `ticket_package_track_id` first."""

    async def test_orm_delete_with_loaded_pull_requests_raises(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory()
        track = await db_session.get(
            TicketPackageTrack, pull_request.ticket_package_track_id
        )
        assert track is not None
        await db_session.refresh(track, ["git_pull_requests"])
        assert track.git_pull_requests == [pull_request]

        await db_session.delete(track)
        with pytest.raises(IntegrityError, match=_TRACK_FK):
            await db_session.flush()

    async def test_database_delete_raises(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory()
        track_id = pull_request.ticket_package_track_id
        db_session.expunge_all()

        with pytest.raises(IntegrityError, match=_TRACK_FK):
            await db_session.execute(
                delete(TicketPackageTrack).where(TicketPackageTrack.id == track_id)
            )

    async def test_deleting_an_open_row_leaves_the_track(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        """The detector deletes an open row that no longer carries the fix;
        the delete removes only that row."""
        pull_request = await git_track_pull_request_factory()
        track_id = pull_request.ticket_package_track_id

        await db_session.delete(pull_request)
        await db_session.flush()

        assert await db_session.get(TicketPackageTrack, track_id) is not None
        remaining = await db_session.execute(
            select(GitTrackPullRequest).where(
                GitTrackPullRequest.ticket_package_track_id == track_id
            )
        )
        assert remaining.scalars().all() == []


@pytest.mark.integration
class TestGitTrackPullRequestRelationship:
    async def test_track_without_pull_requests_loads_empty(
        self,
        db_session: AsyncSession,
        ticket_package_track_factory: TicketPackageTrackFactory,
    ) -> None:
        track = await _git_track(ticket_package_track_factory)
        await db_session.refresh(track, ["git_pull_requests"])
        assert track.git_pull_requests == []

    async def test_track_and_pull_requests_round_trip(
        self,
        db_session: AsyncSession,
        ticket_package_track_factory: TicketPackageTrackFactory,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        track = await _git_track(ticket_package_track_factory)
        first = await git_track_pull_request_factory(ticket_package_track_id=track.id)
        second = await git_track_pull_request_factory(
            ticket_package_track_id=track.id,
            pull_request_type=GitPullRequestType.CODESTREAM.value,
        )
        await git_track_pull_request_factory()

        await db_session.refresh(track, ["git_pull_requests"])
        await db_session.refresh(first, ["ticket_package_track"])

        assert {p.id for p in track.git_pull_requests} == {first.id, second.id}
        assert first.ticket_package_track is track

    async def test_append_through_track_persists_pull_request(
        self,
        db_session: AsyncSession,
        ticket_package_track_factory: TicketPackageTrackFactory,
    ) -> None:
        track = await _git_track(ticket_package_track_factory)
        await db_session.refresh(track, ["git_pull_requests"])

        track.git_pull_requests.append(
            GitTrackPullRequest(
                pull_request_type=GitPullRequestType.PACKAGE.value,
                repository="pool/example",
                number=3,
                state=GitPullRequestState.OPEN.value,
                upstream_created_at=_OPENED_AT,
            )
        )
        await db_session.flush()

        stored = (
            await db_session.execute(
                select(GitTrackPullRequest).where(
                    GitTrackPullRequest.ticket_package_track_id == track.id
                )
            )
        ).scalar_one()
        assert (stored.repository, stored.number) == ("pool/example", 3)


@pytest.mark.integration
class TestGitTrackPullRequestTimestamps:
    async def test_timestamps_are_timezone_aware(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory(
            state=GitPullRequestState.MERGED.value
        )
        await db_session.refresh(pull_request)
        assert pull_request.created_at.tzinfo is not None
        assert pull_request.updated_at.tzinfo is not None
        assert pull_request.upstream_created_at.tzinfo is not None
        assert pull_request.upstream_closed_at is not None
        assert pull_request.upstream_closed_at.tzinfo is not None

    async def test_updated_at_advances_on_update(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        """Backdating pattern (docs/features/platform/testing-strategy.md,
        `server_default=func.now()` and `onupdate=func.now()` Testing)."""
        pull_request = await git_track_pull_request_factory()
        backdated = datetime.now(UTC) - timedelta(days=7)
        pull_request.updated_at = backdated
        await db_session.flush()
        await db_session.refresh(pull_request)
        assert pull_request.updated_at == backdated

        pull_request.state = GitPullRequestState.MERGED.value
        pull_request.upstream_closed_at = _CLOSED_AT
        await db_session.flush()
        await db_session.refresh(pull_request)

        assert pull_request.updated_at > backdated

    async def test_created_at_unchanged_on_update(
        self,
        db_session: AsyncSession,
        git_track_pull_request_factory: GitTrackPullRequestFactory,
    ) -> None:
        pull_request = await git_track_pull_request_factory()
        backdated = datetime.now(UTC) - timedelta(days=7)
        pull_request.created_at = backdated
        await db_session.flush()

        pull_request.state = GitPullRequestState.CLOSED.value
        pull_request.upstream_closed_at = _CLOSED_AT
        await db_session.flush()
        await db_session.refresh(pull_request)

        assert pull_request.created_at == backdated
