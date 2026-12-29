"""Integration tests for the Git track pull request Alembic migration
(backend/alembic/versions/0a878574cf87_add_git_track_pull_request.py).

Verifies that upgrading from the previous head creates exactly the
`git_track_pull_request` table documented in `docs/data-model.md`
(GitTrackPullRequest): columns, types, nullability, server defaults, the
primary key, the `ticket_package_track_id` foreign key with
`ON DELETE RESTRICT`, the track-leading UNIQUE
`(ticket_package_track_id, repository, number)`, the three CHECK
expressions, and no standalone index. It also verifies that
`ticket_package_track.fix_evidence_count` is added as a nullable `INTEGER`
with `chk_ticket_package_track_fix_evidence_count_coherence`, that the
existing IBS and Git tracks receive `NULL` and are otherwise unchanged, and
that the CHECK then rejects a count on the IBS track and a non-positive
count on the Git track (the complete matrices are in
`tests/test_models/test_git_track_pull_request.py` and
`tests/test_models/test_ticket_package_track.py`). Downgrade removes the
table, the column, and the CHECK and keeps every track; re-upgrade restores
the revision.

`alembic check` is deliberately not invoked in-process; see
`test_ibs_track_evidence_migration.py` for the reason.

See `tests/test_migrations/conftest.py` for the shared Alembic test
infrastructure (dedicated database fixture, isolated config helper).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, TypedDict

import pytest
from sqlalchemy import Dialect, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.types import DateTime, TypeEngine

from alembic import command
from app.config import settings
from tests.test_migrations.conftest import isolated_alembic_config, run_sync

_PREVIOUS_HEAD = "69d323aea3d6"
_REVISION = "0a878574cf87"

_TABLE = "git_track_pull_request"
_TRACK_TABLE = "ticket_package_track"
_FIX_EVIDENCE_CHECK = "chk_ticket_package_track_fix_evidence_count_coherence"

_UUID_PK_DEFAULT = "uuidv7()"
_NOW_DEFAULT = "now()"

Column = tuple[str, str, bool, str | None]

_EXPECTED_COLUMNS: list[Column] = [
    ("id", "UUID", False, _UUID_PK_DEFAULT),
    ("ticket_package_track_id", "UUID", False, None),
    ("pull_request_type", "VARCHAR(20)", False, None),
    ("repository", "VARCHAR(255)", False, None),
    ("number", "INTEGER", False, None),
    ("state", "VARCHAR(20)", False, None),
    ("upstream_created_at", "TIMESTAMPTZ", False, None),
    ("upstream_closed_at", "TIMESTAMPTZ", True, None),
    ("created_at", "TIMESTAMPTZ", False, _NOW_DEFAULT),
    ("updated_at", "TIMESTAMPTZ", False, _NOW_DEFAULT),
]
_EXPECTED_CHECKS = {
    "chk_git_track_pull_request_number_positive": "CHECK ((number > 0))",
    "chk_git_track_pull_request_state_valid": (
        "CHECK (((state)::text = ANY ((ARRAY['open'::character varying, "
        "'merged'::character varying, 'closed'::character varying])::text[])))"
    ),
    "chk_git_track_pull_request_closed_at_coherence": (
        "CHECK ((((state)::text = 'open'::text) = (upstream_closed_at IS NULL)))"
    ),
}
_EXPECTED_UNIQUE = (
    "uq_git_track_pull_request_track_id_repository_number",
    ("ticket_package_track_id", "repository", "number"),
)
_EXPECTED_FIX_EVIDENCE_CHECK = (
    "CHECK (((fix_evidence_count IS NULL) OR "
    "(((workflow_type)::text = 'git'::text) AND (fix_evidence_count > 0))))"
)
_FIX_EVIDENCE_COLUMN: Column = ("fix_evidence_count", "INTEGER", True, None)

_IBS_REFERENCE = "EXAMPLE:1:Update"
_GIT_REFERENCE = "EXAMPLE:Git:1.0"
_UPDATED_AT = datetime(2099, 1, 2, 3, 4, 5, tzinfo=UTC)

type _Track = tuple[str, str, str, str, datetime]
"""(reference, workflow_type, status, delivery_status, updated_at), ordered
by reference."""

_TRACKS: list[_Track] = sorted(
    [
        (_IBS_REFERENCE, "ibs", "FIXED", "RELEASED", _UPDATED_AT),
        (_GIT_REFERENCE, "git", "FIXED", "IN_PROGRESS", _UPDATED_AT),
    ]
)
"""The tracks of the previous revision: one IBS and one Git track."""


class _TableFacts(TypedDict):
    columns: list[Column]
    primary_key: list[str]
    foreign_keys: list[dict[str, Any]]
    unique_constraints: list[dict[str, Any]]
    standalone_indexes: list[dict[str, Any]]


class _State(TypedDict):
    version: str
    tables: set[str]
    table: _TableFacts | None
    track_columns: list[Column]
    constraints: dict[str, dict[str, str]]
    tracks: list[_Track]
    fix_evidence_counts: dict[str, int | None] | None
    pull_requests: int | None


def _describe_type(column_type: TypeEngine[Any], dialect: Dialect) -> str:
    """Render a reflected column type; `TIMESTAMPTZ` distinguishes a
    timezone-aware timestamp from a bare `TIMESTAMP`."""
    if isinstance(column_type, DateTime):
        return "TIMESTAMPTZ" if column_type.timezone else "TIMESTAMP"
    return str(column_type.compile(dialect=dialect))


def _columns(inspector: Any, dialect: Dialect, table: str) -> list[Column]:
    return [
        (
            column["name"],
            _describe_type(column["type"], dialect),
            column["nullable"],
            column["default"],
        )
        for column in inspector.get_columns(table)
    ]


async def _execute_async(database_url: str, sql: str, **params: Any) -> Any:
    engine = create_async_engine(database_url)
    try:
        async with engine.begin() as conn:
            result = await conn.execute(text(sql), params)
            return result.scalar_one() if result.returns_rows else None
    finally:
        await engine.dispose()


def _execute(database_url: str, sql: str, **params: Any) -> Any:
    return run_sync(_execute_async(database_url, sql, **params))


async def _state_async(database_url: str) -> _State:
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as conn:

            def _sync_inspect(sync_conn: Any) -> tuple[set[str], _TableFacts | None]:
                inspector = inspect(sync_conn)
                tables = set(inspector.get_table_names())
                facts: _TableFacts | None = None
                if _TABLE in tables:
                    facts = {
                        "columns": _columns(inspector, sync_conn.dialect, _TABLE),
                        "primary_key": inspector.get_pk_constraint(_TABLE)[
                            "constrained_columns"
                        ],
                        "foreign_keys": inspector.get_foreign_keys(_TABLE),
                        "unique_constraints": inspector.get_unique_constraints(_TABLE),
                        # Indexes backing a unique constraint are reported
                        # with `duplicates_constraint`; anything else is a
                        # standalone index.
                        "standalone_indexes": [
                            index
                            for index in inspector.get_indexes(_TABLE)
                            if not index.get("duplicates_constraint")
                        ],
                    }
                return tables, facts

            def _sync_track_columns(sync_conn: Any) -> list[Column]:
                return _columns(inspect(sync_conn), sync_conn.dialect, _TRACK_TABLE)

            tables, facts = await conn.run_sync(_sync_inspect)
            track_columns = await conn.run_sync(_sync_track_columns)
            version = (
                await conn.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
            constraint_rows = await conn.execute(
                text(
                    "SELECT conrelid::regclass::text AS relation, conname, "
                    "pg_get_constraintdef(oid) AS definition FROM pg_constraint "
                    "WHERE contype = 'c' AND conrelid::regclass::text "
                    "IN (:table, :track_table)"
                ),
                {"table": _TABLE, "track_table": _TRACK_TABLE},
            )
            constraints: dict[str, dict[str, str]] = {}
            for row in constraint_rows:
                constraints.setdefault(row.relation, {})[row.conname] = row.definition
            tracks = await conn.execute(
                text(
                    "SELECT reference, workflow_type, status, delivery_status, "
                    "updated_at FROM ticket_package_track ORDER BY reference"
                )
            )
            fix_evidence_counts: dict[str, int | None] | None = None
            if _FIX_EVIDENCE_COLUMN[0] in {column[0] for column in track_columns}:
                counts = await conn.execute(
                    text(
                        "SELECT reference, fix_evidence_count FROM ticket_package_track"
                    )
                )
                fix_evidence_counts = {
                    row.reference: row.fix_evidence_count for row in counts
                }
            pull_requests: int | None = None
            if _TABLE in tables:
                pull_requests = (
                    await conn.execute(
                        text("SELECT count(*) FROM git_track_pull_request")
                    )
                ).scalar_one()
            return {
                "version": version,
                "tables": tables,
                "table": facts,
                "track_columns": track_columns,
                "constraints": constraints,
                "tracks": [
                    (
                        row.reference,
                        row.workflow_type,
                        row.status,
                        row.delivery_status,
                        row.updated_at,
                    )
                    for row in tracks
                ],
                "fix_evidence_counts": fix_evidence_counts,
                "pull_requests": pull_requests,
            }
    finally:
        await engine.dispose()


def _state(database_url: str) -> _State:
    return run_sync(_state_async(database_url))


def _seed_previous(database_url: str) -> dict[str, Any]:
    """The previous revision with one Ticket, one package, and one IBS and
    one Git track, using only columns of that revision; returns the track
    ids by reference."""
    command.upgrade(isolated_alembic_config(), _PREVIOUS_HEAD)
    _execute(database_url, "INSERT INTO ticket (sequence_id) VALUES (1)")
    package_id = _execute(
        database_url,
        "INSERT INTO ticket_package (ticket_id, package_name) "
        "SELECT id, 'example-package' FROM ticket RETURNING id",
    )
    track_ids: dict[str, Any] = {}
    for reference, workflow_type, status, delivery_status, updated_at in _TRACKS:
        track_ids[reference] = _execute(
            database_url,
            "INSERT INTO ticket_package_track (ticket_package_id, workflow_type, "
            "reference, status, delivery_status, updated_at) VALUES (:package_id, "
            ":workflow_type, :reference, :status, :delivery_status, :updated_at) "
            "RETURNING id",
            package_id=package_id,
            workflow_type=workflow_type,
            reference=reference,
            status=status,
            delivery_status=delivery_status,
            updated_at=updated_at,
        )
    return track_ids


def _set_fix_evidence_count(database_url: str, track_id: Any, count: int) -> None:
    _execute(
        database_url,
        "UPDATE ticket_package_track SET fix_evidence_count = :count WHERE id = :id",
        count=count,
        id=track_id,
    )


def _insert_pull_request(database_url: str, track_id: Any) -> None:
    _execute(
        database_url,
        "INSERT INTO git_track_pull_request (ticket_package_track_id, "
        "pull_request_type, repository, number, state, upstream_created_at) "
        "VALUES (:track_id, 'package', 'pool/example-package', 7, 'open', "
        ":created_at)",
        track_id=track_id,
        created_at=_UPDATED_AT,
    )


def _assert_previous_schema(state: _State, previous: _State) -> None:
    assert state["version"] == _PREVIOUS_HEAD
    assert state["tables"] == previous["tables"]
    assert state["table"] is None
    assert state["track_columns"] == previous["track_columns"]
    assert state["constraints"] == previous["constraints"]
    assert state["fix_evidence_counts"] is None


def _assert_upgraded_schema(state: _State, previous: _State) -> None:
    assert state["version"] == _REVISION
    assert state["tables"] == previous["tables"] | {_TABLE}

    table = state["table"]
    assert table is not None
    assert table["columns"] == _EXPECTED_COLUMNS
    assert table["primary_key"] == ["id"]
    assert [
        (
            foreign_key["constrained_columns"],
            foreign_key["referred_table"],
            foreign_key["referred_columns"],
            foreign_key["options"].get("ondelete"),
        )
        for foreign_key in table["foreign_keys"]
    ] == [(["ticket_package_track_id"], _TRACK_TABLE, ["id"], "RESTRICT")]
    assert [
        (constraint["name"], tuple(constraint["column_names"]))
        for constraint in table["unique_constraints"]
    ] == [_EXPECTED_UNIQUE]
    # The unique constraint leads with the track and serves every
    # documented lookup (docs/data-model.md, GitTrackPullRequest).
    assert table["standalone_indexes"] == []
    assert state["constraints"][_TABLE] == _EXPECTED_CHECKS

    assert state["track_columns"] == [*previous["track_columns"], _FIX_EVIDENCE_COLUMN]
    assert state["constraints"][_TRACK_TABLE] == {
        **previous["constraints"][_TRACK_TABLE],
        _FIX_EVIDENCE_CHECK: _EXPECTED_FIX_EVIDENCE_CHECK,
    }


@pytest.mark.integration
class TestGitTrackPullRequestMigration:
    def test_upgrade_creates_the_table_and_the_column_and_keeps_every_track(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The existing IBS and Git tracks receive `NULL` and are otherwise
        unchanged, including `updated_at`; no pull request row is created."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        url = alembic_test_database_url
        _seed_previous(url)
        previous = _state(url)
        assert previous["table"] is None
        assert previous["tracks"] == _TRACKS

        command.upgrade(isolated_alembic_config(), _REVISION)

        upgraded = _state(url)
        _assert_upgraded_schema(upgraded, previous)
        assert upgraded["tracks"] == _TRACKS
        assert upgraded["fix_evidence_counts"] == {
            _IBS_REFERENCE: None,
            _GIT_REFERENCE: None,
        }
        assert upgraded["pull_requests"] == 0

    def test_fix_evidence_count_check_after_upgrade(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A count is positive and only on a Git track (docs/data-model.md,
        TicketPackageTrack); the complete matrix is in
        `tests/test_models/test_ticket_package_track.py`."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        url = alembic_test_database_url
        track_ids = _seed_previous(url)
        command.upgrade(isolated_alembic_config(), _REVISION)

        with pytest.raises(IntegrityError, match=_FIX_EVIDENCE_CHECK):
            _set_fix_evidence_count(url, track_ids[_IBS_REFERENCE], 1)
        with pytest.raises(IntegrityError, match=_FIX_EVIDENCE_CHECK):
            _set_fix_evidence_count(url, track_ids[_GIT_REFERENCE], 0)
        _set_fix_evidence_count(url, track_ids[_GIT_REFERENCE], 2)

        assert _state(url)["fix_evidence_counts"] == {
            _IBS_REFERENCE: None,
            _GIT_REFERENCE: 2,
        }

    def test_upgrade_downgrade_reupgrade_cycle(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The downgrade discards the pull request rows and the counts and
        keeps every track; re-upgrade restores the revision with `NULL`
        counts and no pull request row."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        cfg = isolated_alembic_config()
        url = alembic_test_database_url
        track_ids = _seed_previous(url)
        previous = _state(url)

        command.upgrade(cfg, _REVISION)
        _set_fix_evidence_count(url, track_ids[_GIT_REFERENCE], 3)
        _insert_pull_request(url, track_ids[_GIT_REFERENCE])
        upgraded = _state(url)
        _assert_upgraded_schema(upgraded, previous)
        assert upgraded["pull_requests"] == 1

        command.downgrade(cfg, _PREVIOUS_HEAD)
        downgraded = _state(url)
        _assert_previous_schema(downgraded, previous)
        assert downgraded["tracks"] == _TRACKS

        command.upgrade(cfg, _REVISION)
        reupgraded = _state(url)
        _assert_upgraded_schema(reupgraded, previous)
        assert reupgraded["tracks"] == _TRACKS
        assert reupgraded["fix_evidence_counts"] == {
            _IBS_REFERENCE: None,
            _GIT_REFERENCE: None,
        }
        assert reupgraded["pull_requests"] == 0
