"""Integration tests for the Product release evidence Alembic migration
(backend/alembic/versions/f68b22121e0b_add_ticket_package_product_release_evidence.py).

Verifies that upgrading from the previous head adds the nullable
`release_evidence VARCHAR(20)` column and exactly
`chk_ticket_package_product_release_evidence_coherence`
(`docs/data-model.md`, TicketPackageProduct), that every existing occurrence
with `released_at` receives `advisory` before the constraint is added while
every other occurrence keeps `NULL`, that the upgrade creates no audit event
(`docs/features/packages/package-model.md`, Product Release Confirmation),
and that the constraint then rejects an incoherent row (the complete matrix
is in `tests/test_models/test_ticket_package_product.py`). Downgrade removes
exactly what the revision added and keeps every `released_at`, including
for an occurrence released by `codestream_ga` evidence, which becomes
unreleased in the previous schema; re-upgrade restores the revision.

See `tests/test_migrations/conftest.py` for the shared Alembic test
infrastructure (dedicated database fixture, isolated config helper).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

from alembic import command
from app.config import settings
from tests.test_migrations.conftest import isolated_alembic_config, run_sync

_PREVIOUS_HEAD = "0abdce960fac"
_REVISION = "f68b22121e0b"

_CONSTRAINT = "chk_ticket_package_product_release_evidence_coherence"
_EXPECTED_CHECK = (
    "CHECK ((((release_evidence IS NULL) AND (released_at IS NULL)) "
    "OR ((release_evidence IS NOT NULL) AND ((release_evidence)::text = ANY "
    "((ARRAY['advisory'::character varying, "
    "'track_release'::character varying])::text[])) "
    "AND (released_at IS NOT NULL)) "
    "OR (((release_evidence)::text = 'codestream_ga'::text) "
    "AND (released_at IS NULL))))"
)
_RELEASED_AT = datetime(2099, 1, 2, 3, 4, 5, tzinfo=UTC)
_ROWS: tuple[tuple[str, datetime | None], ...] = (
    ("cpe:/o:example:alpha:1", _RELEASED_AT),
    ("cpe:/o:example:beta:1", None),
)
"""(Product CPE, released_at) of the occurrences of the previous revision."""

type _Row = tuple[str, datetime | None]
"""(Product CPE, released_at), ordered by CPE."""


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


def _insert_track(database_url: str) -> Any:
    """One Ticket with one package and one IBS track; returns the track id."""
    _execute(database_url, "INSERT INTO ticket (sequence_id) VALUES (1)")
    package_id = _execute(
        database_url,
        "INSERT INTO ticket_package (ticket_id, package_name) "
        "SELECT id, 'example-package' FROM ticket RETURNING id",
    )
    return _execute(
        database_url,
        "INSERT INTO ticket_package_track (ticket_package_id, workflow_type, "
        "reference) VALUES (:package_id, 'ibs', 'EXAMPLE:1:Update') RETURNING id",
        package_id=package_id,
    )


def _insert_occurrence(
    database_url: str,
    track_id: Any,
    cpe: str,
    released_at: datetime | None,
    *,
    release_evidence: str | None = None,
    with_evidence: bool = False,
) -> None:
    """A catalog Product and its occurrence below `track_id` in one
    statement, so that a rejected occurrence leaves no Product behind.
    Without `with_evidence`, only the columns of the previous revision are
    written."""
    evidence_column = ", release_evidence" if with_evidence else ""
    evidence_value = ", :release_evidence" if with_evidence else ""
    _execute(
        database_url,
        "WITH product_row AS ("
        "INSERT INTO product (name, version, display_name, cpe, "
        "catalog_last_seen_at) VALUES ('example', '1', :cpe, :cpe, now()) "
        "RETURNING id) "
        "INSERT INTO ticket_package_product (ticket_package_track_id, "
        f"product_id, released_at{evidence_column}) "
        f"SELECT :track_id, id, :released_at{evidence_value} FROM product_row",
        cpe=cpe,
        track_id=track_id,
        released_at=released_at,
        release_evidence=release_evidence,
    )


async def _state_async(
    database_url: str,
) -> tuple[str, dict[str, str], dict[str, tuple[str, str]], list[_Row], int]:
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as conn:
            version = (
                await conn.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
            constraints = await conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conrelid = 'ticket_package_product'::regclass "
                    "AND contype IN ('c', 'f', 'u', 'p')"
                )
            )
            columns = await conn.execute(
                text(
                    "SELECT column_name, data_type, is_nullable, "
                    "character_maximum_length "
                    "FROM information_schema.columns "
                    "WHERE table_name = 'ticket_package_product'"
                )
            )
            rows = await conn.execute(
                text(
                    "SELECT p.cpe, o.released_at FROM ticket_package_product o "
                    "JOIN product p ON p.id = o.product_id ORDER BY p.cpe"
                )
            )
            events = (
                await conn.execute(text("SELECT count(*) FROM ticket_audit_event"))
            ).scalar_one()
            return (
                version,
                {row.conname: row.pg_get_constraintdef for row in constraints},
                {
                    row.column_name: (
                        row.data_type,
                        f"{row.is_nullable}:{row.character_maximum_length}",
                    )
                    for row in columns
                },
                [(row.cpe, row.released_at) for row in rows],
                events,
            )
    finally:
        await engine.dispose()


def _state(
    database_url: str,
) -> tuple[str, dict[str, str], dict[str, tuple[str, str]], list[_Row], int]:
    return run_sync(_state_async(database_url))


async def _evidence_async(database_url: str) -> list[tuple[str, str | None]]:
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as conn:
            rows = await conn.execute(
                text(
                    "SELECT p.cpe, o.release_evidence FROM ticket_package_product o "
                    "JOIN product p ON p.id = o.product_id ORDER BY p.cpe"
                )
            )
            return [(row.cpe, row.release_evidence) for row in rows]
    finally:
        await engine.dispose()


def _assert_previous(
    database_url: str,
    previous_constraints: dict[str, str],
    previous_columns: dict[str, tuple[str, str]],
    rows: list[_Row],
) -> None:
    version, constraints, columns, current_rows, events = _state(database_url)
    assert version == _PREVIOUS_HEAD
    assert constraints == previous_constraints
    assert columns == previous_columns
    assert current_rows == rows
    assert events == 0


def _assert_upgraded(
    database_url: str,
    previous_constraints: dict[str, str],
    previous_columns: dict[str, tuple[str, str]],
    rows: list[_Row],
) -> None:
    version, constraints, columns, current_rows, events = _state(database_url)
    assert version == _REVISION
    assert constraints == {**previous_constraints, _CONSTRAINT: _EXPECTED_CHECK}
    assert columns == {
        **previous_columns,
        "release_evidence": ("character varying", "YES:20"),
    }
    assert current_rows == rows
    # The backfill creates no audit event.
    assert events == 0


@pytest.mark.integration
class TestReleaseEvidenceMigration:
    def test_upgrade_backfills_advisory_and_adds_the_constraint(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A released occurrence receives `advisory`, an unreleased one keeps
        `NULL`; every `released_at` is unchanged."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        cfg = isolated_alembic_config()
        url = alembic_test_database_url

        command.upgrade(cfg, _PREVIOUS_HEAD)
        track_id = _insert_track(url)
        for cpe, released_at in _ROWS:
            _insert_occurrence(url, track_id, cpe, released_at)
        _, previous_constraints, previous_columns, _, _ = _state(url)
        assert "ticket_package_product_product_id_fkey" in previous_constraints

        command.upgrade(cfg, _REVISION)

        _assert_upgraded(url, previous_constraints, previous_columns, list(_ROWS))
        assert run_sync(_evidence_async(url)) == [
            ("cpe:/o:example:alpha:1", "advisory"),
            ("cpe:/o:example:beta:1", None),
        ]

    @pytest.mark.parametrize(
        ("release_evidence", "released_at"),
        [
            pytest.param(None, _RELEASED_AT, id="time-without-evidence"),
            pytest.param("advisory", None, id="advisory-without-time"),
            pytest.param("track_release", None, id="track-release-without-time"),
            pytest.param("codestream_ga", _RELEASED_AT, id="ga-with-time"),
            pytest.param("manual", _RELEASED_AT, id="unknown-value-with-time"),
            pytest.param("manual", None, id="unknown-value-without-time"),
        ],
    )
    def test_constraint_rejects_incoherent_rows_after_upgrade(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
        release_evidence: str | None,
        released_at: datetime | None,
    ) -> None:
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        cfg = isolated_alembic_config()
        url = alembic_test_database_url

        command.upgrade(cfg, _REVISION)
        track_id = _insert_track(url)

        with pytest.raises(IntegrityError, match=_CONSTRAINT):
            _insert_occurrence(
                url,
                track_id,
                "cpe:/o:example:gamma:1",
                released_at,
                release_evidence=release_evidence,
                with_evidence=True,
            )

    def test_upgrade_downgrade_reupgrade_cycle(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Exactly the column and the constraint are added and removed; every
        other column and constraint keeps its definition, and every
        `released_at` survives the cycle. An occurrence released by
        `codestream_ga` evidence keeps `released_at = NULL` in the previous
        schema."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        cfg = isolated_alembic_config()
        url = alembic_test_database_url

        command.upgrade(cfg, _PREVIOUS_HEAD)
        track_id = _insert_track(url)
        for cpe, released_at in _ROWS:
            _insert_occurrence(url, track_id, cpe, released_at)
        _, previous_constraints, previous_columns, _, _ = _state(url)

        command.upgrade(cfg, _REVISION)
        _insert_occurrence(
            url,
            track_id,
            "cpe:/o:example:gamma:1",
            None,
            release_evidence="codestream_ga",
            with_evidence=True,
        )
        rows: list[_Row] = [*_ROWS, ("cpe:/o:example:gamma:1", None)]
        _assert_upgraded(url, previous_constraints, previous_columns, rows)

        command.downgrade(cfg, _PREVIOUS_HEAD)
        _assert_previous(url, previous_constraints, previous_columns, rows)

        command.upgrade(cfg, _REVISION)
        _assert_upgraded(url, previous_constraints, previous_columns, rows)
        # The re-upgrade backfills from `released_at` again: the occurrence
        # whose `codestream_ga` evidence the downgrade dropped is unreleased.
        assert run_sync(_evidence_async(url)) == [
            ("cpe:/o:example:alpha:1", "advisory"),
            ("cpe:/o:example:beta:1", None),
            ("cpe:/o:example:gamma:1", None),
        ]
