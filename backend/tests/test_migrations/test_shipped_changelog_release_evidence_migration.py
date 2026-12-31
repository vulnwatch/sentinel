"""Integration tests for the `shipped_changelog` release evidence Alembic
migration
(backend/alembic/versions/1d9c1c73a079_add_shipped_changelog_release_evidence.py).

Verifies that upgrading from the previous head replaces only
`chk_ticket_package_product_release_evidence_coherence` with the expression
of `docs/data-model.md` (TicketPackageProduct), changes no existing row and
creates no audit event (`docs/features/packages/package-model.md`, Product
Release Confirmation), and that the constraint then accepts
`shipped_changelog` evidence without a time and rejects it with one (the
complete matrix is in `tests/test_models/test_ticket_package_product.py`).
Downgrade clears `shipped_changelog` evidence, keeps every other occurrence,
and restores the previous constraint; re-upgrade restores the revision.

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

_PREVIOUS_HEAD = "2e5446fafab5"
_REVISION = "1d9c1c73a079"

_CONSTRAINT = "chk_ticket_package_product_release_evidence_coherence"
_PREVIOUS_CHECK = (
    "CHECK ((((release_evidence IS NULL) AND (released_at IS NULL)) "
    "OR ((release_evidence IS NOT NULL) AND ((release_evidence)::text = ANY "
    "((ARRAY['advisory'::character varying, "
    "'track_release'::character varying])::text[])) "
    "AND (released_at IS NOT NULL)) "
    "OR (((release_evidence)::text = ANY "
    "((ARRAY['product_ga'::character varying, "
    "'codestream_ga'::character varying, "
    "'shipped_build'::character varying])::text[])) "
    "AND (released_at IS NULL))))"
)
_EXPECTED_CHECK = (
    "CHECK ((((release_evidence IS NULL) AND (released_at IS NULL)) "
    "OR ((release_evidence IS NOT NULL) AND ((release_evidence)::text = ANY "
    "((ARRAY['advisory'::character varying, "
    "'track_release'::character varying])::text[])) "
    "AND (released_at IS NOT NULL)) "
    "OR (((release_evidence)::text = ANY "
    "((ARRAY['product_ga'::character varying, "
    "'codestream_ga'::character varying, "
    "'shipped_build'::character varying, "
    "'shipped_changelog'::character varying])::text[])) "
    "AND (released_at IS NULL))))"
)
_RELEASED_AT = datetime(2099, 1, 2, 3, 4, 5, tzinfo=UTC)

type _Row = tuple[str, str | None, datetime | None]
"""(Product CPE, release_evidence, released_at), ordered by CPE."""

_ROWS: tuple[_Row, ...] = (
    ("cpe:/o:example:alpha:1", "advisory", _RELEASED_AT),
    ("cpe:/o:example:beta:1", "track_release", _RELEASED_AT),
    ("cpe:/o:example:delta:1", "codestream_ga", None),
    ("cpe:/o:example:epsilon:1", None, None),
    ("cpe:/o:example:eta:1", "product_ga", None),
    ("cpe:/o:example:theta:1", "shipped_build", None),
)
"""The occurrences of the previous revision, one for each value it accepts."""

_SHIPPED_CHANGELOG_ROW: _Row = ("cpe:/o:example:gamma:1", "shipped_changelog", None)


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
    """One Ticket with one package and one Git track; returns the track id."""
    _execute(database_url, "INSERT INTO ticket (sequence_id) VALUES (1)")
    package_id = _execute(
        database_url,
        "INSERT INTO ticket_package (ticket_id, package_name) "
        "SELECT id, 'example-package' FROM ticket RETURNING id",
    )
    return _execute(
        database_url,
        "INSERT INTO ticket_package_track (ticket_package_id, workflow_type, "
        "reference) VALUES (:package_id, 'git', 'EXAMPLE:FLFO:1.0') RETURNING id",
        package_id=package_id,
    )


def _insert_occurrence(database_url: str, track_id: Any, row: _Row) -> None:
    """A catalog Product and its occurrence below `track_id` in one
    statement, so that a rejected occurrence leaves no Product behind."""
    cpe, release_evidence, released_at = row
    _execute(
        database_url,
        "WITH product_row AS ("
        "INSERT INTO product (name, version, display_name, cpe, "
        "catalog_last_seen_at) VALUES ('example', '1', :cpe, :cpe, now()) "
        "RETURNING id) "
        "INSERT INTO ticket_package_product (ticket_package_track_id, "
        "product_id, release_evidence, released_at) "
        "SELECT :track_id, id, :release_evidence, :released_at FROM product_row",
        cpe=cpe,
        track_id=track_id,
        release_evidence=release_evidence,
        released_at=released_at,
    )


async def _state_async(
    database_url: str,
) -> tuple[str, dict[str, str], list[_Row], int]:
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as conn:
            version = (
                await conn.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
            constraints = await conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE conrelid = 'ticket_package_product'::regclass"
                )
            )
            rows = await conn.execute(
                text(
                    "SELECT p.cpe, o.release_evidence, o.released_at "
                    "FROM ticket_package_product o "
                    "JOIN product p ON p.id = o.product_id ORDER BY p.cpe"
                )
            )
            events = (
                await conn.execute(text("SELECT count(*) FROM ticket_audit_event"))
            ).scalar_one()
            return (
                version,
                {row.conname: row.pg_get_constraintdef for row in constraints},
                [(row.cpe, row.release_evidence, row.released_at) for row in rows],
                events,
            )
    finally:
        await engine.dispose()


def _state(database_url: str) -> tuple[str, dict[str, str], list[_Row], int]:
    return run_sync(_state_async(database_url))


def _assert_state(
    database_url: str,
    *,
    version: str,
    constraints: dict[str, str],
    rows: list[_Row],
) -> None:
    current_version, current_constraints, current_rows, events = _state(database_url)
    assert current_version == version
    assert current_constraints == constraints
    assert current_rows == rows
    # The revision creates no audit event in either direction.
    assert events == 0


def _seed_previous(database_url: str) -> tuple[Any, dict[str, str]]:
    """The previous revision with one occurrence of each value it accepts;
    returns the track id and the constraints of the previous revision."""
    cfg = isolated_alembic_config()
    command.upgrade(cfg, _PREVIOUS_HEAD)
    track_id = _insert_track(database_url)
    for row in _ROWS:
        _insert_occurrence(database_url, track_id, row)
    _, previous_constraints, _, _ = _state(database_url)
    assert previous_constraints[_CONSTRAINT] == _PREVIOUS_CHECK
    return track_id, previous_constraints


@pytest.mark.integration
class TestShippedChangelogReleaseEvidenceMigration:
    def test_upgrade_replaces_only_the_constraint_and_keeps_every_row(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Only the coherence CHECK changes; every existing occurrence
        keeps its evidence and time, and no audit event is created."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        url = alembic_test_database_url
        _, previous_constraints = _seed_previous(url)

        command.upgrade(isolated_alembic_config(), _REVISION)

        _assert_state(
            url,
            version=_REVISION,
            constraints={**previous_constraints, _CONSTRAINT: _EXPECTED_CHECK},
            rows=list(_ROWS),
        )

    def test_constraint_accepts_shipped_changelog_only_without_a_time_after_upgrade(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """`shipped_changelog` evidence has no time (docs/data-model.md,
        TicketPackageProduct); the complete matrix is in
        `tests/test_models/test_ticket_package_product.py`."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        url = alembic_test_database_url
        command.upgrade(isolated_alembic_config(), _REVISION)
        track_id = _insert_track(url)

        with pytest.raises(IntegrityError, match=_CONSTRAINT):
            _insert_occurrence(
                url,
                track_id,
                ("cpe:/o:example:zeta:1", "shipped_changelog", _RELEASED_AT),
            )
        _insert_occurrence(url, track_id, _SHIPPED_CHANGELOG_ROW)

        _, _, rows, _ = _state(url)
        assert rows == [_SHIPPED_CHANGELOG_ROW]

    def test_upgrade_downgrade_reupgrade_cycle(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The downgrade clears `shipped_changelog` evidence, keeps every
        other occurrence, including `shipped_build`, and restores the
        previous constraint; re-upgrade restores the revision without
        reclassifying the cleared one."""
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        cfg = isolated_alembic_config()
        url = alembic_test_database_url
        track_id, previous_constraints = _seed_previous(url)
        upgraded_constraints = {**previous_constraints, _CONSTRAINT: _EXPECTED_CHECK}

        command.upgrade(cfg, _REVISION)
        _insert_occurrence(url, track_id, _SHIPPED_CHANGELOG_ROW)
        rows = sorted([*_ROWS, _SHIPPED_CHANGELOG_ROW])
        _assert_state(
            url, version=_REVISION, constraints=upgraded_constraints, rows=rows
        )

        command.downgrade(cfg, _PREVIOUS_HEAD)
        cleared = sorted([*_ROWS, ("cpe:/o:example:gamma:1", None, None)])
        _assert_state(
            url,
            version=_PREVIOUS_HEAD,
            constraints=previous_constraints,
            rows=cleared,
        )

        command.upgrade(cfg, _REVISION)
        _assert_state(
            url, version=_REVISION, constraints=upgraded_constraints, rows=cleared
        )
