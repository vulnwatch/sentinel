"""Integration tests for the Ticket title and description Alembic migration
(backend/alembic/versions/0abdce960fac_add_title_and_description_to_ticket.py).

Verifies the migration cycle mandated by `docs/data-model.md` (Ticket) and
`docs/features/tickets/tickets.md` (Title and Description): upgrade from the
previous revision adds the nullable `title VARCHAR(256)` and `description
VARCHAR(4096)` columns without a default, index, or CHECK constraint, so
every existing Ticket, with or without a CVE and in any status, has no text
of its own (`NULL`). Downgrade drops both columns and keeps every Ticket row
with its other columns; re-upgrade restores the columns empty.

See `tests/test_migrations/conftest.py` for the shared Alembic test
infrastructure (dedicated database fixture, isolated config helper).
"""

from __future__ import annotations

from typing import Any, Final

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine

from alembic import command
from app.config import settings
from tests.test_migrations.conftest import isolated_alembic_config, run_sync

_PREVIOUS_REVISION: Final = "68d13447760b"
_REVISION: Final = "0abdce960fac"

_CVE: Final = "CVE-2099-0301"
_TICKETS: Final = (
    # (sequence_id, status, CVE)
    (1, "New", _CVE),
    (2, "Analysis", None),
    (3, "Resolved", None),
)
"""Tickets seeded at the previous revision, with only columns valid there."""

_TITLE: Final = "Fictional heap overflow in fictional-libarchive"
_DESCRIPTION: Final = "Reported by a fictional researcher."


async def _execute(database_url: str, statement: str, **params: Any) -> None:
    engine = create_async_engine(database_url)
    try:
        async with engine.begin() as conn:
            await conn.execute(text(statement), params)
    finally:
        await engine.dispose()


async def _fetch(database_url: str, statement: str) -> list[Any]:
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as conn:
            return list((await conn.execute(text(statement))).all())
    finally:
        await engine.dispose()


def _seed(database_url: str) -> None:
    run_sync(
        _execute(
            database_url,
            "INSERT INTO cve (cve_id, cve_state) VALUES (:cve_id, 'PUBLISHED')",
            cve_id=_CVE,
        )
    )
    for sequence_id, status, cve_id in _TICKETS:
        run_sync(
            _execute(
                database_url,
                "INSERT INTO ticket (sequence_id, status, cve_id) VALUES "
                "(:sequence_id, :status, (SELECT id FROM cve WHERE cve_id = :cve_id))",
                sequence_id=sequence_id,
                status=status,
                cve_id=cve_id,
            )
        )


def _tickets(database_url: str) -> list[tuple[Any, ...]]:
    """`(sequence_id, status, cve_id)` of every Ticket, in sequence order."""
    rows = run_sync(
        _fetch(
            database_url,
            "SELECT t.sequence_id, t.status, c.cve_id FROM ticket t "
            "LEFT JOIN cve c ON c.id = t.cve_id ORDER BY t.sequence_id",
        )
    )
    return [tuple(row) for row in rows]


def _texts(database_url: str) -> dict[int, tuple[str | None, str | None]]:
    rows = run_sync(
        _fetch(database_url, "SELECT sequence_id, title, description FROM ticket")
    )
    return {row[0]: (row[1], row[2]) for row in rows}


async def _inspect_async(database_url: str) -> dict[str, Any]:
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as conn:

            def _sync_inspect(sync_conn: Any) -> dict[str, Any]:
                insp = inspect(sync_conn)
                return {
                    "columns": {c["name"]: c for c in insp.get_columns("ticket")},
                    "indexes": insp.get_indexes("ticket"),
                    "checks": insp.get_check_constraints("ticket"),
                }

            return await conn.run_sync(_sync_inspect)
    finally:
        await engine.dispose()


def _schema(database_url: str) -> dict[str, Any]:
    return run_sync(_inspect_async(database_url))


def _signature(schema: dict[str, Any]) -> tuple[Any, ...]:
    """The comparable shape of the Ticket table: column names with their
    types and nullability, index names, and CHECK names with expressions."""
    return (
        {
            name: (str(column["type"]), column["nullable"])
            for name, column in schema["columns"].items()
        },
        sorted(index["name"] for index in schema["indexes"]),
        sorted((check["name"], check["sqltext"]) for check in schema["checks"]),
    )


def _assert_upgraded(database_url: str, previous: dict[str, Any]) -> None:
    schema = _schema(database_url)
    columns = schema["columns"]
    for name, length in (("title", 256), ("description", 4096)):
        column = columns[name]
        assert column["nullable"] is True, name
        assert column["default"] is None, name
        assert column["type"].length == length, name
    previous_columns, previous_indexes, previous_checks = _signature(previous)
    columns_now, indexes_now, checks_now = _signature(schema)
    # Exactly the two columns are added: no index and no CHECK constraint.
    assert {k: v for k, v in columns_now.items() if k not in previous_columns} == {
        "title": ("VARCHAR(256)", True),
        "description": ("VARCHAR(4096)", True),
    }
    assert {
        k: v for k, v in columns_now.items() if k in previous_columns
    } == previous_columns
    assert indexes_now == previous_indexes
    assert checks_now == previous_checks
    assert not any(
        "title" in check["sqltext"] or "description" in check["sqltext"]
        for check in schema["checks"]
    )


@pytest.mark.integration
class TestTicketTitleDescriptionMigration:
    def test_upgrade_downgrade_reupgrade_cycle(
        self,
        alembic_test_database_url: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(settings, "database_url", alembic_test_database_url)
        cfg = isolated_alembic_config()
        url = alembic_test_database_url

        # 1. Previous revision: neither column exists yet.
        command.upgrade(cfg, _PREVIOUS_REVISION)
        previous = _schema(url)
        assert "title" not in previous["columns"]
        assert "description" not in previous["columns"]
        _seed(url)
        tickets = _tickets(url)
        assert tickets == list(_TICKETS)

        # 2. Revision under test: both nullable columns of their lengths,
        # without a default, and every existing Ticket has no text.
        command.upgrade(cfg, _REVISION)
        _assert_upgraded(url, previous)
        assert _texts(url) == {n: (None, None) for n, _, _ in _TICKETS}
        assert _tickets(url) == tickets

        # Texts of the maximum lengths are now storable.
        long_title = _TITLE + "t" * (256 - len(_TITLE))
        long_description = _DESCRIPTION + "d" * (4096 - len(_DESCRIPTION))
        run_sync(
            _execute(
                url,
                "UPDATE ticket SET title = :title, description = :description "
                "WHERE sequence_id = 1",
                title=long_title,
                description=long_description,
            )
        )
        assert _texts(url)[1] == (long_title, long_description)

        # 3. Downgrade drops both columns and keeps every Ticket row.
        command.downgrade(cfg, _PREVIOUS_REVISION)
        assert _signature(_schema(url)) == _signature(previous)
        assert _tickets(url) == tickets

        # Re-upgrade restores the columns; the stored text is gone with the
        # dropped columns.
        command.upgrade(cfg, _REVISION)
        _assert_upgraded(url, previous)
        assert _texts(url) == {n: (None, None) for n, _, _ in _TICKETS}
        assert _tickets(url) == tickets
