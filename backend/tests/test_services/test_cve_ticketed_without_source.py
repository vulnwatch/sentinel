"""Tests for `cve_service.get_ticketed_cve_ids_without_source()`.

Owning specifications: docs/features/tickets/cve-service.md (Ticketed CVEs
Without a Source); docs/features/tickets/cve-sync-mitre.md (Record
Backfill, Selection); docs/features/platform/testing-strategy.md (Service
Functions).

`Ticket.cve_id` is UNIQUE, so one CVE is referenced by at most one Ticket.
Every test starts from empty CVE, Ticket, and CVESource tables (per-test
rollback). Rows created in one test transaction share one `created_at`
(`now()` is the transaction start) unless a test sets it explicitly.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    CVESourceFetchStatus,
    CVESourceType,
    CveState,
    TicketStatus,
)
from app.models.cve import CVE
from app.models.cve_source import CVESource
from app.models.ticket import Ticket
from app.services.cve_service import get_ticketed_cve_ids_without_source

Factory = Callable[..., Awaitable[Any]]

SOURCE = CVESourceType.MITRE
OTHER_SOURCES = tuple(source for source in CVESourceType if source is not SOURCE)
ROW_LOCKS = ("FOR UPDATE", "FOR NO KEY UPDATE", "FOR SHARE", "FOR KEY SHARE")
T0 = datetime(2099, 1, 1, tzinfo=UTC)


async def _ticketed(
    cve_factory: Factory,
    ticket_factory: Factory,
    status: TicketStatus = TicketStatus.NEW,
    **cve: Any,
) -> CVE:
    created: CVE = await cve_factory(**cve)
    await ticket_factory(cve_id=created.id, status=status.value)
    return created


async def _select(session: AsyncSession, *, limit: int = 100) -> list[str]:
    return await get_ticketed_cve_ids_without_source(session, SOURCE, limit=limit)


@contextmanager
def _statements(session: AsyncSession) -> Iterator[list[str]]:
    """The SQL statements that `session`'s engine sends meanwhile."""
    statements: list[str] = []
    engine = session.get_bind().engine

    def record(*args: Any) -> None:
        statements.append(args[2])

    event.listen(engine, "before_cursor_execute", record)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", record)


@pytest.mark.integration
class TestSelection:
    @pytest.mark.parametrize("status", list(TicketStatus), ids=str)
    async def test_cve_of_a_ticket_in_any_status_is_selected(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
        status: TicketStatus,
    ) -> None:
        cve = await _ticketed(cve_factory, ticket_factory, status)

        assert await _select(db_session) == [cve.cve_id]

    async def test_ticketless_cves_and_cve_less_tickets_contribute_nothing(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
    ) -> None:
        await cve_factory()
        for status in TicketStatus:
            await ticket_factory(status=status.value)

        assert await _select(db_session) == []

    async def test_empty_database_returns_an_empty_list(
        self, db_session: AsyncSession
    ) -> None:
        assert await _select(db_session) == []

    async def test_rejected_cve_with_a_ticket_is_never_selected(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
    ) -> None:
        published = await _ticketed(cve_factory, ticket_factory)
        await _ticketed(
            cve_factory,
            ticket_factory,
            TicketStatus.IGNORED,
            cve_state=CveState.REJECTED.value,
            date_rejected=T0,
        )

        assert await _select(db_session) == [published.cve_id]

    @pytest.mark.parametrize("status", list(CVESourceFetchStatus), ids=str)
    async def test_cve_with_a_row_of_the_source_in_any_status_is_excluded(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
        cve_source_factory: Factory,
        status: CVESourceFetchStatus,
    ) -> None:
        cve = await _ticketed(cve_factory, ticket_factory)
        await cve_source_factory(cve_id=cve.id, source=SOURCE.value, status=status)

        assert await _select(db_session) == []

    async def test_rows_of_other_sources_do_not_exclude(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
        cve_source_factory: Factory,
    ) -> None:
        cve = await _ticketed(cve_factory, ticket_factory)
        for source in OTHER_SOURCES:
            await cve_source_factory(
                cve_id=cve.id,
                source=source.value,
                status=CVESourceFetchStatus.SUCCESS.value,
            )

        assert await _select(db_session) == [cve.cve_id]
        # The same row excludes the CVE for its own source.
        assert (
            await get_ticketed_cve_ids_without_source(
                db_session, OTHER_SOURCES[0], limit=100
            )
            == []
        )

    async def test_order_is_newest_first_then_code_point_cve_id_on_ties(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
    ) -> None:
        """Insertion order differs from the result order, and on equal
        `created_at` the code point order differs from the numeric order."""
        for cve_id, created_at in (
            ("CVE-2099-9999", T0),
            ("CVE-2098-0001", T0 - timedelta(days=1)),
            ("CVE-2099-100000", T0),
            ("CVE-2097-5000", T0 + timedelta(days=1)),
        ):
            await _ticketed(
                cve_factory, ticket_factory, cve_id=cve_id, created_at=created_at
            )

        assert await _select(db_session) == [
            "CVE-2097-5000",
            "CVE-2099-100000",
            "CVE-2099-9999",
            "CVE-2098-0001",
        ]

    async def test_equal_created_at_is_ordered_by_code_point_cve_id(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
    ) -> None:
        """Rows created in one transaction share `now()` as `created_at`."""
        for cve_id in ("CVE-2099-20000", "CVE-2099-100000", "CVE-2099-3000"):
            await _ticketed(cve_factory, ticket_factory, cve_id=cve_id)

        assert await _select(db_session) == [
            "CVE-2099-100000",
            "CVE-2099-20000",
            "CVE-2099-3000",
        ]

    @pytest.mark.parametrize(
        ("limit", "expected"),
        [
            pytest.param(1, ["CVE-2099-0003"], id="one"),
            pytest.param(2, ["CVE-2099-0003", "CVE-2099-0002"], id="below"),
            pytest.param(
                3, ["CVE-2099-0003", "CVE-2099-0002", "CVE-2099-0001"], id="exact"
            ),
            pytest.param(
                4, ["CVE-2099-0003", "CVE-2099-0002", "CVE-2099-0001"], id="above"
            ),
        ],
    )
    async def test_result_holds_at_most_limit_cve_ids_of_the_order(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
        limit: int,
        expected: list[str],
    ) -> None:
        for n in (1, 2, 3):
            await _ticketed(
                cve_factory,
                ticket_factory,
                cve_id=f"CVE-2099-000{n}",
                created_at=T0 + timedelta(minutes=n),
            )

        assert await _select(db_session, limit=limit) == expected


@pytest.mark.integration
class TestGuards:
    @pytest.mark.parametrize(
        "limit",
        [0, -1, True, False, 1.0, "2", None],
        ids=["zero", "negative", "true", "false", "float", "string", "none"],
    )
    async def test_invalid_limit_raises_value_error_before_database_access(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
        limit: Any,
    ) -> None:
        await _ticketed(cve_factory, ticket_factory)
        pending = Ticket()
        db_session.add(pending)

        with (
            _statements(db_session) as statements,
            pytest.raises(ValueError, match="limit must be a positive int"),
        ):
            await get_ticketed_cve_ids_without_source(db_session, SOURCE, limit=limit)

        assert statements == []
        assert list(db_session.new) == [pending]


@pytest.mark.integration
class TestReadOnly:
    async def test_one_lock_free_select_neither_flushes_nor_observes_pending_state(
        self,
        db_session: AsyncSession,
        cve_factory: Factory,
        ticket_factory: Factory,
    ) -> None:
        """A pending Ticket of a ticketless CVE and a pending row of the
        source for a selected CVE are neither flushed nor observed, and the
        caller-owned transaction stays open."""
        selected = await _ticketed(cve_factory, ticket_factory)
        excluded_later = await _ticketed(cve_factory, ticket_factory)
        ticketless: CVE = await cve_factory()
        pending_ticket = Ticket(cve_id=ticketless.id)
        pending_source = CVESource(
            cve_id=excluded_later.id,
            source=SOURCE.value,
            status=CVESourceFetchStatus.SUCCESS.value,
            fetched_at=T0,
        )
        db_session.add_all([pending_ticket, pending_source])

        with _statements(db_session) as statements:
            result = await _select(db_session)
            again = await _select(db_session)

        assert sorted(result) == sorted([selected.cve_id, excluded_later.cve_id])
        assert again == result
        assert len(statements) == 2
        for statement in statements:
            assert statement.lstrip().upper().startswith("SELECT")
            for row_lock in ROW_LOCKS:
                assert row_lock not in statement.upper()
        assert set(db_session.new) == {pending_ticket, pending_source}
        assert not db_session.dirty
        assert not db_session.deleted
        assert db_session.in_transaction()
