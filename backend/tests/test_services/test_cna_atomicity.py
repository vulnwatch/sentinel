"""Independent-session race tests for the CNA row of an ingested record
(backend/app/services/cna_service.py, `resolve_ingested_cna()`, composed by
`cve_service.upsert_cve()`, `create_missing_cnas()`, and
`update_cna_metadata()`).

Owning specifications: docs/features/tickets/cna.md (`resolve_ingested_cna()`
Q3 and Locking; `create_missing_cnas()` Q3 and Locking; `update_cna_metadata()`
Q3; Concurrency; Short Name; Testing Requirements, item 3: concurrent first
ingestions of two CVEs of a new CNA create one row and commit both CVEs, and
item 8: a creation of the Initial Population concurrent with an ingestion
that creates the same row, in both commit orders),
docs/features/tickets/cve-service.md
(Concurrency > CVE Upsert Serialization: CNA row), and docs/conventions.md
(Cross-Domain Root Lock Order: the CNA row after the CVE root, before the
Ticket root).

Every race keeps the holder's transaction open, proves the waiter blocked by
the holder with `assert_lock_wait()` (never a sleep), releases the holder,
and waits for the waiter with a bounded wait; a resolution that must not
wait completes while the holder still holds its lock. Committed rows are
deleted at teardown by `IngestionWorld`, the CNA rows once no CVE references
them; each test uses fresh fictional CVE-IDs and organization UUIDs.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import CVESourceType, CveState
from app.models.cna import CNA
from app.models.cve import CVE
from app.services import cve_service
from app.services.cna_service import (
    create_missing_cnas,
    resolve_ingested_cna,
    update_cna_metadata,
)
from app.services.cve_ingest import CNAEntry, CVEIngestPayload, UpsertAction
from tests.support.cve_ingest import IngestionWorld, root_lock_order
from tests.support.database import assert_lock_wait
from tests.support.suse_cvss_races import SessionStatementRecorder

SessionFactory = Callable[[], Awaitable[AsyncSession]]

MITRE = CVESourceType.MITRE
KERNEL = CVESourceType.KERNEL
OLD = datetime(2022, 1, 1, tzinfo=UTC)
MID = datetime(2024, 1, 1, tzinfo=UTC)
NEW = datetime(2026, 1, 1, tzinfo=UTC)
NEWER = datetime(2026, 6, 1, tzinfo=UTC)
WAIT = 5
"""Upper bound, in seconds, of every wait that is expected to finish."""


@pytest.fixture
async def world(db_session_factory: SessionFactory) -> AsyncIterator[IngestionWorld]:
    created = IngestionWorld(db_session_factory, await db_session_factory())
    try:
        created.probe = await created.open_session()
        await created.ensure_default_setting()
        yield created
    finally:
        await created.cleanup()


def _payload(org_id: uuid.UUID, short_name: str = "example") -> CVEIngestPayload:
    return CVEIngestPayload(
        cve_state=CveState.PUBLISHED,
        cna=CNAEntry(org_id=org_id, short_name=short_name, short_name_observed_at=NEW),
    )


async def _committed_cna(
    world: IngestionWorld, org_id: uuid.UUID
) -> list[tuple[uuid.UUID, str | None, datetime | None]]:
    """`(id, short_name, short_name_observed_at)` of each committed row."""
    try:
        rows = await world.probe.execute(
            select(CNA.id, CNA.short_name, CNA.short_name_observed_at).where(
                CNA.org_id == org_id
            )
        )
        return [(row[0], row[1], row[2]) for row in rows.all()]
    finally:
        await world.probe.rollback()


async def _cna_ids_of(world: IngestionWorld, *cve_ids: str) -> list[uuid.UUID | None]:
    try:
        rows = await world.probe.execute(
            select(CVE.cve_id, CVE.cna_id).where(CVE.cve_id.in_(cve_ids))
        )
        by_id: dict[str, uuid.UUID | None] = {
            str(cve_id): cna_id for cve_id, cna_id in rows.all()
        }
        return [by_id[cve_id] for cve_id in cve_ids]
    finally:
        await world.probe.rollback()


async def _seed_cna(
    world: IngestionWorld, short_name: str | None, date: datetime | None
) -> uuid.UUID:
    """A committed CNA row, deleted at teardown (it has no CVE)."""
    org_id = uuid.uuid4()
    world.session.add(
        CNA(org_id=org_id, short_name=short_name, short_name_observed_at=date)
    )
    await world.session.commit()
    return org_id


def _entry(
    org_id: uuid.UUID, short_name: str | None, date: datetime | None
) -> CNAEntry:
    return CNAEntry(org_id=org_id, short_name=short_name, short_name_observed_at=date)


@pytest.mark.integration
class TestConcurrentFirstIngestions:
    @pytest.mark.parametrize("holder_outcome", ["commit", "rollback"])
    async def test_two_cves_of_a_new_cna_create_one_row_and_both_commit(
        self, world: IngestionWorld, holder_outcome: str
    ) -> None:
        """The second creation waits for the uncommitted first one, then uses
        its committed row; when the first rolls back, the second creates the
        row. Neither raises a unique violation, and both transactions stay
        usable."""
        org_id = uuid.uuid4()
        first_id, second_id = world.new_cve_id(), world.new_cve_id()
        a = await world.open_session()
        b = await world.open_session()

        first = await cve_service.upsert_cve(a, first_id, MITRE, _payload(org_id))
        first_cna = first.cve.cna_id
        task = world.start(
            b, cve_service.upsert_cve(b, second_id, KERNEL, _payload(org_id))
        )
        await assert_lock_wait(task, waiter=b, blocked_by=a)
        if holder_outcome == "commit":
            await a.commit()
        else:
            await a.rollback()
        second = await asyncio.wait_for(task, timeout=WAIT)
        second_cna, second_action = second.cve.cna_id, second.action
        await b.commit()

        rows = await _committed_cna(world, org_id)
        assert len(rows) == 1
        assert second_action is UpsertAction.CREATED
        assert second_cna == rows[0][0]
        if holder_outcome == "commit":
            assert first_cna == rows[0][0]
            assert await _cna_ids_of(world, first_id, second_id) == [
                rows[0][0],
                rows[0][0],
            ]
        else:
            assert await _cna_ids_of(world, second_id) == [rows[0][0]]

    async def test_cna_row_is_acquired_after_the_cve_root_and_before_the_ticket(
        self, world: IngestionWorld
    ) -> None:
        cve_id = world.new_cve_id()
        session = await world.open_session()

        with SessionStatementRecorder(session) as recorder:
            await cve_service.upsert_cve(session, cve_id, MITRE, _payload(uuid.uuid4()))
        await session.commit()

        statements = recorder.statements
        cve_lock = next(
            i for i, s in enumerate(statements) if s.endswith("FOR NO KEY UPDATE")
        )
        cna_insert = next(
            i for i, s in enumerate(statements) if s.startswith("INSERT INTO cna ")
        )
        ticket_lock = next(
            i
            for i, s in enumerate(statements)
            if s.startswith("SELECT ticket.") and s.endswith("FOR UPDATE")
        )
        assert cve_lock < cna_insert < ticket_lock
        assert root_lock_order(statements) == ["cve", "ticket"]


@pytest.mark.integration
class TestInitialPopulationRaces:
    """`create_missing_cnas()` against an ingestion that creates the same
    row (cna.md, Concurrency): the one that creates it second waits for the
    other's transaction, then uses the committed row, or creates the row
    when that transaction rolled back. No unique violation reaches either
    caller. The population's entry is dated after the ingestion's, so the
    committed short name shows which transaction created the row."""

    @pytest.mark.parametrize("holder_outcome", ["commit", "rollback"])
    async def test_ingestion_waits_for_the_population_then_uses_its_row(
        self, world: IngestionWorld, holder_outcome: str
    ) -> None:
        org_id, other_id = uuid.uuid4(), uuid.uuid4()
        cve_id = world.new_cve_id()
        population = await world.open_session()
        ingestion = await world.open_session()
        assert (
            await create_missing_cnas(
                population,
                [_entry(org_id, "population", NEWER), _entry(other_id, "other", OLD)],
            )
            == 2
        )

        task = world.start(
            ingestion,
            cve_service.upsert_cve(ingestion, cve_id, MITRE, _payload(org_id)),
        )
        await assert_lock_wait(task, waiter=ingestion, blocked_by=population)
        if holder_outcome == "commit":
            await population.commit()
        else:
            await population.rollback()
        result = await asyncio.wait_for(task, timeout=WAIT)
        await ingestion.commit()

        [(cna_id, short_name, observed_at)] = await _committed_cna(world, org_id)
        assert result.action is UpsertAction.CREATED
        assert await _cna_ids_of(world, cve_id) == [cna_id]
        if holder_outcome == "commit":
            # The ingestion's older short name does not replace the row's.
            assert (short_name, observed_at) == ("population", NEWER)
            assert len(await _committed_cna(world, other_id)) == 1
        else:
            assert (short_name, observed_at) == ("example", NEW)
            assert await _committed_cna(world, other_id) == []

    @pytest.mark.parametrize("holder_outcome", ["commit", "rollback"])
    async def test_population_waits_for_the_ingestion_then_leaves_its_row(
        self, world: IngestionWorld, holder_outcome: str
    ) -> None:
        org_id, other_id = uuid.uuid4(), uuid.uuid4()
        cve_id = world.new_cve_id()
        population = await world.open_session()
        ingestion = await world.open_session()
        await cve_service.upsert_cve(ingestion, cve_id, MITRE, _payload(org_id))

        task = world.start(
            population,
            create_missing_cnas(
                population,
                [_entry(org_id, "population", NEWER), _entry(other_id, "other", OLD)],
            ),
        )
        await assert_lock_wait(task, waiter=population, blocked_by=ingestion)
        if holder_outcome == "commit":
            await ingestion.commit()
        else:
            await ingestion.rollback()
        created = await asyncio.wait_for(task, timeout=WAIT)
        await population.commit()

        [(cna_id, short_name, observed_at)] = await _committed_cna(world, org_id)
        assert len(await _committed_cna(world, other_id)) == 1
        if holder_outcome == "commit":
            assert created == 1
            assert (short_name, observed_at) == ("example", NEW)
            assert await _cna_ids_of(world, cve_id) == [cna_id]
        else:
            assert created == 2
            assert (short_name, observed_at) == ("population", NEWER)

    async def test_population_neither_waits_for_nor_writes_a_held_existing_row(
        self, world: IngestionWorld
    ) -> None:
        """An existing row that Set CNA Auto-Ignore holds, locked and updated
        but not committed, is read without a lock and left unchanged: the
        population does not wait for it. An uncommitted update would make a
        bare conflict-aware insert of the same key wait."""
        org_id = await _seed_cna(world, "stored", OLD)
        holder = await world.open_session()
        population = await world.open_session()
        await holder.execute(
            select(CNA.id).where(CNA.org_id == org_id).with_for_update(key_share=True)
        )
        await holder.execute(
            update(CNA).where(CNA.org_id == org_id).values(auto_ignore=True)
        )

        created = await asyncio.wait_for(
            create_missing_cnas(population, [_entry(org_id, "population", NEWER)]),
            timeout=WAIT,
        )
        await population.commit()
        await holder.commit()

        assert created == 0
        [(_, short_name, observed_at)] = await _committed_cna(world, org_id)
        assert (short_name, observed_at) == ("stored", OLD)


@pytest.mark.integration
class TestShortNameWrites:
    @pytest.mark.parametrize(
        "entry",
        [
            pytest.param(("old", OLD), id="same-dated"),
            pytest.param((None, None), id="no-short-name"),
            pytest.param(("other", MID), id="older-than-stored"),
        ],
    )
    async def test_ineffective_resolution_neither_writes_nor_waits(
        self, world: IngestionWorld, entry: tuple[str | None, datetime | None]
    ) -> None:
        """Ingestions of one CNA serialize only on a creation or an
        effective short-name change: a resolution that changes nothing does
        not wait for a concurrent short-name writer."""
        org_id = await _seed_cna(world, "old", NEW if entry[0] == "other" else OLD)
        a = await world.open_session()
        b = await world.open_session()
        await resolve_ingested_cna(a, _entry(org_id, "renamed", NEWER))

        cna = await asyncio.wait_for(
            resolve_ingested_cna(b, _entry(org_id, *entry)), timeout=WAIT
        )
        # The committed row, not the holder's uncommitted change.
        assert cna.short_name == "old"
        await b.commit()
        await a.commit()

        [(_, short_name, observed_at)] = await _committed_cna(world, org_id)
        assert (short_name, observed_at) == ("renamed", NEWER)

    @pytest.mark.parametrize(
        ("waiter_entry", "result"),
        [
            pytest.param(("latest", NEWER), ("latest", NEWER), id="later-wins"),
            pytest.param(("stale", MID), ("renamed", NEW), id="earlier-loses"),
        ],
    )
    async def test_effective_write_waits_and_re_evaluates_the_committed_row(
        self,
        world: IngestionWorld,
        waiter_entry: tuple[str, datetime],
        result: tuple[str, datetime],
    ) -> None:
        """A second effective writer waits for the first, then applies the
        Short Name rules against the row the first committed."""
        org_id = await _seed_cna(world, "old", OLD)
        a = await world.open_session()
        b = await world.open_session()
        await resolve_ingested_cna(a, _entry(org_id, "renamed", NEW))

        task = world.start(b, resolve_ingested_cna(b, _entry(org_id, *waiter_entry)))
        await assert_lock_wait(task, waiter=b, blocked_by=a)
        await a.commit()
        cna = await asyncio.wait_for(task, timeout=WAIT)
        if waiter_entry[0] == result[0]:
            # An applied write returns the row it wrote.
            assert (cna.short_name, cna.short_name_observed_at) == result
        await b.commit()

        [(_, short_name, observed_at)] = await _committed_cna(world, org_id)
        assert (short_name, observed_at) == result


async def _committed_metadata(
    world: IngestionWorld, org_id: uuid.UUID
) -> tuple[str | None, str | None, list[str], str | None]:
    """`(short_name, organization_name, types, scope)` of the committed row."""
    try:
        row = (
            await world.probe.execute(
                select(
                    CNA.short_name, CNA.organization_name, CNA.types, CNA.scope
                ).where(CNA.org_id == org_id)
            )
        ).one()
        return (row[0], row[1], row[2], row[3])
    finally:
        await world.probe.rollback()


async def _cna_id(world: IngestionWorld, org_id: uuid.UUID) -> uuid.UUID:
    try:
        cna_id = await world.probe.scalar(select(CNA.id).where(CNA.org_id == org_id))
        assert cna_id is not None
        return cna_id
    finally:
        await world.probe.rollback()


@pytest.mark.integration
class TestMetadataWrites:
    """`update_cna_metadata()` (cna.md, `update_cna_metadata()` Q3;
    Concurrency) against a concurrent short-name writer of the same row: the
    two serialize on the row lock and neither write is lost, because each
    writes only its own columns."""

    async def test_metadata_update_waits_for_a_short_name_writer(
        self, world: IngestionWorld
    ) -> None:
        org_id = await _seed_cna(world, "old", OLD)
        cna_id = await _cna_id(world, org_id)
        a = await world.open_session()
        b = await world.open_session()
        await resolve_ingested_cna(a, _entry(org_id, "renamed", NEW))

        task = world.start(
            b,
            update_cna_metadata(b, cna_id=cna_id, organization_name="Example Corp"),
        )
        await assert_lock_wait(task, waiter=b, blocked_by=a)
        await a.commit()
        assert await asyncio.wait_for(task, timeout=WAIT) is True
        await b.commit()

        assert await _committed_metadata(world, org_id) == (
            "renamed",
            "Example Corp",
            [],
            None,
        )

    async def test_short_name_writer_waits_for_a_metadata_update(
        self, world: IngestionWorld
    ) -> None:
        org_id = await _seed_cna(world, "old", OLD)
        cna_id = await _cna_id(world, org_id)
        a = await world.open_session()
        b = await world.open_session()
        assert await update_cna_metadata(
            a, cna_id=cna_id, types=["Vendor"], scope="Example products."
        )

        task = world.start(b, resolve_ingested_cna(b, _entry(org_id, "renamed", NEW)))
        await assert_lock_wait(task, waiter=b, blocked_by=a)
        await a.commit()
        await asyncio.wait_for(task, timeout=WAIT)
        await b.commit()

        assert await _committed_metadata(world, org_id) == (
            "renamed",
            None,
            ["Vendor"],
            "Example products.",
        )

    async def test_unchanged_metadata_re_evaluated_after_the_holder_commits(
        self, world: IngestionWorld
    ) -> None:
        """A waiter whose values the holder already committed changes
        nothing once the holder commits: the comparison uses the committed
        row."""
        org_id = await _seed_cna(world, "old", OLD)
        cna_id = await _cna_id(world, org_id)
        a = await world.open_session()
        b = await world.open_session()
        assert await update_cna_metadata(a, cna_id=cna_id, organization_name="Same")

        task = world.start(
            b, update_cna_metadata(b, cna_id=cna_id, organization_name="Same")
        )
        await assert_lock_wait(task, waiter=b, blocked_by=a)
        await a.commit()
        assert await asyncio.wait_for(task, timeout=WAIT) is False
        await b.commit()

        assert (await _committed_metadata(world, org_id))[1] == "Same"
