"""Independent-session tests for `update_ticket()`
(backend/app/services/ticket_service.py).

Owning specifications:

- docs/features/tickets/ticket-service.md (Caller category and Ticket
  accessibility; Ticket Text Operations > `update_ticket`, step 1 and
  Concurrency; Architectural Test Requirements 15, the Ticket's title and
  description part, and 26, the absence of a User lock and the race of two
  updates of one field).
- docs/features/tickets/ticket-audit-log.md (Event Type Contract:
  `title_changed` and `description_changed`; Testing Requirement 34).
- docs/features/platform/testing-strategy.md (Concurrency Testing and
  Lock-Wait Observation; Ticket Accessibility: Locked mutations, Ticket text
  tests).

The single-session behavior (exact events, no-ops, guards, statuses,
rollback) is covered by `tests/test_services/test_update_ticket.py`; this
module adds only what needs independent sessions:

- no User lock: the operation completes while another session holds the
  acting User `FOR NO KEY UPDATE`, which a control proves effective;
- two updates of one field serialize on the Ticket lock: both commit, the
  last value stands, and the second event's `old_value` is the first's
  value; a waiter requesting the winner's value is a no-op;
- locked-current accessibility races (ATR 15): visibility lost between the
  preliminary locator check and the Ticket lock is a `TicketNotFoundError`
  with zero write, event, or registration, also for a request that would
  otherwise be a no-op.

Committed rows are deleted explicitly at teardown (testing-strategy.md,
Concurrency Testing). Every wait is bounded so a regression fails instead
of hanging. Expected values are transcribed from the specifications, never
computed with the module under test.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
from pydantic import MISSING
from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import Role, Scope, TicketStatus
from app.core.exceptions import TicketNotFoundError
from app.core.identifiers import format_ticket_id
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.user import User
from app.services.ticket_convergence_registry import (
    pending_ticket_convergence_effects,
)
from app.services.ticket_service import resolve_ticket_locator, update_ticket
from app.services.ticket_visibility import TicketCaller
from tests.support.database import assert_lock_wait
from tests.support.suse_cvss_races import (
    CommittedWorld,
    SessionStatementRecorder,
    prepare_loss,
)
from tests.support.ticket_mutations import (
    EventRow,
    StatementRecorder,
    ticket_events_by_id,
)

Factory = Callable[[], Awaitable[AsyncSession]]
Call = Callable[[AsyncSession], Awaitable[Ticket]]
Committed = tuple[tuple[str | None, str | None], list[EventRow]]
"""The committed `(title, description)` and audit events of a Ticket."""

TITLE_0 = "Fictional race condition in fictional-sudo"
TITLE_1 = "Fictional heap overflow in fictional-lz4"
TITLE_2 = "Fictional use-after-free in fictional-libxml"
DESC_0 = "Reported by a fictional researcher."

TICKET_STATEMENT = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE) ticket\b")
WAIT = 5
"""Upper bound, in seconds, of every wait that is expected to finish."""


# ---------------------------------------------------------------------------
# Committed world and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
async def world(db_session_factory: Factory) -> AsyncIterator[CommittedWorld]:
    created = CommittedWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


@pytest.fixture
async def probe(world: CommittedWorld) -> AsyncSession:
    """An independent session that only observes committed state."""
    return await world.open_session()


async def _ticket(
    world: CommittedWorld,
    *,
    title: str | None = None,
    description: str | None = None,
) -> Ticket:
    """A committed CVE-less, unassigned `New` Ticket registered for cleanup."""
    ticket = Ticket(status=TicketStatus.NEW.value, title=title, description=description)
    world.session.add(ticket)
    await world.session.flush()
    world.ticket_ids.append(ticket.id)
    await world.session.commit()
    return ticket


def _update(
    ticket: Ticket,
    actor: User,
    *,
    scope: Scope = Scope.ALL,
    title: Any = MISSING,
    description: Any = MISSING,
) -> Call:
    def call(db: AsyncSession) -> Awaitable[Ticket]:
        return update_ticket(
            db,
            ticket_id=ticket.id,
            title=title,
            description=description,
            acting_user_id=actor.id,
            caller=TicketCaller.authenticated(actor.id, scope),
        )

    return call


def _title(actor: User, old: str | None, new: str | None) -> EventRow:
    return EventRow("title_changed", actor.id, old, new, None, None)


def _is_ticket_lock(statement: str) -> bool:
    return TICKET_STATEMENT.search(
        statement
    ) is not None and statement.rstrip().endswith("FOR UPDATE")


async def _committed(probe: AsyncSession, ticket: Ticket) -> Committed:
    row = (
        await probe.execute(
            select(Ticket.title, Ticket.description).where(Ticket.id == ticket.id)
        )
    ).one()
    events = await ticket_events_by_id(probe, ticket.id)
    await probe.rollback()
    return (row.title, row.description), events


# ---------------------------------------------------------------------------
# No User lock (ticket-service.md, `update_ticket`, step 1; ATR 26)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestNoUserLock:
    async def test_completes_while_another_session_holds_the_acting_user(
        self, world: CommittedWorld, probe: AsyncSession
    ) -> None:
        """A holder locks the acting User `FOR NO KEY UPDATE`; a control
        `FOR SHARE` of that User (the lock of `stabilize_acting_user()`) is
        proven blocked by it, while `update_ticket()` completes in a third
        session without waiting and commits its change."""
        actor = await world.user(role=Role.VULNERABILITY_ANALYST)
        ticket = await _ticket(world)
        holder = await world.open_session()
        control = await world.open_session()
        mutator = await world.open_session()

        await holder.execute(
            select(User.id).where(User.id == actor.id).with_for_update(key_share=True)
        )
        control_task = world.start(
            control,
            control.execute(
                select(User.id).where(User.id == actor.id).with_for_update(read=True)
            ),
        )
        await assert_lock_wait(control_task, waiter=control, blocked_by=holder)

        with SessionStatementRecorder(mutator) as recorder:
            result = await asyncio.wait_for(
                _update(ticket, actor, title=TITLE_0, description=DESC_0)(mutator),
                timeout=WAIT,
            )
        assert (result.title, result.description) == (TITLE_0, DESC_0)
        assert [s for s in recorder.statements if '"user"' in s] == []
        assert recorder.row_locks() == [recorder.statements[0]]
        assert not control_task.done()
        await mutator.commit()

        await holder.rollback()
        await asyncio.wait_for(control_task, timeout=WAIT)
        await control.rollback()
        assert await _committed(probe, ticket) == (
            (TITLE_0, DESC_0),
            [
                _title(actor, None, TITLE_0),
                EventRow("description_changed", actor.id, None, DESC_0, None, None),
            ],
        )


# ---------------------------------------------------------------------------
# Two updates of one field (ticket-service.md, `update_ticket`, Concurrency)
# ---------------------------------------------------------------------------


async def _serialize(
    world: CommittedWorld, ticket: Ticket, first: Call, then: Call
) -> tuple[AsyncSession, StatementRecorder, asyncio.Task[Ticket]]:
    """Run `first` in a winner session that keeps its Ticket lock, start
    `then` in a waiter session holding a stale copy of the Ticket, prove the
    waiter blocked by the winner on the Ticket `FOR UPDATE` as its first and
    only statement, commit the winner, and wait for the waiter to finish."""
    winner = await world.open_session()
    waiter = await world.open_session()
    stale = await waiter.get(Ticket, ticket.id)
    assert stale is not None

    await first(winner)
    with SessionStatementRecorder(waiter) as recorder:
        task: asyncio.Task[Ticket] = world.start(waiter, then(waiter))
        await assert_lock_wait(task, waiter=waiter, blocked_by=winner)
        assert len(recorder.statements) == 1
        assert _is_ticket_lock(recorder.statements[0])
        await winner.commit()
        done, _pending = await asyncio.wait({task}, timeout=WAIT)
        assert task in done
    assert recorder.row_locks() == [recorder.statements[0]]
    return waiter, recorder, task


@pytest.mark.integration
class TestConcurrentUpdates:
    @pytest.mark.parametrize(
        ("start", "first", "second"),
        [
            pytest.param(None, TITLE_1, TITLE_2, id="set-then-change"),
            pytest.param(TITLE_0, TITLE_1, TITLE_2, id="change-then-change"),
            pytest.param(TITLE_0, TITLE_1, None, id="change-then-clear"),
        ],
    )
    async def test_both_commit_and_the_second_event_carries_the_first_value(
        self,
        world: CommittedWorld,
        probe: AsyncSession,
        start: str | None,
        first: str,
        second: str | None,
    ) -> None:
        first_actor = await world.user(role=Role.VULNERABILITY_ANALYST)
        second_actor = await world.user(role=Role.RESTRICTED_ANALYST)
        ticket = await _ticket(world, title=start, description=DESC_0)

        waiter, _recorder, task = await _serialize(
            world,
            ticket,
            _update(ticket, first_actor, title=first),
            _update(ticket, second_actor, scope=Scope.NON_CONFIDENTIAL, title=second),
        )

        assert task.result().title == second
        await waiter.commit()
        assert await _committed(probe, ticket) == (
            (second, DESC_0),
            [_title(first_actor, start, first), _title(second_actor, first, second)],
        )

    async def test_waiter_requesting_the_winner_value_is_a_no_op(
        self, world: CommittedWorld, probe: AsyncSession
    ) -> None:
        first_actor = await world.user(role=Role.VULNERABILITY_ANALYST)
        second_actor = await world.user(role=Role.VULNERABILITY_ANALYST)
        ticket = await _ticket(world, title=TITLE_0)

        waiter, recorder, task = await _serialize(
            world,
            ticket,
            _update(ticket, first_actor, title=TITLE_1),
            _update(ticket, second_actor, title=TITLE_1),
        )

        assert task.result().title == TITLE_1
        assert recorder.writes() == []
        await waiter.commit()
        assert await _committed(probe, ticket) == (
            (TITLE_1, None),
            [_title(first_actor, TITLE_0, TITLE_1)],
        )


# ---------------------------------------------------------------------------
# ATR 15: locked-current accessibility (the Ticket's title and description)
# ---------------------------------------------------------------------------


LOSSES = ["confidentiality-set", "grant-revoked", "last-package-excluded"]
"""The Ticket-path visibility losses (`association-changed` is a CVE-path
loss: the canonical predicate of a Ticket does not depend on its CVE
association, and this operation is Ticket-scoped)."""

REQUESTS: dict[str, dict[str, Any]] = {
    "effective": {"title": TITLE_1, "description": DESC_0},
    "otherwise-no-op": {"title": None, "description": None},
}
"""Every loss leaves a Ticket without text, so `None` would be a no-op."""


@pytest.mark.integration
class TestLockedCurrentAccessibilityRaces:
    """The `restricted_analyst` caller passes the preliminary locator check
    through exactly one visibility path; an independent session then holds
    the Ticket `FOR UPDATE`, removes that path, and grants a bystander. The
    operation is proven blocked on the Ticket, the holder commits, and the
    operation must be denied from the locked-current state with zero side
    effects (testing-strategy.md, Ticket Accessibility: Locked mutations)."""

    @pytest.mark.parametrize("kind", list(REQUESTS))
    @pytest.mark.parametrize("loss", LOSSES)
    async def test_visibility_lost_while_waiting_is_not_found(
        self,
        world: CommittedWorld,
        probe: AsyncSession,
        loss: str,
        kind: str,
    ) -> None:
        user, _cve, ticket, statements = await prepare_loss(world, loss)
        granter = await world.user(role=Role.VULNERABILITY_ANALYST)
        bystander = await world.user(role=Role.RESTRICTED_ANALYST)
        statements = [
            *statements,
            insert(TicketAccessGrant).values(
                ticket_id=ticket.id, user_id=bystander.id, granted_by_id=granter.id
            ),
        ]
        call = _update(ticket, user, scope=Scope.NON_CONFIDENTIAL, **REQUESTS[kind])
        caller = TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)
        locator = format_ticket_id(ticket.sequence_id)
        a = await world.open_session()
        b = await world.open_session()

        resolved = await resolve_ticket_locator(a, locator, caller)
        assert resolved.id == ticket.id
        for statement in statements:
            await b.execute(statement)
        with SessionStatementRecorder(a) as recorder:
            task = world.start(a, call(a))
            await assert_lock_wait(task, waiter=a, blocked_by=b)
            assert len(recorder.statements) == 1
            assert _is_ticket_lock(recorder.statements[0])
            await b.commit()
            with pytest.raises(TicketNotFoundError):
                await asyncio.wait_for(asyncio.shield(task), timeout=WAIT)

        # The premise: the committed loss really removed the caller's access.
        with pytest.raises(TicketNotFoundError):
            await resolve_ticket_locator(probe, locator, caller)
        await probe.rollback()

        # Nothing happened before the denial, not even a registration.
        assert recorder.writes() == []
        assert recorder.row_locks() == [recorder.statements[0]]
        assert pending_ticket_convergence_effects(a) == ()
        await a.rollback()
        assert await _committed(probe, ticket) == ((None, None), [])
