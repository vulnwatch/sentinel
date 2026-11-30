"""Single-session service integration tests for `update_ticket()`
(backend/app/services/ticket_service.py) and for the absence of every
automatic change of the Ticket's own title and description.

Owning specifications:

- docs/features/tickets/ticket-service.md (Caller category and Ticket
  accessibility; Operability guard, explicit opt-outs; Ticket Text
  Operations > `update_ticket`; Architectural Test Requirement 26, except
  the creation part, owned by `tests/test_services/test_create_ticket.py`,
  and the independent-session races, owned by
  `tests/test_services/test_update_ticket_atomicity.py`).
- docs/features/tickets/tickets.md (Title and Description: Values, No
  automatic change, Editorial metadata; Update Ticket).
- docs/features/tickets/ticket-audit-log.md (Event Type Contract:
  `title_changed` and `description_changed` and the bullets after the
  table; Canonical Mutation and No-Event Matrix: Ticket title or
  description set, change, or clear; Testing Requirements 1-7, 12, 34).
- docs/features/platform/testing-strategy.md (Audit Trail Testing; Ticket
  Accessibility: Ticket text tests; `onupdate=func.now()` Testing).

Expected values are transcribed from the specifications, never computed
with the module under test.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import MISSING
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    CVESourceType,
    CveState,
    Role,
    Scope,
    Severity,
    TicketAuditEventType,
    TicketIgnoreReason,
    TicketStatus,
)
from app.core.exceptions import TicketNotFoundError
from app.models.cve import CVE
from app.models.system_setting import SystemSetting
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.ticket_audit_event import TicketAuditEvent
from app.models.user import User
from app.services import cve_service, ticket_service
from app.services.cve_ingest import CVEIngestPayload
from app.services.ticket_audit_log import TicketAuditLog
from app.services.ticket_convergence_registry import (
    pending_ticket_convergence_effects,
)
from app.services.ticket_service import (
    TicketCreationSource,
    associate_cve,
    create_ticket,
    ignore_ticket,
    mark_as_duplicate,
    reopen_from_ignored,
    revert_duplicate,
    set_confidentiality,
    update_ticket,
)
from app.services.ticket_visibility import TicketCaller
from tests.support.cve_ingest import create_default_cvss_version
from tests.support.database import rollback_test_scope
from tests.support.ticket_mutations import (
    EventRow,
    StatementRecorder,
    TicketFactory,
    VAUser,
    ticket_events_by_id,
)

pytest_plugins = ["tests.support.ticket_mutation_fixtures"]
"""Provides the shared `va_user` fixture."""

Factory = Callable[..., Awaitable[Any]]
GrantFactory = Callable[..., Awaitable[TicketAccessGrant]]

ALL_STATUSES = [
    TicketStatus.NEW,
    TicketStatus.ANALYSIS,
    TicketStatus.ANALYZED,
    TicketStatus.RESOLVED,
    TicketStatus.IGNORED,
    TicketStatus.DUPLICATED,
]

TITLE_A = "Fictional memory corruption reported upstream"
TITLE_B = "Fictional heap overflow in fictional-lz4"
DESC_A = "Reported on a fictional upstream issue tracker."
DESC_B = "Reported a second time by a fictional partner."
CVE_TITLE = "Fictional flaw CVE-2099-0401"
CVE_DESCRIPTION = "A fictional description written by a fictional CNA."
SECRET = "Fictional embargoed flaw "
BACKDATED = datetime(2001, 2, 3, 4, 5, 6, tzinfo=UTC)

FORBIDDEN = (
    "auto_assign_actor",
    "reconcile_ticket_status",
    "ensure_ticket_operable",
    "stabilize_acting_user",
    "refresh_priority_auto",
    "recalculate_cvss_chain",
    "register_ticket_convergence",
)
"""`ticket_service` collaborators the editorial operation never calls
(ticket-service.md, `update_ticket`: no User lock, no operability guard,
no auto-assignment, reconciliation, priority refresh, or post-commit
effect)."""

TEXT_EVENTS = {"title_changed", "description_changed"}

INVALID_TEXTS = [
    pytest.param("title", "", id="empty-title"),
    pytest.param("title", "  \t\n", id="whitespace-only-title"),
    pytest.param("title", SECRET + "t" * (257 - len(SECRET)), id="257-title"),
    pytest.param("description", "", id="empty-description"),
    pytest.param("description", "  　\r\n", id="whitespace-only-description"),
    pytest.param(
        "description",
        SECRET + "d" * (4097 - len(SECRET)),
        id="4097-description",
    ),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _title(actor: User, old: str | None, new: str | None) -> EventRow:
    return EventRow("title_changed", actor.id, old, new, None, None)


def _description(actor: User, old: str | None, new: str | None) -> EventRow:
    return EventRow("description_changed", actor.id, old, new, None, None)


async def _update(
    db: AsyncSession,
    ticket_id: uuid.UUID,
    actor: User,
    *,
    scope: Scope = Scope.ALL,
    title: Any = MISSING,
    description: Any = MISSING,
) -> Ticket:
    """Call the service as the API handler would."""
    return await update_ticket(
        db,
        ticket_id=ticket_id,
        title=title,
        description=description,
        acting_user_id=actor.id,
        caller=TicketCaller.authenticated(actor.id, scope),
    )


async def _row(db: AsyncSession, ticket_id: uuid.UUID) -> dict[str, Any]:
    """Every Ticket column `update_ticket()` may or must not change."""
    row = (
        await db.execute(
            select(
                Ticket.title,
                Ticket.description,
                Ticket.status,
                Ticket.ignore_reason,
                Ticket.assignee_id,
                Ticket.duplicate_of_id,
                Ticket.is_confidential,
                Ticket.priority_auto,
                Ticket.updated_at,
            )
            .where(Ticket.id == ticket_id)
            .execution_options(populate_existing=True)
        )
    ).one()
    return dict(row._mapping)


async def _texts(db: AsyncSession, ticket_id: uuid.UUID) -> tuple[Any, Any]:
    row = await _row(db, ticket_id)
    return row["title"], row["description"]


async def _backdate(db: AsyncSession, ticket: Ticket) -> None:
    """Backdate `updated_at` (testing-strategy.md, `onupdate=func.now()`
    Testing)."""
    ticket.updated_at = BACKDATED
    await db.flush()
    assert (await _row(db, ticket.id))["updated_at"] == BACKDATED


def _forbid(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace every `FORBIDDEN` collaborator with a recorder that fails."""
    calls: list[str] = []
    for name in FORBIDDEN:

        def _called(*_args: Any, _name: str = name, **_kwargs: Any) -> Any:
            calls.append(_name)
            raise AssertionError(f"{_name} must not be called")

        monkeypatch.setattr(ticket_service, name, _called)
    return calls


async def _text_events(db: AsyncSession, ticket_id: uuid.UUID) -> list[EventRow]:
    return [
        e
        for e in await ticket_events_by_id(db, ticket_id)
        if e.event_type in TEXT_EVENTS
    ]


# ---------------------------------------------------------------------------
# Effective set, change, and clear
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestEffectiveChange:
    @pytest.mark.parametrize("field", ["title", "description"])
    @pytest.mark.parametrize(
        ("stored", "requested"),
        [
            pytest.param(None, "A", id="set"),
            pytest.param("A", "B", id="change"),
            pytest.param("A", None, id="clear"),
        ],
    )
    async def test_one_field_changes_with_one_exact_event(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        field: str,
        stored: str | None,
        requested: str | None,
    ) -> None:
        """Steps 3-5: the supplied field takes the requested value, the
        omitted one keeps its value, and one acting-user event carries the
        preserved and new texts (`NULL` for an absent side)."""
        values = {"A": TITLE_A if field == "title" else DESC_A}
        values["B"] = TITLE_B if field == "title" else DESC_B
        old = values.get(stored) if stored else None
        new = values.get(requested) if requested else None
        other = "description" if field == "title" else "title"
        kept = DESC_B if other == "description" else TITLE_B
        actor = await va_user()
        ticket = await ticket_factory(**{field: old, other: kept})

        request: dict[str, Any] = {field: new}
        result = await _update(db_session, ticket.id, actor, **request)

        assert result.id == ticket.id
        assert getattr(result, field) == new
        row = await _row(db_session, ticket.id)
        assert (row[field], row[other]) == (new, kept)
        event = _title if field == "title" else _description
        assert await ticket_events_by_id(db_session, ticket.id) == [
            event(actor, old, new)
        ]

    async def test_both_fields_record_the_title_before_the_description(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory(title=TITLE_A, description=DESC_A)

        await _update(db_session, ticket.id, actor, title=TITLE_B, description=None)

        assert await _texts(db_session, ticket.id) == (TITLE_B, None)
        assert await ticket_events_by_id(db_session, ticket.id) == [
            _title(actor, TITLE_A, TITLE_B),
            _description(actor, DESC_A, None),
        ]

    @pytest.mark.parametrize("unchanged", ["title", "description"])
    async def test_unchanged_field_beside_a_changed_one_has_no_event(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        unchanged: str,
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory(title=TITLE_A, description=DESC_A)
        request: dict[str, Any] = (
            {"title": TITLE_A, "description": DESC_B}
            if unchanged == "title"
            else {"title": TITLE_B, "description": DESC_A}
        )

        await _update(db_session, ticket.id, actor, **request)

        assert await _texts(db_session, ticket.id) == (
            request["title"],
            request["description"],
        )
        assert await ticket_events_by_id(db_session, ticket.id) == [
            _description(actor, DESC_A, DESC_B)
            if unchanged == "title"
            else _title(actor, TITLE_A, TITLE_B)
        ]

    async def test_maximum_lengths_and_surrounding_whitespace_are_kept(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        """Values are compared and stored exactly, without trimming: a
        title differing from the stored one only by surrounding whitespace
        is a change."""
        actor = await va_user()
        title = " " + "T" * 254 + "\t"
        description = "\n" + "D" * 4094 + " "
        ticket = await ticket_factory(title="T" * 254, description="D" * 4094)

        await _update(
            db_session, ticket.id, actor, title=title, description=description
        )

        assert (len(title), len(description)) == (256, 4096)
        assert await _texts(db_session, ticket.id) == (title, description)
        assert await ticket_events_by_id(db_session, ticket.id) == [
            _title(actor, "T" * 254, title),
            _description(actor, "D" * 4094, description),
        ]

    async def test_effective_change_advances_updated_at(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory()
        await _backdate(db_session, ticket)

        await _update(db_session, ticket.id, actor, title=TITLE_A)

        assert (await _row(db_session, ticket.id))["updated_at"] > BACKDATED

    @pytest.mark.parametrize("status", ALL_STATUSES, ids=str)
    async def test_succeeds_in_every_status_without_lifecycle_effects(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        monkeypatch: pytest.MonkeyPatch,
        status: TicketStatus,
    ) -> None:
        """Operability guard, explicit opt-out: an unassigned CVE-less
        `High` Ticket without an automatic priority and an active VA actor
        make any auto-assignment, `New -> Analysis` promotion, priority
        refresh, or reconciliation observable. `Ignored` and `Duplicated`
        raise no `TicketNotMutableError`."""
        actor = await va_user()
        ticket = await ticket_factory(
            status=status.value, severity_manual=Severity.HIGH.value
        )
        before = await _row(db_session, ticket.id)
        assert (before["assignee_id"], before["priority_auto"]) == (None, None)
        calls = _forbid(monkeypatch)

        await _update(db_session, ticket.id, actor, title=TITLE_A, description=DESC_A)

        assert calls == []
        after = await _row(db_session, ticket.id)
        unchanged = {"title", "description", "updated_at"}
        assert {k: v for k, v in after.items() if k not in unchanged} == {
            k: v for k, v in before.items() if k not in unchanged
        }
        assert await ticket_events_by_id(db_session, ticket.id) == [
            _title(actor, None, TITLE_A),
            _description(actor, None, DESC_A),
        ]
        assert pending_ticket_convergence_effects(db_session) == ()

    async def test_unassigned_new_ticket_stays_new_and_unassigned(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        """Without spies: the real composition creates no `assignment`,
        `status_change`, or `priority_changed` for a user eligible to be
        the assignee (active VA, scope `all`)."""
        actor = await va_user()
        ticket = await ticket_factory(severity_manual=Severity.HIGH.value)

        await _update(db_session, ticket.id, actor, title=TITLE_A)

        row = await _row(db_session, ticket.id)
        assert (row["status"], row["assignee_id"], row["priority_auto"]) == (
            TicketStatus.NEW.value,
            None,
            None,
        )
        assert await ticket_events_by_id(db_session, ticket.id) == [
            _title(actor, None, TITLE_A)
        ]


# ---------------------------------------------------------------------------
# Unchanged request
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestNoOp:
    @pytest.mark.parametrize(
        ("stored", "request_"),
        [
            pytest.param((TITLE_A, DESC_A), {"title": TITLE_A}, id="same-title"),
            pytest.param(
                (TITLE_A, DESC_A), {"description": DESC_A}, id="same-description"
            ),
            pytest.param(
                (TITLE_A, DESC_A),
                {"title": TITLE_A, "description": DESC_A},
                id="same-both",
            ),
            pytest.param((None, None), {"title": None}, id="null-title-when-absent"),
            pytest.param(
                (None, None),
                {"title": None, "description": None},
                id="null-both-when-absent",
            ),
            pytest.param(
                (TITLE_A, None), {"description": None}, id="null-description-only"
            ),
        ],
    )
    async def test_equal_values_write_nothing_and_keep_updated_at(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        stored: tuple[str | None, str | None],
        request_: dict[str, Any],
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory(title=stored[0], description=stored[1])
        await _backdate(db_session, ticket)
        before = await _row(db_session, ticket.id)

        with StatementRecorder(db_session) as recorder:
            result = await _update(db_session, ticket.id, actor, **request_)

        assert result.id == ticket.id
        assert recorder.writes() == []
        assert await _row(db_session, ticket.id) == before
        assert before["updated_at"] == BACKDATED
        assert await ticket_events_by_id(db_session, ticket.id) == []

    async def test_reinvocation_with_the_same_values_is_a_no_op(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory()

        await _update(db_session, ticket.id, actor, title=TITLE_A, description=DESC_A)
        with StatementRecorder(db_session) as recorder:
            await _update(
                db_session, ticket.id, actor, title=TITLE_A, description=DESC_A
            )

        assert recorder.writes() == []
        assert await ticket_events_by_id(db_session, ticket.id) == [
            _title(actor, None, TITLE_A),
            _description(actor, None, DESC_A),
        ]


# ---------------------------------------------------------------------------
# Guards and their order, with zero side effects
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestGuards:
    async def test_no_supplied_field_raises_before_any_statement(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory(title=TITLE_A)

        with (
            StatementRecorder(db_session) as recorder,
            pytest.raises(ValueError, match=r"(?i)at least one field"),
        ):
            await _update(db_session, ticket.id, actor)

        assert recorder.statements == []
        assert await ticket_events_by_id(db_session, ticket.id) == []

    @pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside-valid"])
    @pytest.mark.parametrize(("field", "value"), INVALID_TEXTS)
    async def test_invalid_text_raises_before_any_statement(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        field: str,
        value: str,
        beside: bool,
    ) -> None:
        """A violation raises `ValueError` before database access, also
        beside a valid other field, and the message never contains the
        submitted text."""
        actor = await va_user()
        ticket = await ticket_factory(title=TITLE_A, description=DESC_A)
        request: dict[str, Any] = {field: value}
        if beside:
            request["description" if field == "title" else "title"] = "Fictional"

        with (
            StatementRecorder(db_session) as recorder,
            pytest.raises(ValueError, match=field) as raised,
        ):
            await _update(db_session, ticket.id, actor, **request)

        assert recorder.statements == []
        if value:
            assert value not in str(raised.value)
        assert SECRET.strip() not in str(raised.value)
        assert await _texts(db_session, ticket.id) == (TITLE_A, DESC_A)
        assert await ticket_events_by_id(db_session, ticket.id) == []

    async def test_caller_mismatch_raises_before_any_statement(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        actor = await va_user()
        other = await va_user()
        ticket = await ticket_factory()

        with (
            StatementRecorder(db_session) as recorder,
            pytest.raises(ValueError, match="acting user"),
        ):
            await update_ticket(
                db_session,
                ticket_id=ticket.id,
                title=TITLE_A,
                acting_user_id=actor.id,
                caller=TicketCaller.authenticated(other.id, Scope.ALL),
            )

        assert recorder.statements == []
        assert await _texts(db_session, ticket.id) == (None, None)

    async def test_missing_ticket_is_not_found_without_write(
        self, db_session: AsyncSession, va_user: VAUser
    ) -> None:
        actor = await va_user()
        missing = uuid.uuid7()

        with (
            StatementRecorder(db_session) as recorder,
            pytest.raises(TicketNotFoundError),
        ):
            await _update(db_session, missing, actor, title=TITLE_A)

        assert recorder.writes() == []
        assert await ticket_events_by_id(db_session, missing) == []

    @pytest.mark.parametrize(
        "request_",
        [
            pytest.param({"title": TITLE_B}, id="would-be-effective"),
            pytest.param({"title": TITLE_A}, id="would-be-no-op"),
        ],
    )
    async def test_inaccessible_ticket_is_not_found_before_any_other_decision(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        ticket_access_grant_factory: GrantFactory,
        va_user: VAUser,
        request_: dict[str, Any],
    ) -> None:
        """Step 2: a `non_confidential`-scope caller whose confidential
        Ticket's only grant belongs to another user; the no-op
        classification does not precede the denial."""
        actor = await va_user(roles=(Role.RESTRICTED_ANALYST,))
        ticket = await ticket_factory(is_confidential=True, title=TITLE_A)
        await ticket_access_grant_factory(ticket_id=ticket.id)
        before = await _row(db_session, ticket.id)

        with (
            StatementRecorder(db_session) as recorder,
            pytest.raises(TicketNotFoundError),
        ):
            await _update(
                db_session,
                ticket.id,
                actor,
                scope=Scope.NON_CONFIDENTIAL,
                **request_,
            )

        assert recorder.writes() == []
        assert await _row(db_session, ticket.id) == before
        assert await ticket_events_by_id(db_session, ticket.id) == []

    async def test_grantee_without_scope_all_may_update(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        ticket_access_grant_factory: GrantFactory,
        va_user: VAUser,
    ) -> None:
        actor = await va_user(roles=(Role.RESTRICTED_ANALYST,))
        ticket = await ticket_factory(is_confidential=True)
        await ticket_access_grant_factory(ticket_id=ticket.id, user_id=actor.id)

        await _update(
            db_session, ticket.id, actor, scope=Scope.NON_CONFIDENTIAL, title=TITLE_A
        )

        assert await ticket_events_by_id(db_session, ticket.id) == [
            _title(actor, None, TITLE_A)
        ]


# ---------------------------------------------------------------------------
# Locking
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestLocking:
    async def test_only_the_ticket_is_locked_and_no_history_is_read(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        ticket_access_grant_factory: GrantFactory,
        va_user: VAUser,
    ) -> None:
        """Step 1: the Ticket `FOR UPDATE` is the first statement and the
        only row lock; no User row is read or locked, and no audit history
        is read."""
        actor = await va_user(roles=(Role.RESTRICTED_ANALYST,))
        ticket = await ticket_factory(is_confidential=True)
        await ticket_access_grant_factory(ticket_id=ticket.id, user_id=actor.id)

        with StatementRecorder(db_session) as recorder:
            await _update(
                db_session,
                ticket.id,
                actor,
                scope=Scope.NON_CONFIDENTIAL,
                title=TITLE_A,
                description=DESC_A,
            )

        statements = recorder.statements
        assert "FROM ticket" in statements[0]
        assert "FOR UPDATE" in statements[0]
        assert recorder.row_locks() == [statements[0]]
        assert [s for s in statements if '"user"' in s] == []
        assert recorder.selects_from("ticket_audit_event") == []


# ---------------------------------------------------------------------------
# Rollback (audit Testing Requirement 7) and no commit
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestRollback:
    @pytest.mark.parametrize("failure", ["audit", "flush", "caller"])
    async def test_failure_or_caller_rollback_leaves_neither_values_nor_events(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        monkeypatch: pytest.MonkeyPatch,
        failure: str,
    ) -> None:
        """Both fields change; the second audit write fails, the flush that
        inserts an event fails, or the caller rolls back: neither the new
        values nor any event survive."""
        actor = await va_user()
        ticket = await ticket_factory(title=TITLE_A, description=DESC_A)
        ticket_id = ticket.id
        reached = False
        original_log = TicketAuditLog.log_event
        original_flush = db_session.flush

        async def failing_log(*args: Any, **kwargs: Any) -> None:
            nonlocal reached
            if kwargs["event_type"] is TicketAuditEventType.DESCRIPTION_CHANGED:
                reached = True
                raise RuntimeError("injected audit failure")
            await original_log(*args, **kwargs)

        async def failing_flush(*args: Any, **kwargs: Any) -> None:
            nonlocal reached
            if any(isinstance(o, TicketAuditEvent) for o in db_session.new):
                reached = True
                raise RuntimeError("injected flush failure")
            await original_flush(*args, **kwargs)

        async with rollback_test_scope(db_session):
            if failure == "caller":
                await _update(
                    db_session, ticket_id, actor, title=TITLE_B, description=DESC_B
                )
                reached = await _texts(db_session, ticket_id) == (TITLE_B, DESC_B)
            else:
                if failure == "audit":
                    monkeypatch.setattr(TicketAuditLog, "log_event", failing_log)
                else:
                    monkeypatch.setattr(db_session, "flush", failing_flush)
                with pytest.raises(RuntimeError, match="injected"):
                    await _update(
                        db_session, ticket_id, actor, title=TITLE_B, description=DESC_B
                    )
        monkeypatch.undo()

        assert reached
        assert await _texts(db_session, ticket_id) == (TITLE_A, DESC_A)
        assert await ticket_events_by_id(db_session, ticket_id) == []

    async def test_never_commits(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        actor = await va_user()
        ticket = await ticket_factory()

        async def forbidden() -> None:
            raise AssertionError("update_ticket() must not commit")

        monkeypatch.setattr(db_session, "commit", forbidden)
        monkeypatch.setattr(db_session, "rollback", forbidden)

        await _update(db_session, ticket.id, actor, title=TITLE_A)


# ---------------------------------------------------------------------------
# No automatic change (tickets.md, Title and Description; ATR 26)
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.usefixtures("no_fetch_single_sources")
class TestNoAutomaticChange:
    """An empty fetch-single registry: the freshness refresh of a manual
    creation or association takes its no-eligible-source branch."""

    @pytest.fixture(autouse=True)
    async def default_setting(
        self, system_setting_factory: Callable[..., Awaitable[SystemSetting]]
    ) -> SystemSetting:
        """The persisted `default_cvss_version` that the CVSS chain of an
        association or ingestion reads (the test schema has none)."""
        return await create_default_cvss_version(system_setting_factory)

    @pytest.mark.parametrize(
        "cve_texts",
        [
            pytest.param((CVE_TITLE, CVE_DESCRIPTION), id="cve-with-text"),
            pytest.param((None, None), id="cve-without-text"),
        ],
    )
    @pytest.mark.parametrize(
        "texts",
        [
            pytest.param((TITLE_A, DESC_A), id="ticket-with-text"),
            pytest.param((None, None), id="ticket-without-text"),
        ],
    )
    async def test_cve_association_neither_copies_nor_overwrites_text(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        cve_factory: Factory,
        va_user: VAUser,
        texts: tuple[str | None, str | None],
        cve_texts: tuple[str | None, str | None],
    ) -> None:
        """A CVE without text of its own, the likeliest target of a copy,
        stays without text, as one with text keeps its own."""
        actor = await va_user()
        cve: CVE = await cve_factory(
            cve_id="CVE-2099-0401", title=cve_texts[0], description=cve_texts[1]
        )
        ticket = await ticket_factory(title=texts[0], description=texts[1])

        await associate_cve(
            db_session,
            ticket_id=ticket.id,
            cve_id=cve.cve_id,
            acting_user_id=actor.id,
            caller=TicketCaller.authenticated(actor.id, Scope.ALL),
        )

        row = await _row(db_session, ticket.id)
        assert (row["title"], row["description"]) == texts
        stored_cve = (
            await db_session.execute(
                select(CVE.title, CVE.description).where(CVE.id == cve.id)
            )
        ).one()
        assert tuple(stored_cve) == cve_texts
        events = await ticket_events_by_id(db_session, ticket.id)
        assert "cve_associated" in {e.event_type for e in events}
        assert await _text_events(db_session, ticket.id) == []

    async def test_update_never_writes_the_text_to_a_placeholder_cve(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        cve_factory: Factory,
        va_user: VAUser,
    ) -> None:
        """Setting the Ticket's text on a Ticket whose CVE is a placeholder,
        without text of its own, leaves the CVE without text."""
        actor = await va_user()
        cve: CVE = await cve_factory(cve_id="CVE-2099-0402")
        ticket = await ticket_factory(cve_id=cve.id)

        await _update(db_session, ticket.id, actor, title=TITLE_A, description=DESC_A)

        row = await _row(db_session, ticket.id)
        assert (row["title"], row["description"]) == (TITLE_A, DESC_A)
        stored_cve = (
            await db_session.execute(
                select(CVE.title, CVE.description).where(CVE.id == cve.id)
            )
        ).one()
        assert tuple(stored_cve) == (None, None)

    async def test_ingestion_of_the_placeholder_cve_leaves_the_ticket_text(
        self,
        db_session: AsyncSession,
        va_user: VAUser,
    ) -> None:
        """A manual creation with a placeholder CVE and its own text; the
        CNA's later record writes a title and a description to the CVE.
        The Ticket keeps its text, the CVE receives the ingested text (never
        the Ticket's), and no further text event is created."""
        creator = await va_user()
        cve_id = "CVE-2099-0402"
        ticket = await create_ticket(
            db_session,
            acting_user_id=creator.id,
            cve_id=cve_id,
            title=TITLE_A,
            description=DESC_A,
            source=TicketCreationSource.MANUAL,
        )
        placeholder = (
            await db_session.execute(
                select(CVE.title, CVE.description).where(CVE.cve_id == cve_id)
            )
        ).one()
        assert tuple(placeholder) == (None, None)
        creation_text_events = await _text_events(db_session, ticket.id)

        await cve_service.upsert_cve(
            db_session,
            cve_id,
            CVESourceType.MITRE,
            CVEIngestPayload(
                cve_state=CveState.PUBLISHED,
                title=CVE_TITLE,
                description=CVE_DESCRIPTION,
            ),
        )

        assert await _texts(db_session, ticket.id) == (TITLE_A, DESC_A)
        populated = (
            await db_session.execute(
                select(CVE.title, CVE.description)
                .where(CVE.cve_id == cve_id)
                .execution_options(populate_existing=True)
            )
        ).one()
        assert tuple(populated) == (CVE_TITLE, CVE_DESCRIPTION)
        assert await _text_events(db_session, ticket.id) == creation_text_events
        assert creation_text_events == [
            _title(creator, None, TITLE_A),
            _description(creator, None, DESC_A),
        ]

    async def test_lifecycle_and_confidentiality_workflows_leave_the_text(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        """Confidentiality set and cleared, ignore and reopen, duplicate
        marking and its revert: the Ticket's text never changes and no
        text event is created."""
        actor = await va_user()
        target = await ticket_factory(title=TITLE_B, description=DESC_B)
        ticket = await ticket_factory(title=TITLE_A, description=DESC_A)
        caller = TicketCaller.authenticated(actor.id, Scope.ALL)
        common: dict[str, Any] = {
            "ticket_id": ticket.id,
            "acting_user_id": actor.id,
            "caller": caller,
        }

        await set_confidentiality(db_session, is_confidential=True, **common)
        await set_confidentiality(db_session, is_confidential=False, **common)
        await ignore_ticket(db_session, reason=TicketIgnoreReason.OTHER, **common)
        assert (await _row(db_session, ticket.id))["status"] == "Ignored"
        await reopen_from_ignored(db_session, **common)
        await mark_as_duplicate(db_session, duplicate_of_id=target.id, **common)
        assert (await _row(db_session, ticket.id))["status"] == "Duplicated"
        await revert_duplicate(db_session, **common)

        assert await _texts(db_session, ticket.id) == (TITLE_A, DESC_A)
        assert await _texts(db_session, target.id) == (TITLE_B, DESC_B)
        assert len(await ticket_events_by_id(db_session, ticket.id)) > 6
        assert await _text_events(db_session, ticket.id) == []
        assert await _text_events(db_session, target.id) == []

    async def test_text_is_editable_while_ignored_and_duplicated(
        self,
        db_session: AsyncSession,
        ticket_factory: TicketFactory,
        va_user: VAUser,
    ) -> None:
        """Through the real manual-zone entries: the text changes while the
        Ticket stays `Ignored`, then `Duplicated`, and the exits keep it."""
        actor = await va_user()
        target = await ticket_factory()
        ticket = await ticket_factory()
        caller = TicketCaller.authenticated(actor.id, Scope.ALL)
        common: dict[str, Any] = {
            "ticket_id": ticket.id,
            "acting_user_id": actor.id,
            "caller": caller,
        }

        await ignore_ticket(db_session, reason=TicketIgnoreReason.OTHER, **common)
        await _update(db_session, ticket.id, actor, title=TITLE_A)
        assert (await _row(db_session, ticket.id))["status"] == "Ignored"
        await reopen_from_ignored(db_session, **common)
        await mark_as_duplicate(db_session, duplicate_of_id=target.id, **common)
        await _update(db_session, ticket.id, actor, description=DESC_A)
        assert (await _row(db_session, ticket.id))["status"] == "Duplicated"

        assert await _texts(db_session, ticket.id) == (TITLE_A, DESC_A)
        assert await _text_events(db_session, ticket.id) == [
            _title(actor, None, TITLE_A),
            _description(actor, None, DESC_A),
        ]
