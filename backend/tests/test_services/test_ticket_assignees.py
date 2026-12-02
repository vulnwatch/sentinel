"""Tests for the Ticket assignees read (`ticket_service.list_ticket_assignees()`).

Owning specifications:

- docs/features/tickets/ticket-service.md (Ticket Query Operations >
  `list_ticket_assignees()`): one visible candidate set of assignees, the
  search of the user directory, `total` before slicing, the fixed
  `username` code-point order, and one coherent PostgreSQL observation.
- docs/features/tickets/tickets.md (List Ticket Assignees; Confidential
  Tickets > Read Atomicity).
- docs/features/identity/user-service.md (`list_users()`: the shared
  search condition).
- docs/data-model.md (Ticket > Indexes: `ix_ticket_assignee_id`).
- docs/features/platform/testing-strategy.md (Ticket Accessibility > list
  and count reads; Ticket identifier and read-contract coverage).

Every test starts from an empty Ticket table (per-test transaction
rollback), so the read observes exactly the assignees of the Tickets that
the test creates.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import delete, event, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import Scope, TicketStatus
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.ticket_audit_event import TicketAuditEvent
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_maintainer import TicketPackageMaintainer
from app.models.user import User
from app.services.ticket_service import (
    TicketAssigneePage,
    TicketUserProjection,
    list_ticket_assignees,
    list_tickets,
)
from app.services.ticket_visibility import TicketCaller
from tests.support.callers import ROLELESS_CALLER

Factory = Callable[..., Awaitable[Any]]

ALL_SCOPE = TicketCaller.authenticated(uuid.uuid4(), Scope.ALL)
EXCLUDED_AT = datetime(2026, 3, 11, 9, 0, tzinfo=UTC)


def _projection(user: User) -> TicketUserProjection:
    return TicketUserProjection(
        id=user.id,
        username=user.username,
        full_name=user.full_name,
        active=user.active,
        bot=user.bot,
        avatar_url=user.avatar_url,
    )


async def _names(
    db: AsyncSession, caller: TicketCaller = ALL_SCOPE, **arguments: Any
) -> list[str]:
    page = await list_ticket_assignees(db, caller=caller, per_page=100, **arguments)
    assert page.total == len(page.items)
    return [user.username for user in page.items]


class _StatementRecorder:
    """Records every SQL statement executed through the session's engine."""

    def __init__(self, db: AsyncSession) -> None:
        self._engine = db.get_bind().engine
        self.statements: list[tuple[str, Any]] = []

    def _record(self, *args: Any) -> None:
        self.statements.append((args[2], args[3]))

    def __enter__(self) -> _StatementRecorder:
        event.listen(self._engine, "before_cursor_execute", self._record)
        return self

    def __exit__(self, *exc: object) -> None:
        event.remove(self._engine, "before_cursor_execute", self._record)


@pytest.mark.integration
class TestCandidateSet:
    async def test_lists_each_assignee_once_in_every_status(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """Every status counts; several Tickets of one assignee add one
        entry; an unassigned Ticket and a user without a Ticket add none."""
        analyst: User = await user_factory(username="fictional.analyst")
        resolver: User = await user_factory(username="fictional.resolver")
        ignorer: User = await user_factory(username="fictional.ignorer")
        marker: User = await user_factory(username="fictional.marker")
        await user_factory(username="fictional.bystander")
        for status in (TicketStatus.NEW, TicketStatus.ANALYSIS, TicketStatus.ANALYZED):
            await ticket_factory(status=status, assignee_id=analyst.id)
        await ticket_factory(status=TicketStatus.RESOLVED, assignee_id=resolver.id)
        await ticket_factory(status=TicketStatus.IGNORED, assignee_id=ignorer.id)
        await ticket_factory(status=TicketStatus.DUPLICATED, assignee_id=marker.id)
        await ticket_factory()

        page = await list_ticket_assignees(db_session, caller=ALL_SCOPE)

        assert page == TicketAssigneePage(
            items=tuple(
                _projection(user) for user in (analyst, ignorer, marker, resolver)
            ),
            total=4,
            page=1,
            per_page=20,
        )

    async def test_inactive_and_bot_assignees_of_closed_tickets_are_listed(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """A deactivated user and a bot account remain the assignee of
        their closed Tickets (rbac.md, Business Rule 10, Retroactive) and
        are projected from their current User row."""
        former: User = await user_factory(
            username="fictional.former", full_name="Fictional Former", active=False
        )
        scanner: User = await user_factory(
            username="fictional.scanner",
            full_name=None,
            bot=True,
            avatar_url=None,
        )
        pictured: User = await user_factory(
            username="fictional.pictured",
            avatar_url="https://avatars.example.com/pictured.png",
        )
        await ticket_factory(status=TicketStatus.RESOLVED, assignee_id=former.id)
        await ticket_factory(status=TicketStatus.IGNORED, assignee_id=scanner.id)
        await ticket_factory(assignee_id=pictured.id)

        page = await list_ticket_assignees(db_session, caller=ROLELESS_CALLER)

        assert page.items == (
            _projection(former),
            _projection(pictured),
            _projection(scanner),
        )
        assert [(u.active, u.bot) for u in page.items] == [
            (False, False),
            (True, False),
            (True, True),
        ]

    async def test_without_an_assigned_ticket_the_page_is_empty(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        await user_factory()
        await ticket_factory()

        assert await list_ticket_assignees(
            db_session, caller=ALL_SCOPE
        ) == TicketAssigneePage(items=(), total=0, page=1, per_page=20)


@pytest.mark.integration
class TestVisibility:
    async def test_candidates_derive_from_the_tickets_the_caller_can_see(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        """The canonical predicate decides each candidate (rbac.md, Scope
        and Confidential Ticket Visibility): scope `all`, a grant, an
        included-package maintainership; an excluded package gives no
        visibility."""
        caller_user: User = await user_factory(username="fictional.caller")
        public: User = await user_factory(username="fictional.public")
        granted: User = await user_factory(username="fictional.granted")
        maintained: User = await user_factory(username="fictional.maintained")
        excluded: User = await user_factory(username="fictional.excluded")
        hidden: User = await user_factory(username="fictional.hidden")
        mixed: User = await user_factory(username="fictional.mixed")

        await ticket_factory(assignee_id=public.id)
        granted_ticket = await ticket_factory(
            is_confidential=True, assignee_id=granted.id
        )
        await ticket_access_grant_factory(
            ticket_id=granted_ticket.id, user_id=caller_user.id
        )
        maintained_ticket = await ticket_factory(
            is_confidential=True, assignee_id=maintained.id
        )
        package = await ticket_package_factory(ticket_id=maintained_ticket.id)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=caller_user.id
        )
        excluded_ticket = await ticket_factory(
            is_confidential=True, assignee_id=excluded.id
        )
        excluded_package = await ticket_package_factory(
            ticket_id=excluded_ticket.id, deleted_at=EXCLUDED_AT
        )
        await ticket_package_maintainer_factory(
            ticket_package_id=excluded_package.id, user_id=caller_user.id
        )
        await ticket_factory(is_confidential=True, assignee_id=hidden.id)
        # The assignee of a hidden and of a visible Ticket is listed once.
        await ticket_factory(is_confidential=True, assignee_id=mixed.id)
        await ticket_factory(status=TicketStatus.RESOLVED, assignee_id=mixed.id)

        restricted = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)
        expectations = {
            ROLELESS_CALLER: ["fictional.mixed", "fictional.public"],
            restricted: [
                "fictional.granted",
                "fictional.maintained",
                "fictional.mixed",
                "fictional.public",
            ],
            ALL_SCOPE: [
                "fictional.excluded",
                "fictional.granted",
                "fictional.hidden",
                "fictional.maintained",
                "fictional.mixed",
                "fictional.public",
            ],
        }
        for caller, names in expectations.items():
            assert await _names(db_session, caller) == names, caller
            first = await list_ticket_assignees(db_session, caller=caller, per_page=1)
            assert first.total == len(names), caller

    async def test_search_never_reaches_an_invisible_assignee(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        hidden: User = await user_factory(
            username="fictional.secret", full_name="Secret Analyst"
        )
        await ticket_factory(is_confidential=True, assignee_id=hidden.id)

        for term in ("secret", "Secret Analyst", hidden.email):
            page = await list_ticket_assignees(
                db_session, caller=ROLELESS_CALLER, search=term
            )
            assert page == TicketAssigneePage(items=(), total=0, page=1, per_page=20)

    async def test_agrees_with_the_assignee_filter_of_list_tickets(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_access_grant_factory: Factory,
    ) -> None:
        """tickets.md, List Ticket Assignees: for one database state, a
        user is listed exactly when List Tickets filtered by that user's
        `assignee` returns at least one Ticket to the same caller."""
        caller_user: User = await user_factory()
        users = [await user_factory(active=index != 2) for index in range(5)]
        await ticket_factory(assignee_id=users[0].id)
        await ticket_factory(is_confidential=True, assignee_id=users[1].id)
        granted = await ticket_factory(is_confidential=True, assignee_id=users[2].id)
        await ticket_access_grant_factory(ticket_id=granted.id, user_id=caller_user.id)
        await ticket_factory(status=TicketStatus.IGNORED, assignee_id=users[3].id)
        await ticket_factory()

        for caller in (
            ROLELESS_CALLER,
            TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL),
            ALL_SCOPE,
        ):
            filtered = {
                user.username
                for user in (caller_user, *users)
                if (
                    await list_tickets(db_session, caller=caller, assignee=str(user.id))
                ).total
                > 0
            }
            assert set(await _names(db_session, caller)) == filtered, caller
            assert filtered, caller


@pytest.mark.integration
class TestSearch:
    async def test_matches_username_email_and_full_name_case_insensitively(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        by_username: User = await user_factory(username="fictional.lindqvist")
        by_email: User = await user_factory(
            username="fictional.other", email="lindqvist.mail@example.com"
        )
        by_name: User = await user_factory(
            username="fictional.third", full_name="Ada LINDQVIST"
        )
        unmatched: User = await user_factory(
            username="fictional.unmatched", full_name=None
        )
        for user in (by_username, by_email, by_name, unmatched):
            await ticket_factory(assignee_id=user.id)
        # A matching user who is not an assignee adds no entry.
        await user_factory(username="fictional.lindqvist.idle")

        assert await _names(db_session, search="LindQvist") == [
            "fictional.lindqvist",
            "fictional.other",
            "fictional.third",
        ]
        assert await _names(db_session, search="no-such-term") == []

    async def test_omitted_or_empty_search_applies_no_filter(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        users = [await user_factory() for _ in range(2)]
        for user in users:
            await ticket_factory(assignee_id=user.id)

        expected = sorted(user.username for user in users)
        assert await _names(db_session) == expected
        assert await _names(db_session, search=None) == expected
        assert await _names(db_session, search="") == expected

    async def test_finds_the_users_that_the_directory_search_finds(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """user-service.md, `list_users()`: one search condition, so a term
        finds the same assignees as the directory, including its `ILIKE`
        pattern characters, which are reused unchanged."""
        from app.services import user_service

        users = [
            await user_factory(username="fictional_a", full_name="Ana Example"),
            await user_factory(username="fictionalxb", full_name="Bo Example"),
            await user_factory(username="other.c", full_name="Cy Sample"),
        ]
        for user in users:
            await ticket_factory(assignee_id=user.id)

        for term in ("fictional_", "example", "EXAMPLE.COM", "Sample"):
            directory = await user_service.list_users(
                db_session, search=term, per_page=100
            )
            assert await _names(db_session, search=term) == sorted(
                user.username for user in directory.items
            ), term


@pytest.mark.integration
class TestOrderAndPagination:
    USERNAMES = ("fictionala", "fictional_c", "fictional.a", "fictional-b")
    CODE_POINT_ORDER = ("fictional-b", "fictional.a", "fictional_c", "fictionala")

    async def _assignees(self, ticket_factory: Factory, user_factory: Factory) -> None:
        for username in self.USERNAMES:
            user: User = await user_factory(username=username)
            await ticket_factory(assignee_id=user.id)

    async def test_orders_by_username_in_code_point_order(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """`-` (U+002D) < `.` (U+002E) < `_` (U+005F) < `a`, which a
        linguistic collation that ignores punctuation would not keep."""
        await self._assignees(ticket_factory, user_factory)

        assert await _names(db_session) == list(self.CODE_POINT_ORDER)

    async def test_pages_slice_after_the_total(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        await self._assignees(ticket_factory, user_factory)

        pages = [
            await list_ticket_assignees(
                db_session, caller=ALL_SCOPE, page=page, per_page=3
            )
            for page in (1, 2, 3)
        ]

        assert [[u.username for u in p.items] for p in pages] == [
            list(self.CODE_POINT_ORDER[:3]),
            list(self.CODE_POINT_ORDER[3:]),
            [],
        ]
        assert [(p.total, p.page, p.per_page) for p in pages] == [
            (4, 1, 3),
            (4, 2, 3),
            (4, 3, 3),
        ]

    async def test_search_total_counts_only_matching_users(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """The total counts every matching assignee before the page slice."""
        for username, full_name in (
            ("fictional.ana", "Ana Lindqvist"),
            ("fictional.bo", "Bo Lindqvist"),
            ("fictional.cy", "Cy Lindqvist"),
            ("fictional.di", "Di Other"),
        ):
            user: User = await user_factory(username=username, full_name=full_name)
            await ticket_factory(assignee_id=user.id)

        page = await list_ticket_assignees(
            db_session, caller=ALL_SCOPE, search="lindqvist", page=2, per_page=1
        )

        assert [u.username for u in page.items] == ["fictional.bo"]
        assert page.total == 3


@pytest.mark.unit
class TestInputGuards:
    @pytest.mark.parametrize(
        ("page", "per_page"), [(0, 20), (-1, 20), (1, 0), (1, 101)]
    )
    async def test_out_of_range_pagination_raises_before_query(
        self, page: int, per_page: int
    ) -> None:
        class _NoSession:
            async def execute(self, *args: object) -> None:
                raise AssertionError("no query may run")

        with pytest.raises(ValueError, match="page"):
            await list_ticket_assignees(
                _NoSession(),  # type: ignore[arg-type]
                caller=ALL_SCOPE,
                page=page,
                per_page=per_page,
            )


@pytest.mark.integration
class TestBoundedRead:
    async def test_one_statement_regardless_of_page_size_and_no_write(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        for _ in range(6):
            user: User = await user_factory()
            for _ in range(2):
                await ticket_factory(assignee_id=user.id)

        counts = []
        for per_page in (1, 3, 6):
            with _StatementRecorder(db_session) as recorder:
                page = await list_ticket_assignees(
                    db_session, caller=ROLELESS_CALLER, per_page=per_page
                )
            assert page.total == 6
            assert len(page.items) == per_page
            counts.append(len(recorder.statements))
            assert [s.lstrip()[:4].upper() for s, _ in recorder.statements] == ["WITH"]

        assert counts == [1, 1, 1]
        events = await db_session.scalar(
            select(func.count()).select_from(TicketAuditEvent)
        )
        assert events == 0
        assert not db_session.new
        assert not db_session.dirty

    async def test_the_existence_test_can_use_the_assignee_index(
        self,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """docs/data-model.md (Ticket > Indexes): `ix_ticket_assignee_id`
        serves the test for each User. A population of assigned Tickets
        and fresh statistics, inside the test transaction, keep the plan
        independent of what earlier tests left in the statistics."""
        users = [await user_factory() for _ in range(20)]
        for user in users:
            for _ in range(5):
                await ticket_factory(assignee_id=user.id)
        for _ in range(50):
            await ticket_factory()
        await db_session.execute(text("ANALYZE ticket"))
        await db_session.execute(text('ANALYZE "user"'))

        with _StatementRecorder(db_session) as recorder:
            await list_ticket_assignees(db_session, caller=ROLELESS_CALLER)
        ((statement, parameters),) = recorder.statements

        connection = await db_session.connection()
        await connection.exec_driver_sql("SET LOCAL enable_seqscan = off")
        plan = await connection.exec_driver_sql(f"EXPLAIN {statement}", parameters)

        assert "ix_ticket_assignee_id" in "\n".join(row[0] for row in plan.all())


# ---------------------------------------------------------------------------
# Independent-session races (one coherent observation)
# ---------------------------------------------------------------------------

_RACE_PREFIX = "fictional.assignee.race"


class _CommittedWorld:
    """Commits fixture rows through an independent session and deletes them
    at teardown in FK-safe order (committed data is not rolled back)."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.ticket_ids: list[uuid.UUID] = []
        self.user_ids: list[uuid.UUID] = []

    async def user(self) -> User:
        user = User(
            username=f"{_RACE_PREFIX}.{uuid.uuid4().hex[:10]}",
            email=f"assignee.race.{uuid.uuid4().hex[:10]}@example.com",
            password_hash="$2b$12$" + "a" * 53,
        )
        self.session.add(user)
        await self.session.commit()
        self.user_ids.append(user.id)
        return user

    async def ticket(
        self,
        *,
        assignee: User,
        is_confidential: bool,
        maintainer: User | None = None,
    ) -> tuple[Ticket, TicketPackage]:
        ticket = Ticket(is_confidential=is_confidential, assignee_id=assignee.id)
        self.session.add(ticket)
        await self.session.flush()
        self.ticket_ids.append(ticket.id)
        package = TicketPackage(ticket_id=ticket.id, package_name="fictional-race")
        self.session.add(package)
        await self.session.flush()
        if maintainer is not None:
            self.session.add(
                TicketPackageMaintainer(
                    ticket_package_id=package.id, user_id=maintainer.id
                )
            )
        await self.session.commit()
        return ticket, package

    async def grant(self, ticket: Ticket, user: User, granter: User) -> None:
        self.session.add(
            TicketAccessGrant(
                ticket_id=ticket.id, user_id=user.id, granted_by_id=granter.id
            )
        )
        await self.session.commit()

    async def cleanup(self) -> None:
        await self.session.rollback()
        packages = select(TicketPackage.id).where(
            TicketPackage.ticket_id.in_(self.ticket_ids)
        )
        for statement in (
            delete(TicketPackageMaintainer).where(
                TicketPackageMaintainer.ticket_package_id.in_(packages)
            ),
            delete(TicketPackage).where(TicketPackage.ticket_id.in_(self.ticket_ids)),
            delete(TicketAccessGrant).where(
                TicketAccessGrant.ticket_id.in_(self.ticket_ids)
            ),
            delete(Ticket).where(Ticket.id.in_(self.ticket_ids)),
            delete(User).where(User.id.in_(self.user_ids)),
        ):
            await self.session.execute(statement)
        await self.session.commit()


@pytest.fixture
async def committed_world(
    db_session_factory: Callable[[], Awaitable[AsyncSession]],
) -> AsyncIterator[_CommittedWorld]:
    world = _CommittedWorld(await db_session_factory())
    try:
        yield world
    finally:
        await world.cleanup()


async def _commit(session: AsyncSession, *statements: Any) -> None:
    for statement in statements:
        await session.execute(statement)
    await session.commit()


async def _race_page(reader: AsyncSession, caller: TicketCaller) -> TicketAssigneePage:
    return await list_ticket_assignees(reader, caller=caller, search=_RACE_PREFIX)


@pytest.mark.integration
class TestRaces:
    """Session R lists once (the decision a split implementation would
    reuse), session W commits a visibility change, and R lists again. The
    read is one statement, so R's rows and total both reflect the
    committed change; no user selected through a Ticket that the caller
    can no longer see is returned, and the count never disagrees with the
    page."""

    async def test_confidentiality_set_between_lists(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        caller_user = await committed_world.user()
        hidden_later = await committed_world.user()
        stays = await committed_world.user()
        ticket, _ = await committed_world.ticket(
            assignee=hidden_later, is_confidential=False
        )
        await committed_world.ticket(assignee=stays, is_confidential=False)
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)

        assert (await _race_page(reader, caller)).total == 2
        await _commit(
            writer,
            update(Ticket).where(Ticket.id == ticket.id).values(is_confidential=True),
        )
        after = await _race_page(reader, caller)

        assert [user.id for user in after.items] == [stays.id]
        assert after.total == 1

    async def test_grant_revoked_between_lists(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        caller_user = await committed_world.user()
        granter = await committed_world.user()
        assignee = await committed_world.user()
        ticket, _ = await committed_world.ticket(
            assignee=assignee, is_confidential=True
        )
        await committed_world.grant(ticket, caller_user, granter)
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)

        assert [u.id for u in (await _race_page(reader, caller)).items] == [assignee.id]
        await _commit(
            writer,
            delete(TicketAccessGrant).where(TicketAccessGrant.ticket_id == ticket.id),
        )

        assert await _race_page(reader, caller) == TicketAssigneePage(
            items=(), total=0, page=1, per_page=20
        )

    async def test_last_maintained_package_excluded_between_lists(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        caller_user = await committed_world.user()
        assignee = await committed_world.user()
        _, package = await committed_world.ticket(
            assignee=assignee, is_confidential=True, maintainer=caller_user
        )
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)

        assert (await _race_page(reader, caller)).total == 1
        await _commit(
            writer,
            update(TicketPackage)
            .where(TicketPackage.id == package.id)
            .values(deleted_at=datetime.now(UTC)),
        )

        assert await _race_page(reader, caller) == TicketAssigneePage(
            items=(), total=0, page=1, per_page=20
        )

    async def test_visibility_acquired_between_lists_is_observed_whole(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        caller_user = await committed_world.user()
        granter = await committed_world.user()
        assignee = await committed_world.user()
        ticket, _ = await committed_world.ticket(
            assignee=assignee, is_confidential=True
        )
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)

        assert (await _race_page(reader, caller)).total == 0
        writer.add(
            TicketAccessGrant(
                ticket_id=ticket.id, user_id=caller_user.id, granted_by_id=granter.id
            )
        )
        await _commit(
            writer,
            update(User).where(User.id == assignee.id).values(active=False),
        )
        after = await _race_page(reader, caller)

        assert after.total == 1
        (item,) = after.items
        assert (item.id, item.active) == (assignee.id, False)
