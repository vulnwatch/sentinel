"""Tests for the Ticket-scoped list of the pull requests of Git tracks
(backend/app/services/packages/git_pull_request_lists.py).

See docs/features/packages/git-track-release-detection.md for the contract
under test: Public API > List Pull Requests (one item per pull request of
one track, history whatever the Ticket status and the track's
affectedness, exclusion, or actionability, the computed `src.suse.de`
link, the selection through the visible parent Ticket in the database view
that supplies the items and the total), Security and Privacy, Data Model
(GitTrackPullRequest), and Testing Requirements 16 (API) and 17 (Privacy).

Visibility follows docs/features/identity/rbac.md (Scope and Confidential
Ticket Visibility) and is exercised against the Ticket Accessibility
matrix in docs/features/platform/testing-strategy.md. Pagination,
enum-filter, sorting, and Ticket identifier rules come from
docs/api-spec.md (Pagination, Enum Filter Validation, Deterministic
Pagination Ordering, Nullable Sort Field Ordering, Ticket Identifier
Resolution).

The independent-session races live in
`test_git_pull_request_lists_races.py`. Expected values are transcribed
from the specification, never computed with the module under test.
"""

from __future__ import annotations

import dataclasses
import re
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    DeliveryStatus,
    GitPullRequestSortField,
    GitPullRequestState,
    GitPullRequestType,
    PackageStatus,
    Scope,
    SortOrder,
    TicketStatus,
    WorkflowType,
)
from app.core.exceptions import TicketNotFoundError
from app.core.identifiers import format_ticket_id
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.ticket import Ticket
from app.models.ticket_audit_event import TicketAuditEvent
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_track import TicketPackageTrack
from app.models.user import User
from app.services.packages.git_pull_request_lists import (
    MAX_PER_PAGE,
    GitPullRequestItem,
    GitPullRequestPage,
    list_pull_requests,
    pull_request_url,
)
from app.services.ticket_visibility import TicketCaller
from tests.support.callers import ROLELESS_CALLER
from tests.support.no_outbound import OutboundGuard

pytest_plugins = ["tests.support.no_outbound_fixtures"]
"""Provides the `no_outbound` guard."""

# No module-level `pytestmark`: pytest marks accumulate rather than
# override, so every class below carries its own explicit marker
# (mirrors tests/test_services/test_packages/test_ibs_request_lists.py).

_Factory = Callable[..., Awaitable[Any]]

_CODESTREAM = "EXAMPLE:Main:1.0"
_OTHER_CODESTREAM = "EXAMPLE:Main:1.1"
_PACKAGE = "example-pkg"
_INT_MAX = 2_147_483_647
_CEST = timezone(timedelta(hours=2))
_T0 = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)

_PACKAGE_PR = GitPullRequestType.PACKAGE
_CODESTREAM_PR = GitPullRequestType.CODESTREAM
_OPEN = GitPullRequestState.OPEN
_MERGED = GitPullRequestState.MERGED
_CLOSED = GitPullRequestState.CLOSED


def _sntl(ticket: Ticket) -> str:
    return format_ticket_id(ticket.sequence_id)


def _restricted(user: User) -> TicketCaller:
    return TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)


async def _list(
    db: AsyncSession,
    ticket: Ticket,
    caller: TicketCaller = ROLELESS_CALLER,
    **kwargs: Any,
) -> GitPullRequestPage:
    return await list_pull_requests(
        db, ticket_id=_sntl(ticket), caller=caller, **kwargs
    )


async def _ids(
    db: AsyncSession,
    ticket: Ticket,
    caller: TicketCaller = ROLELESS_CALLER,
    **kwargs: Any,
) -> list[uuid.UUID]:
    page = await _list(db, ticket, caller, **kwargs)
    return [item.id for item in page.items]


def _ranked_ids(count: int) -> list[uuid.UUID]:
    """`count` fresh row IDs in ascending order, so a test can assign them
    in an order that differs from the creation order. Fresh rather than
    fixed: an uncommitted fixed primary key would block, or deadlock, a
    parallel worker inserting the same value."""
    return sorted(uuid.uuid7() for _ in range(count))


@dataclass(frozen=True, slots=True)
class _Evidence:
    """Builds Git tracks and their pull request rows from the shared model
    factories."""

    package_factory: _Factory
    track_factory: _Factory
    pull_request_factory: _Factory

    async def package(self, ticket: Ticket, **overrides: Any) -> TicketPackage:
        overrides.setdefault("package_name", _PACKAGE)
        package: TicketPackage = await self.package_factory(
            ticket_id=ticket.id, **overrides
        )
        return package

    async def track(
        self,
        ticket: Ticket,
        *,
        package: TicketPackage | None = None,
        reference: str = _CODESTREAM,
        **overrides: Any,
    ) -> TicketPackageTrack:
        """A Git track of `reference` under `package`, or under a fresh
        package of `ticket` named `example-pkg`."""
        if package is None:
            package = await self.package(ticket)
        track: TicketPackageTrack = await self.track_factory(
            ticket_package_id=package.id,
            workflow_type=WorkflowType.GIT.value,
            reference=reference,
            **overrides,
        )
        return track

    async def pull_request(
        self, track: TicketPackageTrack, **overrides: Any
    ) -> GitTrackPullRequest:
        for name in ("pull_request_type", "state"):
            value = overrides.get(name)
            if isinstance(value, (GitPullRequestType, GitPullRequestState)):
                overrides[name] = value.value
        row: GitTrackPullRequest = await self.pull_request_factory(
            ticket_package_track_id=track.id, **overrides
        )
        return row


@pytest.fixture
def evidence(
    ticket_package_factory: _Factory,
    ticket_package_track_factory: _Factory,
    git_track_pull_request_factory: _Factory,
) -> _Evidence:
    return _Evidence(
        package_factory=ticket_package_factory,
        track_factory=ticket_package_track_factory,
        pull_request_factory=git_track_pull_request_factory,
    )


# ---------------------------------------------------------------------------
# Input guards
# ---------------------------------------------------------------------------


def _session_without_queries() -> AsyncMock:
    """A session whose every statement fails, so a guard that ran a query
    would not raise the expected exception."""
    db = AsyncMock(spec=AsyncSession)
    db.execute.side_effect = AssertionError("a statement was executed")
    return db


@pytest.mark.unit
class TestInputGuards:
    @pytest.mark.parametrize(
        ("page", "per_page"),
        [(0, 20), (-1, 20), (1, 0), (1, -1), (1, 101)],
        ids=["page-0", "page-negative", "per-page-0", "per-page-negative", "101"],
    )
    async def test_out_of_range_pagination_raises_before_query(
        self, page: int, per_page: int
    ) -> None:
        db = _session_without_queries()

        with pytest.raises(ValueError, match="page"):
            await list_pull_requests(
                db,
                ticket_id="SNTL-1",
                caller=ROLELESS_CALLER,
                page=page,
                per_page=per_page,
            )

        db.execute.assert_not_awaited()

    def test_maximum_per_page_is_100(self) -> None:
        """docs/api-spec.md, Pagination."""
        assert MAX_PER_PAGE == 100

    @pytest.mark.parametrize(
        "locator",
        [
            "SNTL-0",
            "sntl-1",
            "SNTL-01",
            " SNTL-1",
            "SNTL-1 ",
            "SNTL-+1",
            "SNTL-2147483648",
            # Fixed rather than random: pytest-xdist workers must collect
            # identical test ids.
            "8d0a6f1e-3c2b-4f5a-9e7d-1b2c3d4e5f60",
            "",
        ],
    )
    async def test_malformed_locator_raises_before_query(self, locator: str) -> None:
        db = _session_without_queries()

        with pytest.raises(TicketNotFoundError):
            await list_pull_requests(db, ticket_id=locator, caller=ROLELESS_CALLER)

        db.execute.assert_not_awaited()

    async def test_malformed_locator_with_an_invalid_filter_is_not_found(
        self,
    ) -> None:
        """Ticket resolution precedes the invalid-filter empty page."""
        db = _session_without_queries()

        with pytest.raises(TicketNotFoundError):
            await list_pull_requests(
                db,
                ticket_id="not-a-ticket",
                caller=ROLELESS_CALLER,
                state=None,
                state_was_supplied=True,
                pull_request_type=None,
                pull_request_type_was_supplied=True,
            )

        db.execute.assert_not_awaited()

    async def test_database_error_propagates(self) -> None:
        db = AsyncMock(spec=AsyncSession)
        failure = OperationalError("SELECT 1", {}, Exception("connection lost"))
        db.execute.side_effect = failure

        with pytest.raises(OperationalError) as excinfo:
            await list_pull_requests(db, ticket_id="SNTL-1", caller=ROLELESS_CALLER)

        assert excinfo.value is failure


@pytest.mark.integration
class TestInputBoundaries:
    async def test_maximum_page_is_accepted(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        await evidence.pull_request(await evidence.track(ticket))

        result = await _list(db_session, ticket, page=_INT_MAX, per_page=MAX_PER_PAGE)

        assert result.items == ()
        assert (result.total, result.page, result.per_page) == (1, _INT_MAX, 100)

    @pytest.mark.parametrize("per_page", [1, 100])
    async def test_per_page_bounds_are_accepted(
        self,
        per_page: int,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        for _ in range(2):
            await evidence.pull_request(track)

        result = await _list(db_session, ticket, per_page=per_page)

        assert len(result.items) == min(per_page, 2)
        assert (result.total, result.page, result.per_page) == (2, 1, per_page)


# ---------------------------------------------------------------------------
# Projection
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestItemShape:
    def test_item_exposes_exactly_the_documented_fields(self) -> None:
        """Testing Requirement 17: no author, reviewer, title, body, branch,
        commit, changelog text, or local row timestamp (List Pull
        Requests; Security and Privacy)."""
        assert {field.name for field in dataclasses.fields(GitPullRequestItem)} == {
            "id",
            "pull_request_type",
            "package_name",
            "codestream_name",
            "repository",
            "number",
            "state",
            "url",
            "upstream_created_at",
            "upstream_closed_at",
        }

    def test_page_exposes_items_and_pagination_metadata(self) -> None:
        assert {field.name for field in dataclasses.fields(GitPullRequestPage)} == {
            "items",
            "total",
            "page",
            "per_page",
        }

    @pytest.mark.parametrize(
        ("repository", "number", "url"),
        [
            ("pool/example-pkg", 12, "https://src.suse.de/pool/example-pkg/pulls/12"),
            ("products/EXAMPLE", 7, "https://src.suse.de/products/EXAMPLE/pulls/7"),
        ],
    )
    def test_url_is_the_fixed_src_suse_de_link(
        self, repository: str, number: int, url: str
    ) -> None:
        """List Pull Requests: `https://src.suse.de/{repository}/pulls/{number}`."""
        assert pull_request_url(repository, number) == url


@pytest.mark.integration
class TestProjection:
    async def test_open_package_pull_request(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        """The List Pull Requests example item. The upstream time is stored
        with a +02:00 offset and returned as the same UTC instant; an open
        pull request has no `upstream_closed_at`."""
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket, package_name="example-package")
        track = await evidence.track(ticket, package=package, reference="SUSE:SLFO:1.2")
        row = await evidence.pull_request(
            track,
            pull_request_type=_PACKAGE_PR,
            repository="pool/example-package",
            number=12,
            state=_OPEN,
            upstream_created_at=datetime(2026, 12, 10, 11, 15, tzinfo=_CEST),
        )

        result = await _list(db_session, ticket)

        assert (result.total, result.page, result.per_page) == (1, 1, 20)
        assert result.items == (
            GitPullRequestItem(
                id=row.id,
                pull_request_type=GitPullRequestType.PACKAGE,
                package_name="example-package",
                codestream_name="SUSE:SLFO:1.2",
                repository="pool/example-package",
                number=12,
                state=GitPullRequestState.OPEN,
                url="https://src.suse.de/pool/example-package/pulls/12",
                upstream_created_at=datetime(2026, 12, 10, 9, 15, tzinfo=UTC),
                upstream_closed_at=None,
            ),
        )
        (item,) = result.items
        assert item.pull_request_type == "package"
        assert item.state == "open"
        assert item.upstream_created_at.utcoffset() == timedelta(0)

    @pytest.mark.parametrize("state", [_MERGED, _CLOSED])
    async def test_finished_codestream_pull_request(
        self,
        state: GitPullRequestState,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        row = await evidence.pull_request(
            track,
            pull_request_type=_CODESTREAM_PR,
            repository="products/EXAMPLE",
            number=27,
            state=state,
            upstream_created_at=datetime(2026, 12, 11, 8, 0, tzinfo=UTC),
            upstream_closed_at=datetime(2026, 12, 11, 10, 30, tzinfo=_CEST),
        )

        (item,) = (await _list(db_session, ticket)).items

        assert item == GitPullRequestItem(
            id=row.id,
            pull_request_type=GitPullRequestType.CODESTREAM,
            package_name=_PACKAGE,
            codestream_name=_CODESTREAM,
            repository="products/EXAMPLE",
            number=27,
            state=state,
            url="https://src.suse.de/products/EXAMPLE/pulls/27",
            upstream_created_at=datetime(2026, 12, 11, 8, 0, tzinfo=UTC),
            upstream_closed_at=datetime(2026, 12, 11, 8, 30, tzinfo=UTC),
        )
        assert item.state is state
        assert item.upstream_closed_at is not None
        assert item.upstream_closed_at.utcoffset() == timedelta(0)

    async def test_codestream_name_is_the_track_reference(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        """The pull request may target another codestream that serves the
        same Products; `codestream_name` is the reference of the track it
        counts for, not anything derived from the repository."""
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket, reference=_OTHER_CODESTREAM)
        await evidence.pull_request(track, repository="products/EXAMPLE-OTHER")

        (item,) = (await _list(db_session, ticket)).items

        assert item.codestream_name == _OTHER_CODESTREAM
        assert item.package_name == _PACKAGE


# ---------------------------------------------------------------------------
# Candidate set: one item per track, Ticket scope, and history scope
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestCandidateSet:
    @pytest.mark.parametrize("layout", ["one-package", "two-packages"])
    async def test_pull_request_of_two_tracks_appears_once_per_track(
        self,
        layout: str,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """Testing Requirement 16: a pull request of two tracks; one item
        per row, each with its own track reference."""
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket)
        first = await evidence.track(ticket, package=package, reference=_CODESTREAM)
        second = await evidence.track(
            ticket,
            package=(
                package
                if layout == "one-package"
                else await evidence.package(ticket, package_name="example-pkg-2")
            ),
            reference=_OTHER_CODESTREAM,
        )
        rows = [
            await evidence.pull_request(
                track, repository="pool/example-pkg", number=27, state=_MERGED
            )
            for track in (first, second)
        ]

        result = await _list(db_session, ticket)

        assert result.total == 2
        assert {item.id for item in result.items} == {row.id for row in rows}
        assert {(item.repository, item.number) for item in result.items} == {
            ("pool/example-pkg", 27)
        }
        assert sorted(item.codestream_name for item in result.items) == [
            _CODESTREAM,
            _OTHER_CODESTREAM,
        ]

    async def test_pull_request_shared_by_two_tickets_appears_in_each(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        tickets: list[Ticket] = [await ticket_factory() for _ in range(2)]
        rows = {
            ticket.id: await evidence.pull_request(
                await evidence.track(ticket), repository="pool/example-pkg", number=5
            )
            for ticket in tickets
        }

        for ticket in tickets:
            assert await _ids(db_session, ticket) == [rows[ticket.id].id]

    async def test_rows_of_other_tickets_are_never_returned(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        other: Ticket = await ticket_factory()
        own = await evidence.pull_request(await evidence.track(ticket))
        other_track = await evidence.track(other)
        for _ in range(2):
            await evidence.pull_request(other_track)

        result = await _list(db_session, ticket)

        assert [item.id for item in result.items] == [own.id]
        assert result.total == 1

    async def test_visible_ticket_without_pull_requests_returns_an_empty_page(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        ticket_package_track_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """A Git track without rows and an IBS track; another Ticket's row
        is not listed."""
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket)
        await evidence.track(ticket, package=package)
        await ticket_package_track_factory(
            ticket_package_id=package.id, workflow_type=WorkflowType.IBS.value
        )
        await evidence.pull_request(await evidence.track(await ticket_factory()))

        result = await _list(db_session, ticket)

        assert (result.items, result.total) == ((), 0)
        assert (result.page, result.per_page) == (1, 20)


@pytest.mark.integration
class TestHistoryScope:
    """Items are returned whatever the status of the Ticket and the
    affectedness, exclusion, or actionability of the track (List Pull
    Requests)."""

    @pytest.mark.parametrize("excluded", ["package", "track", "both"])
    async def test_rows_under_an_excluded_record_are_returned(
        self,
        excluded: str,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket)
        track = await evidence.track(ticket, package=package)
        row = await evidence.pull_request(track)
        now = datetime.now(UTC)
        if excluded in ("package", "both"):
            package.deleted_at = now
        if excluded in ("track", "both"):
            track.deleted_at = now
        await db_session.flush()

        result = await _list(db_session, ticket)

        assert [item.id for item in result.items] == [row.id]
        assert result.total == 1

    @pytest.mark.parametrize("status", list(TicketStatus))
    async def test_every_ticket_status_is_returned(
        self,
        status: TicketStatus,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        # The factory links a Duplicated Ticket to a fresh target Ticket.
        ticket: Ticket = await ticket_factory(status=status.value)
        row = await evidence.pull_request(await evidence.track(ticket))

        assert ticket.status == status.value
        assert await _ids(db_session, ticket) == [row.id]

    @pytest.mark.parametrize(
        ("status", "delivery_status"),
        [
            (PackageStatus.ANALYSIS, DeliveryStatus.PENDING),
            (PackageStatus.AFFECTED, DeliveryStatus.IN_PROGRESS),
            (PackageStatus.NOT_AFFECTED, DeliveryStatus.PENDING),
            (PackageStatus.WONT_FIX, DeliveryStatus.PENDING),
            (PackageStatus.FIXED, DeliveryStatus.RELEASED),
        ],
        ids=["analysis", "affected", "not-affected", "wont-fix", "fixed-released"],
    )
    async def test_track_affectedness_and_delivery_are_ignored(
        self,
        status: PackageStatus,
        delivery_status: DeliveryStatus,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(
            ticket, status=status.value, delivery_status=delivery_status.value
        )
        row = await evidence.pull_request(track, state=_MERGED)

        assert await _ids(db_session, ticket) == [row.id]


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestFilters:
    async def test_package_name_is_exact_and_case_sensitive(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        match = await evidence.pull_request(
            await evidence.track(
                ticket, package=await evidence.package(ticket, package_name=_PACKAGE)
            )
        )
        await evidence.pull_request(
            await evidence.track(
                ticket,
                package=await evidence.package(ticket, package_name="example-pkg-two"),
            )
        )

        assert await _ids(db_session, ticket, package_name=_PACKAGE) == [match.id]
        for near_miss in ("Example-Pkg", "example", "example-pkg ", "example-pk%"):
            result = await _list(db_session, ticket, package_name=near_miss)
            assert (result.items, result.total) == ((), 0), near_miss

    async def test_codestream_name_is_exact_and_case_sensitive(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket)
        match = await evidence.pull_request(
            await evidence.track(ticket, package=package, reference=_CODESTREAM)
        )
        await evidence.pull_request(
            await evidence.track(ticket, package=package, reference=_OTHER_CODESTREAM)
        )

        assert await _ids(db_session, ticket, codestream_name=_CODESTREAM) == [match.id]
        for near_miss in ("example:main:1.0", "EXAMPLE:Main", "EXAMPLE:Main:1.0 "):
            result = await _list(db_session, ticket, codestream_name=near_miss)
            assert (result.items, result.total) == ((), 0), near_miss

    @pytest.mark.parametrize("pull_request_type", list(GitPullRequestType))
    async def test_pull_request_type_filter_returns_only_that_type(
        self,
        pull_request_type: GitPullRequestType,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        by_type = {
            each: await evidence.pull_request(track, pull_request_type=each)
            for each in GitPullRequestType
        }

        result = await _list(db_session, ticket, pull_request_type=pull_request_type)

        assert [item.id for item in result.items] == [by_type[pull_request_type].id]
        assert result.total == 1
        assert result.items[0].pull_request_type is pull_request_type

    @pytest.mark.parametrize("state", list(GitPullRequestState))
    async def test_state_filter_returns_only_that_state(
        self,
        state: GitPullRequestState,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        by_state = {
            each: await evidence.pull_request(track, state=each)
            for each in GitPullRequestState
        }

        result = await _list(db_session, ticket, state=state)

        assert [item.id for item in result.items] == [by_state[state].id]
        assert result.total == 1
        assert result.items[0].state is state

    @pytest.mark.parametrize(
        "invalid",
        [
            {"pull_request_type": None, "pull_request_type_was_supplied": True},
            {"state": None, "state_was_supplied": True},
            {
                "pull_request_type": None,
                "pull_request_type_was_supplied": True,
                "state": None,
                "state_was_supplied": True,
            },
            {
                "pull_request_type": None,
                "pull_request_type_was_supplied": True,
                "state": _OPEN,
                "state_was_supplied": True,
            },
            {
                "pull_request_type": _PACKAGE_PR,
                "pull_request_type_was_supplied": True,
                "state": None,
                "state_was_supplied": True,
            },
        ],
        ids=["type", "state", "both", "type-with-valid-state", "state-with-valid-type"],
    )
    async def test_invalid_enum_value_returns_an_empty_page(
        self,
        invalid: dict[str, Any],
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """docs/api-spec.md, Enum Filter Validation: an all-invalid filter
        set is an empty result, never an error; a row of every type and
        state exists."""
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        for pull_request_type in GitPullRequestType:
            for state in GitPullRequestState:
                await evidence.pull_request(
                    track, pull_request_type=pull_request_type, state=state
                )

        result = await _list(db_session, ticket, **invalid)

        assert (result.items, result.total) == ((), 0)
        assert (result.page, result.per_page) == (1, 20)

    async def test_valid_value_with_was_supplied_filters_normally(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        match = await evidence.pull_request(
            track, pull_request_type=_CODESTREAM_PR, state=_MERGED
        )
        await evidence.pull_request(track, pull_request_type=_PACKAGE_PR, state=_MERGED)

        assert await _ids(
            db_session,
            ticket,
            pull_request_type=_CODESTREAM_PR,
            pull_request_type_was_supplied=True,
            state=_MERGED,
            state_was_supplied=True,
        ) == [match.id]

    @pytest.mark.parametrize("filter_name", ["pull_request_type", "state"])
    async def test_invalid_enum_value_on_an_inaccessible_ticket_is_not_found(
        self,
        filter_name: str,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        await evidence.pull_request(await evidence.track(ticket))

        with pytest.raises(TicketNotFoundError):
            await _list(
                db_session,
                ticket,
                ROLELESS_CALLER,
                **{filter_name: None, f"{filter_name}_was_supplied": True},
            )

    async def test_invalid_enum_value_on_a_missing_ticket_is_not_found(
        self, db_session: AsyncSession
    ) -> None:
        with pytest.raises(TicketNotFoundError):
            await list_pull_requests(
                db_session,
                ticket_id=f"SNTL-{_INT_MAX}",
                caller=ROLELESS_CALLER,
                state=None,
                state_was_supplied=True,
            )

    async def test_filters_combine_with_and(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        """One row matches all four filters; each other row differs in
        exactly one filtered field."""
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket, package_name=_PACKAGE)
        other_package = await evidence.package(ticket, package_name="example-pkg-two")
        track = await evidence.track(ticket, package=package, reference=_CODESTREAM)
        other_reference = await evidence.track(
            ticket, package=package, reference=_OTHER_CODESTREAM
        )
        other_name = await evidence.track(
            ticket, package=other_package, reference=_CODESTREAM
        )
        wanted: dict[str, Any] = {"pull_request_type": _CODESTREAM_PR, "state": _MERGED}
        target = await evidence.pull_request(track, **wanted)
        await evidence.pull_request(other_reference, **wanted)
        await evidence.pull_request(other_name, **wanted)
        await evidence.pull_request(track, pull_request_type=_PACKAGE_PR, state=_MERGED)
        await evidence.pull_request(
            track, pull_request_type=_CODESTREAM_PR, state=_CLOSED
        )

        result = await _list(
            db_session,
            ticket,
            package_name=_PACKAGE,
            codestream_name=_CODESTREAM,
            pull_request_type=_CODESTREAM_PR,
            state=_MERGED,
        )

        assert [item.id for item in result.items] == [target.id]
        assert result.total == 1
        assert (await _list(db_session, ticket)).total == 5
        pairs: list[tuple[dict[str, Any], int]] = [
            ({"package_name": _PACKAGE, "codestream_name": _CODESTREAM}, 3),
            ({"package_name": _PACKAGE, "state": _MERGED}, 3),
            ({"codestream_name": _CODESTREAM, "pull_request_type": _CODESTREAM_PR}, 3),
            ({"pull_request_type": _CODESTREAM_PR, "state": _MERGED}, 3),
        ]
        for filters, total in pairs:
            assert (await _list(db_session, ticket, **filters)).total == total, filters


# ---------------------------------------------------------------------------
# Sorting and pagination
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestSortingAndPagination:
    async def _timeline(
        self, ticket: Ticket, evidence: _Evidence
    ) -> dict[str, uuid.UUID]:
        """Four rows whose IDs, creation times, and closing times are in
        three different orders; `a` and `d` are open (no closing time).

        | row | id | upstream_created_at | upstream_closed_at |
        |-----|----|---------------------|--------------------|
        | a   | 3  | T0 + 1h             | NULL               |
        | b   | 1  | T0 + 3h             | T0 + 9h            |
        | c   | 4  | T0 + 2h             | T0 + 5h            |
        | d   | 2  | T0 + 4h             | NULL               |
        """
        track = await evidence.track(ticket)
        ranked = _ranked_ids(4)
        layout: dict[str, tuple[int, int, int | None]] = {
            "a": (3, 1, None),
            "b": (1, 3, 9),
            "c": (4, 2, 5),
            "d": (2, 4, None),
        }
        rows: dict[str, uuid.UUID] = {}
        for name, (rank, created, closed) in layout.items():
            row = await evidence.pull_request(
                track,
                id=ranked[rank - 1],
                state=_OPEN if closed is None else _MERGED,
                upstream_created_at=_T0 + timedelta(hours=created),
                upstream_closed_at=(
                    None if closed is None else _T0 + timedelta(hours=closed)
                ),
            )
            rows[name] = row.id
        return rows

    async def test_default_is_upstream_created_at_descending(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        rows = await self._timeline(ticket, evidence)

        assert await _ids(db_session, ticket) == [rows[n] for n in "dbca"]

    @pytest.mark.parametrize(
        ("sort_by", "sort_order", "expected"),
        [
            (GitPullRequestSortField.UPSTREAM_CREATED_AT, SortOrder.ASC, "acbd"),
            (GitPullRequestSortField.UPSTREAM_CREATED_AT, SortOrder.DESC, "dbca"),
            # NULL last in both directions; the open rows `a` (id 3) and `d`
            # (id 2) then follow the id in the requested direction.
            (GitPullRequestSortField.UPSTREAM_CLOSED_AT, SortOrder.ASC, "cbda"),
            (GitPullRequestSortField.UPSTREAM_CLOSED_AT, SortOrder.DESC, "bcad"),
        ],
        ids=["created-asc", "created-desc", "closed-asc", "closed-desc"],
    )
    async def test_selected_field_and_direction(
        self,
        sort_by: GitPullRequestSortField,
        sort_order: SortOrder,
        expected: str,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        rows = await self._timeline(ticket, evidence)

        ids = await _ids(db_session, ticket, sort_by=sort_by, sort_order=sort_order)

        assert ids == [rows[name] for name in expected]

    @pytest.mark.parametrize("sort_order", list(SortOrder))
    async def test_null_closing_time_is_last_across_pages(
        self,
        sort_order: SortOrder,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        rows = await self._timeline(ticket, evidence)
        expected = "cbda" if sort_order is SortOrder.ASC else "bcad"

        pages = [
            await _list(
                db_session,
                ticket,
                sort_by=GitPullRequestSortField.UPSTREAM_CLOSED_AT,
                sort_order=sort_order,
                page=page,
                per_page=1,
            )
            for page in range(1, 6)
        ]

        assert [len(page.items) for page in pages] == [1, 1, 1, 1, 0]
        assert {page.total for page in pages} == {4}
        assert [item.id for page in pages for item in page.items] == [
            rows[name] for name in expected
        ]
        assert [
            item.upstream_closed_at is None for page in pages[:4] for item in page.items
        ] == [
            False,
            False,
            True,
            True,
        ]

    @pytest.mark.parametrize("sort_by", list(GitPullRequestSortField))
    @pytest.mark.parametrize("sort_order", list(SortOrder))
    async def test_equal_times_are_ordered_by_id_across_pages(
        self,
        sort_by: GitPullRequestSortField,
        sort_order: SortOrder,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """Rows share both upstream times; they are created with IDs, and
        numbers, in an order that differs from the ID order, so only the
        `id` tie-breaker in the requested direction yields `expected`."""
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        created = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
        ranked = _ranked_ids(4)
        ids_in_creation_order = [ranked[rank - 1] for rank in (3, 1, 4, 2)]
        for number, row_id in zip((1, 2, 3, 4), ids_in_creation_order, strict=True):
            await evidence.pull_request(
                track,
                id=row_id,
                number=number,
                state=_MERGED,
                upstream_created_at=created,
                upstream_closed_at=created + timedelta(hours=1),
            )
        expected = sorted(ids_in_creation_order, reverse=sort_order is SortOrder.DESC)

        pages = [
            await _list(
                db_session,
                ticket,
                sort_by=sort_by,
                sort_order=sort_order,
                page=page,
                per_page=1,
            )
            for page in range(1, 6)
        ]

        assert [len(page.items) for page in pages] == [1, 1, 1, 1, 0]
        assert {page.total for page in pages} == {4}
        assert [item.id for page in pages for item in page.items] == expected

    @pytest.mark.parametrize("sort_order", list(SortOrder))
    async def test_open_rows_tie_on_null_by_id(
        self,
        sort_order: SortOrder,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """Every row is open: the NULL closing times tie, so the `id`
        tie-breaker in the requested direction orders them."""
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        ranked = _ranked_ids(3)
        ids = [ranked[rank - 1] for rank in (2, 3, 1)]
        for offset, row_id in enumerate(ids):
            await evidence.pull_request(
                track,
                id=row_id,
                state=_OPEN,
                upstream_created_at=_T0 + timedelta(hours=offset),
            )

        result = await _ids(
            db_session,
            ticket,
            sort_by=GitPullRequestSortField.UPSTREAM_CLOSED_AT,
            sort_order=sort_order,
        )

        assert result == sorted(ids, reverse=sort_order is SortOrder.DESC)

    async def test_page_beyond_the_last_is_empty_with_the_total(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        for _ in range(3):
            await evidence.pull_request(track)

        result = await _list(db_session, ticket, page=3, per_page=2)

        assert result.items == ()
        assert (result.total, result.page, result.per_page) == (3, 3, 2)

    async def test_total_counts_the_filtered_set_not_the_page(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        for state in (_MERGED, _MERGED, _MERGED, _OPEN, _CLOSED):
            await evidence.pull_request(track, state=state)

        whole = await _list(db_session, ticket, page=2, per_page=2)
        filtered = await _list(db_session, ticket, state=_MERGED, page=1, per_page=2)

        assert (len(whole.items), whole.total) == (2, 5)
        assert (whole.page, whole.per_page) == (2, 2)
        assert (len(filtered.items), filtered.total) == (2, 3)
        assert (filtered.page, filtered.per_page) == (1, 2)

    async def test_pages_partition_the_candidate_set(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        """Stable pagination: consecutive pages neither repeat nor miss a
        row, including the rows of a pull request of two tracks."""
        ticket: Ticket = await ticket_factory()
        package = await evidence.package(ticket)
        tracks = [
            await evidence.track(ticket, package=package, reference=reference)
            for reference in (_CODESTREAM, _OTHER_CODESTREAM)
        ]
        expected = {
            (
                await evidence.pull_request(
                    track,
                    repository="pool/example-pkg",
                    number=number,
                    upstream_created_at=_T0 + timedelta(minutes=number % 3),
                )
            ).id
            for track in tracks
            for number in range(1, 6)
        }

        pages = [
            await _list(db_session, ticket, page=page, per_page=3)
            for page in range(1, 5)
        ]

        seen = [item.id for page in pages for item in page.items]
        assert [len(page.items) for page in pages] == [3, 3, 3, 1]
        assert {page.total for page in pages} == {10}
        assert len(seen) == len(set(seen)) == 10
        assert set(seen) == expected


# ---------------------------------------------------------------------------
# Accessibility
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestAccessibility:
    async def test_non_confidential_ticket_is_visible(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        row = await evidence.pull_request(await evidence.track(ticket))
        caller = _restricted(await user_factory())

        assert await _ids(db_session, ticket, caller) == [row.id]

    @pytest.mark.parametrize(
        ("branch", "visible"),
        [
            ("non_entitled", False),
            ("scope_all", True),
            ("grant", True),
            ("maintainer", True),
        ],
        ids=["non-entitled", "scope-all", "grant", "maintainer"],
    )
    async def test_confidential_ticket_visibility_branches(
        self,
        branch: str,
        visible: bool,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_access_grant_factory: _Factory,
        ticket_package_maintainer_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        user: User = await user_factory()
        package = await evidence.package(ticket)
        row = await evidence.pull_request(await evidence.track(ticket, package=package))
        caller = _restricted(user)
        if branch == "scope_all":
            caller = TicketCaller.authenticated(user.id, Scope.ALL)
        elif branch == "grant":
            await ticket_access_grant_factory(ticket_id=ticket.id, user_id=user.id)
        elif branch == "maintainer":
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=user.id
            )

        if visible:
            result = await _list(db_session, ticket, caller)
            assert [item.id for item in result.items] == [row.id]
            assert result.total == 1
        else:
            with pytest.raises(TicketNotFoundError):
                await _list(db_session, ticket, caller)

    async def test_grant_on_another_ticket_does_not_reveal(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_access_grant_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        granted: Ticket = await ticket_factory(is_confidential=True)
        hidden: Ticket = await ticket_factory(is_confidential=True)
        user: User = await user_factory()
        await ticket_access_grant_factory(ticket_id=granted.id, user_id=user.id)
        row = await evidence.pull_request(await evidence.track(granted))
        await evidence.pull_request(await evidence.track(hidden))

        assert await _ids(db_session, granted, _restricted(user)) == [row.id]
        with pytest.raises(TicketNotFoundError):
            await _list(db_session, hidden, _restricted(user))

    async def test_excluded_maintained_package_denies_and_restore_reveals(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_package_maintainer_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        user: User = await user_factory()
        package = await evidence.package(ticket)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=user.id
        )
        row = await evidence.pull_request(await evidence.track(ticket, package=package))
        package.deleted_at = datetime.now(UTC)
        await db_session.flush()

        with pytest.raises(TicketNotFoundError):
            await _list(db_session, ticket, _restricted(user))

        package.deleted_at = None
        await db_session.flush()

        assert await _ids(db_session, ticket, _restricted(user)) == [row.id]

    async def test_track_and_product_exclusion_keep_maintainer_visibility(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_package_maintainer_factory: _Factory,
        ticket_package_product_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        user: User = await user_factory()
        package = await evidence.package(ticket)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=user.id
        )
        excluded_track = await evidence.track(
            ticket, package=package, deleted_at=datetime.now(UTC)
        )
        product_track = await evidence.track(
            ticket, package=package, reference=_OTHER_CODESTREAM
        )
        await ticket_package_product_factory(
            ticket_package_track_id=product_track.id, deleted_at=datetime.now(UTC)
        )
        rows = {
            (await evidence.pull_request(excluded_track)).id,
            (await evidence.pull_request(product_track)).id,
        }

        result = await _list(db_session, ticket, _restricted(user))

        assert {item.id for item in result.items} == rows
        assert result.total == 2

    async def test_access_is_lost_only_after_the_last_maintained_package(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_package_maintainer_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        user: User = await user_factory()
        packages = [
            await evidence.package(ticket, package_name=f"example-pkg-{n}")
            for n in (1, 2)
        ]
        for package in packages:
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=user.id
            )
        row = await evidence.pull_request(
            await evidence.track(ticket, package=packages[0])
        )

        packages[0].deleted_at = datetime.now(UTC)
        await db_session.flush()
        assert await _ids(db_session, ticket, _restricted(user)) == [row.id]

        packages[1].deleted_at = datetime.now(UTC)
        await db_session.flush()
        with pytest.raises(TicketNotFoundError):
            await _list(db_session, ticket, _restricted(user))

    @pytest.mark.parametrize("status", [TicketStatus.RESOLVED, TicketStatus.IGNORED])
    async def test_ticket_status_does_not_change_visibility(
        self,
        status: TicketStatus,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_package_maintainer_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True, status=status.value)
        user: User = await user_factory()
        package = await evidence.package(ticket)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=user.id
        )
        row = await evidence.pull_request(await evidence.track(ticket, package=package))

        assert await _ids(db_session, ticket, _restricted(user)) == [row.id]
        with pytest.raises(TicketNotFoundError):
            await _list(db_session, ticket, _restricted(await user_factory()))

    @pytest.mark.parametrize("locator_kind", ["missing", "uuid"])
    async def test_missing_ticket_and_uuid_locator_are_not_found(
        self,
        locator_kind: str,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        await evidence.pull_request(await evidence.track(ticket))
        locator = f"SNTL-{_INT_MAX}" if locator_kind == "missing" else str(ticket.id)

        with pytest.raises(TicketNotFoundError):
            await list_pull_requests(
                db_session, ticket_id=locator, caller=ROLELESS_CALLER
            )

    @pytest.mark.parametrize(
        "filters",
        [
            {},
            {"state": None, "state_was_supplied": True},
            {"pull_request_type": None, "pull_request_type_was_supplied": True},
            {"state": _CLOSED},
            {"pull_request_type": _CODESTREAM_PR},
            {"package_name": "no-such-package"},
            {"codestream_name": "EXAMPLE:No:Such"},
            {"sort_by": GitPullRequestSortField.UPSTREAM_CLOSED_AT},
            {"page": 99},
        ],
        ids=[
            "no-filter",
            "invalid-state",
            "invalid-type",
            "state",
            "type",
            "package",
            "codestream",
            "sort-by-closed",
            "beyond-last-page",
        ],
    )
    async def test_inaccessible_ticket_is_not_found_before_any_filter(
        self,
        filters: dict[str, Any],
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """Never an empty page: the parent accessibility decision precedes
        every filter, sort, and page outcome."""
        ticket: Ticket = await ticket_factory(is_confidential=True)
        await evidence.pull_request(await evidence.track(ticket))
        caller = _restricted(await user_factory())

        with pytest.raises(TicketNotFoundError):
            await _list(db_session, ticket, caller, **filters)

    async def test_totals_exclude_rows_of_inaccessible_tickets(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """Testing Requirement 16: totals without inaccessible rows. The
        same pull requests also have rows on the tracks of a confidential
        Ticket the caller cannot see; they never inflate the total or move
        visible rows between pages."""
        public: Ticket = await ticket_factory()
        hidden: Ticket = await ticket_factory(is_confidential=True)
        public_tracks = [
            await evidence.track(
                public,
                package=await evidence.package(public, package_name=f"example-pkg-{n}"),
            )
            for n in (1, 2)
        ]
        hidden_tracks = [
            await evidence.track(
                hidden,
                package=await evidence.package(hidden, package_name=f"example-pkg-{n}"),
            )
            for n in (1, 2)
        ]
        visible: set[uuid.UUID] = set()
        for number, (own, foreign) in enumerate(
            zip(public_tracks, hidden_tracks, strict=True), start=1
        ):
            visible.add(
                (
                    await evidence.pull_request(
                        own, repository="pool/example-pkg", number=number
                    )
                ).id
            )
            await evidence.pull_request(
                foreign, repository="pool/example-pkg", number=number
            )
        for _ in range(3):
            await evidence.pull_request(hidden_tracks[0])
        caller = _restricted(await user_factory())

        result = await _list(db_session, public, caller)
        assert result.total == 2
        assert {item.id for item in result.items} == visible
        pages = [
            await _list(db_session, public, caller, page=page, per_page=1)
            for page in (1, 2, 3)
        ]
        assert [page.total for page in pages] == [2, 2, 2]
        assert [len(page.items) for page in pages] == [1, 1, 0]
        assert {item.id for page in pages for item in page.items} == visible


# ---------------------------------------------------------------------------
# No side effects
# ---------------------------------------------------------------------------

_LOCKING_CLAUSE = re.compile(
    r"\bFOR\s+(NO\s+KEY\s+)?(UPDATE|SHARE|KEY\s+SHARE)\b", re.I
)


class _StatementRecorder:
    """Records every SQL statement sent through the session's engine."""

    def __init__(self, db: AsyncSession) -> None:
        self._engine = db.get_bind().engine
        self.statements: list[str] = []

    def _record(self, *args: Any) -> None:
        self.statements.append(args[2])

    def __enter__(self) -> _StatementRecorder:
        event.listen(self._engine, "before_cursor_execute", self._record)
        return self

    def __exit__(self, *exc_info: object) -> None:
        event.remove(self._engine, "before_cursor_execute", self._record)


async def _audit_event_count(db: AsyncSession) -> int:
    return (
        await db.execute(select(func.count()).select_from(TicketAuditEvent))
    ).scalar_one()


@pytest.mark.integration
class TestNoSideEffects:
    @pytest.mark.parametrize("outcome", ["page", "not-found"])
    async def test_read_is_one_statement_without_a_lock(
        self,
        outcome: str,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        user_factory: _Factory,
        ticket_access_grant_factory: _Factory,
        evidence: _Evidence,
    ) -> None:
        """Parent accessibility, candidate set, total, and page come from
        one statement, hence one PostgreSQL snapshot (List Pull Requests:
        the same database view supplies the items and `meta.total`), with
        every filter supplied."""
        ticket: Ticket = await ticket_factory(is_confidential=True)
        user: User = await user_factory()
        if outcome == "page":
            await ticket_access_grant_factory(ticket_id=ticket.id, user_id=user.id)
        track = await evidence.track(ticket)
        for _ in range(3):
            await evidence.pull_request(track, state=_MERGED)

        with _StatementRecorder(db_session) as recorder:
            if outcome == "page":
                result = await _list(
                    db_session,
                    ticket,
                    _restricted(user),
                    package_name=_PACKAGE,
                    codestream_name=_CODESTREAM,
                    pull_request_type=_PACKAGE_PR,
                    state=_MERGED,
                    sort_by=GitPullRequestSortField.UPSTREAM_CLOSED_AT,
                    sort_order=SortOrder.ASC,
                    per_page=2,
                )
                assert (len(result.items), result.total) == (2, 3)
            else:
                with pytest.raises(TicketNotFoundError):
                    await _list(db_session, ticket, _restricted(user))

        assert len(recorder.statements) == 1
        (statement,) = recorder.statements
        assert statement.lstrip().upper().startswith(("SELECT", "WITH"))
        assert _LOCKING_CLAUSE.search(statement) is None

    async def test_read_leaves_the_session_clean_and_creates_no_event(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        ticket: Ticket = await ticket_factory()
        await evidence.pull_request(await evidence.track(ticket))
        events_before = await _audit_event_count(db_session)

        result = await _list(db_session, ticket)

        assert result.total == 1
        assert not db_session.new
        assert not db_session.dirty
        assert not db_session.deleted
        assert await _audit_event_count(db_session) == events_before

    async def test_read_does_not_flush_pending_caller_state(
        self, db_session: AsyncSession, ticket_factory: _Factory, evidence: _Evidence
    ) -> None:
        """A pending row added by the caller is neither flushed nor
        observed: autoflush is suspended for the read."""
        ticket: Ticket = await ticket_factory()
        track = await evidence.track(ticket)
        flushed = await evidence.pull_request(track)
        pending = GitTrackPullRequest(
            ticket_package_track_id=track.id,
            pull_request_type=GitPullRequestType.PACKAGE.value,
            repository="pool/example-pending",
            number=99,
            state=GitPullRequestState.OPEN.value,
            upstream_created_at=_T0,
        )
        db_session.add(pending)

        with _StatementRecorder(db_session) as recorder:
            result = await _list(db_session, ticket)

        assert pending in db_session.new
        assert len(recorder.statements) == 1
        assert [item.id for item in result.items] == [flushed.id]
        assert result.total == 1

    async def test_read_performs_no_outbound_call(
        self,
        db_session: AsyncSession,
        ticket_factory: _Factory,
        evidence: _Evidence,
        no_outbound: OutboundGuard,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        await evidence.pull_request(await evidence.track(ticket))

        result = await _list(db_session, ticket)

        assert result.total == 1
        assert no_outbound.attempts == []
