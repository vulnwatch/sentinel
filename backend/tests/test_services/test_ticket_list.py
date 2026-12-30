"""Tests for the Ticket list read (`ticket_service.list_tickets()`).

Owning specifications:

- docs/features/tickets/ticket-service.md (Ticket Query Operations >
  `list_tickets()`): one evaluation instant, one visible candidate set,
  search normalization, filters with supplied-versus-omitted state,
  one resolved severity and effective priority per Ticket, fan-out
  collapse, `package_names`, sorting with the `Ticket.id` tie-breaker,
  `total` before slicing, and one coherent PostgreSQL observation.
- docs/features/tickets/tickets.md (Ticket Identification > Search;
  Severity Resolution; Duplicate Handling; Response Schemas >
  TicketSummary; List Tickets, including the Duplicate and Embargo
  filters).
- docs/features/tickets/ticket-priority.md (Testing Requirement 9).
- docs/features/tickets/ticket-deadlines.md (Evaluation Instant,
  Ticket-Level Overdue Filter, Ticket Current Phase, Sorting, Current Due
  Date; Testing Requirements 7-9, 11, 13-16).
- docs/api-spec.md (Semantic Sort Fields, Nullable Sort Field Ordering,
  Deterministic Pagination Ordering, User Identifier Resolution).
- docs/features/platform/testing-strategy.md (Ticket Accessibility >
  list and count reads; Ticket identifier and read-contract coverage).

Expected values are transcribed from the specifications or from the
shared deadline matrix, never computed by the module under test. Every
test starts from an empty Ticket table (per-test transaction rollback),
so a list observes exactly the Tickets the test creates.
"""

from __future__ import annotations

import dataclasses
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import delete, event, func, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import (
    CurrentPhase,
    DeliveryStatus,
    ExploitationEvidenceKind,
    ExploitationLevel,
    MilestonePhase,
    MilestoneStatus,
    PackageStatus,
    ProductReleaseEvidence,
    Role,
    Scope,
    Severity,
    SortOrder,
    TicketIgnoreReason,
    TicketPriority,
    TicketSortField,
    TicketStatus,
    WorkflowType,
)
from app.core.identifiers import format_ticket_id
from app.models.cve import CVE
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.ticket_audit_event import TicketAuditEvent
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_maintainer import TicketPackageMaintainer
from app.models.ticket_package_product import TicketPackageProduct
from app.models.ticket_package_track import TicketPackageTrack
from app.models.user import User
from app.models.user_role import UserRole
from app.services import ticket_service
from app.services.ticket_deadlines import DueDates, TicketCurrentPhase
from app.services.ticket_priority import ExploitationEvidence
from app.services.ticket_service import (
    CVESummaryProjection,
    PriorityBasisProjection,
    TicketPage,
    TicketSummaryProjection,
    TicketUserProjection,
    get_ticket_detail,
    list_tickets,
    mark_as_duplicate,
    revert_duplicate,
)
from app.services.ticket_visibility import TicketCaller
from tests.support.callers import ROLELESS_CALLER
from tests.support.deadline_matrix import (
    AFTER_ALL_DUE,
    AFTER_TRIAGE_DUE,
    AT_TRIAGE_DUE,
    BEFORE_ANY_DUE,
    CREATED_AT,
    DEADLINE_CASES,
    TICKET_PHASE_CASES,
    DeadlineCase,
    O,
    ProductEvidence,
    RequestEvidence,
    TicketPhaseCase,
    TrackEvidence,
)
from tests.support.deadline_persistence import DeadlineWorld

Factory = Callable[..., Awaitable[Any]]

ALL_SCOPE = TicketCaller.authenticated(uuid.uuid4(), Scope.ALL)
UPDATED_AT = datetime(2026, 3, 10, 18, 5, tzinfo=UTC)
CRD = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
OVERRIDE_SET_AT = datetime(2026, 3, 10, 17, 40, tzinfo=UTC)
EXCLUDED_AT = datetime(2026, 3, 11, 9, 0, tzinfo=UTC)
LATER_PHASE_INDEX = {
    MilestonePhase.SUBMISSION: 1,
    MilestonePhase.UM: 2,
    MilestonePhase.QA: 3,
}


class Clock:
    """Controlled `ticket_service._utc_now()` recording every capture."""

    def __init__(self) -> None:
        self.instant = BEFORE_ANY_DUE
        self.calls: list[datetime] = []

    def now(self) -> datetime:
        self.calls.append(self.instant)
        return self.instant


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    controlled = Clock()
    monkeypatch.setattr(ticket_service, "_utc_now", controlled.now)
    return controlled


@pytest.fixture
def deadline_world(request: pytest.FixtureRequest) -> DeadlineWorld:
    return DeadlineWorld.from_request(request)


class _StatementRecorder:
    """Records every SQL statement executed through the session's engine."""

    def __init__(self, db: AsyncSession) -> None:
        self._engine = db.get_bind().engine
        self.statements: list[str] = []

    def _record(self, *args: Any) -> None:
        self.statements.append(args[2])

    def __enter__(self) -> _StatementRecorder:
        event.listen(self._engine, "before_cursor_execute", self._record)
        return self

    def __exit__(self, *exc: object) -> None:
        event.remove(self._engine, "before_cursor_execute", self._record)


async def _list(
    db: AsyncSession, caller: TicketCaller = ALL_SCOPE, **filters: Any
) -> TicketPage:
    return await list_tickets(db, caller=caller, **filters)


async def _ids(
    db: AsyncSession, caller: TicketCaller = ALL_SCOPE, **filters: Any
) -> list[str]:
    page = await _list(db, caller, per_page=100, **filters)
    assert page.total == len(page.items)
    return [item.ticket_id for item in page.items]


def _sntl(ticket: Ticket) -> str:
    return format_ticket_id(ticket.sequence_id)


def _set(tickets: Sequence[Ticket]) -> set[str]:
    return {_sntl(ticket) for ticket in tickets}


# ---------------------------------------------------------------------------
# Projection
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestSummaryProjection:
    async def test_cve_ticket_projects_every_summary_field(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
        cve_epss_score_factory: Factory,
        user_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        # An inactive bot assignee: `active` and `bot` differ, so neither
        # projected field can be filled from the other.
        assignee: User = await user_factory(
            username="fictional.analyst", full_name=None, active=False, bot=True
        )
        # The override setter differs from the assignee in every projected
        # field, so neither user reference can be filled from the other.
        setter: User = await user_factory(
            username="fictional.lead", full_name="Fictional Lead"
        )
        target: Ticket = await ticket_factory()
        cve: CVE = await cve_factory(
            cve_id="CVE-2099-40001",
            title="Fictional title",
            description="Fictional description",
            severity=Severity.MEDIUM.value,
        )
        # Medium with `likely` (an EPSS percentile at or above 0.95) is the
        # P3 cell, the persisted automatic priority below; the override P1
        # is the effective priority and leaves the basis unchanged.
        await cve_epss_score_factory(cve_id=cve.id, percentile=0.97)
        ticket: Ticket = await ticket_factory(
            cve_id=cve.id,
            assignee_id=assignee.id,
            duplicate_of_id=target.id,
            is_confidential=True,
            coordinated_release_at=CRD,
            priority_auto=TicketPriority.P3.value,
            priority_override=TicketPriority.P1.value,
            priority_override_by_id=setter.id,
            priority_override_at=OVERRIDE_SET_AT,
            created_at=CREATED_AT,
            updated_at=UPDATED_AT,
        )
        for name in ("openssl-3", "curl"):
            await ticket_package_factory(ticket_id=ticket.id, package_name=name)

        page = await _list(db_session, search=_sntl(ticket))

        assert page.total == 1
        assert page.items == (
            TicketSummaryProjection(
                ticket_id=_sntl(ticket),
                status=TicketStatus.DUPLICATED,
                ignore_reason=None,
                severity=Severity.MEDIUM,
                priority=TicketPriority.P1,
                priority_automatic=TicketPriority.P3,
                priority_override=TicketPriority.P1,
                priority_override_by=TicketUserProjection(
                    id=setter.id,
                    username="fictional.lead",
                    full_name="Fictional Lead",
                    active=True,
                    bot=False,
                    avatar_url=None,
                ),
                priority_override_at=OVERRIDE_SET_AT,
                priority_basis=PriorityBasisProjection(
                    severity=Severity.MEDIUM,
                    exploitation=ExploitationLevel.LIKELY,
                    evidence=(
                        ExploitationEvidence(
                            ExploitationEvidenceKind.EPSS_PERCENTILE, 0.97
                        ),
                    ),
                ),
                assignee=TicketUserProjection(
                    id=assignee.id,
                    username="fictional.analyst",
                    full_name=None,
                    active=False,
                    bot=True,
                    avatar_url=None,
                ),
                title=None,
                cve=CVESummaryProjection(
                    cve_id="CVE-2099-40001",
                    title="Fictional title",
                    cna=None,
                ),
                duplicate_of_ticket_id=_sntl(target),
                is_confidential=True,
                coordinated_release_at=CRD,
                due_dates=None,
                current_phase=TicketCurrentPhase(phase=None, milestone=None),
                package_names=("curl", "openssl-3"),
                created_at=CREATED_AT,
                updated_at=UPDATED_AT,
            ),
        )

    async def test_cve_less_ticket_uses_manual_severity_and_the_90_day_tier(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        ticket: Ticket = await ticket_factory(
            severity_manual=Severity.MEDIUM.value,
            priority_auto=TicketPriority.P3.value,
            created_at=CREATED_AT,
        )

        (item,) = (await _list(db_session)).items

        assert item.ticket_id == _sntl(ticket)
        assert item.severity is Severity.MEDIUM
        assert item.priority is TicketPriority.P3
        assert item.cve is None
        assert item.assignee is None
        assert item.duplicate_of_ticket_id is None
        assert item.package_names == ()
        # ticket-deadlines.md (Formula): 90-day tier offsets 9/54/63/90/90.
        assert item.due_dates == DueDates(
            triage=CREATED_AT + timedelta(days=9),
            submission=CREATED_AT + timedelta(days=54),
            um=CREATED_AT + timedelta(days=63),
            qa=CREATED_AT + timedelta(days=90),
            release=CREATED_AT + timedelta(days=90),
        )
        # A `New` Ticket without packages is in Ticket-level triage.
        assert item.current_phase == TicketCurrentPhase(
            phase=CurrentPhase.TRIAGE, milestone=MilestoneStatus.PENDING
        )

    @pytest.mark.parametrize(
        ("severity", "status"),
        [
            (Severity.NONE, TicketStatus.ANALYSIS),
            (Severity.HIGH, TicketStatus.IGNORED),
        ],
    )
    async def test_no_sla_yields_no_due_dates(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        severity: Severity,
        status: TicketStatus,
    ) -> None:
        await ticket_factory(severity_manual=severity.value, status=status.value)

        (item,) = (await _list(db_session)).items

        assert item.due_dates is None

    async def test_unresolved_severity_uses_the_30_day_tier(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        await ticket_factory(created_at=CREATED_AT)

        (item,) = (await _list(db_session)).items

        assert item.severity is None
        assert item.priority is None
        assert item.due_dates is not None
        assert item.due_dates.triage == CREATED_AT + timedelta(days=3)
        assert item.due_dates.release == CREATED_AT + timedelta(days=30)

    async def test_package_names_are_included_only_in_code_point_order(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_track_factory: Factory,
        ticket_package_product_factory: Factory,
        product_factory: Factory,
    ) -> None:
        """Excluded packages are absent; a package whose only Product is
        EOL stays listed; order is by Unicode code point, not collation."""
        ticket: Ticket = await ticket_factory()
        names = ["éclair", "curl", "Zlib", "openssl-3", "_private", "a"]
        for name in names:
            await ticket_package_factory(ticket_id=ticket.id, package_name=name)
        await ticket_package_factory(
            ticket_id=ticket.id, package_name="excluded", deleted_at=EXCLUDED_AT
        )
        eol_package = await ticket_package_factory(
            ticket_id=ticket.id, package_name="eol-only"
        )
        track = await ticket_package_track_factory(ticket_package_id=eol_package.id)
        eol = await product_factory(general_support_end_date=date(2020, 1, 1))
        await ticket_package_product_factory(
            ticket_package_track_id=track.id, product_id=eol.id
        )

        (item,) = (await _list(db_session)).items

        assert item.package_names == (
            "Zlib",
            "_private",
            "a",
            "curl",
            "eol-only",
            "openssl-3",
            "éclair",
        )


@pytest.mark.unit
class TestSummaryProjectionShape:
    def test_projection_exposes_no_internal_ticket_uuid(self) -> None:
        fields = set(TicketSummaryProjection.__dataclass_fields__)

        assert "ticket_id" in fields
        assert (
            not {"id", "identifier", "ticket_sequence_id", "duplicate_of_id"} & fields
        )


# ---------------------------------------------------------------------------
# Search
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestSearch:
    async def test_numeric_term_prefix_matches_the_sequence_number(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        t42 = await ticket_factory(sequence_id=42)
        t420 = await ticket_factory(sequence_id=420)
        await ticket_factory(sequence_id=1042)
        await ticket_factory(sequence_id=7)

        for term in ("42", "SNTL-42", "sntl-42", "Sntl-42", "  42  "):
            assert set(await _ids(db_session, search=term)) == _set([t42, t420]), term
        assert await _ids(db_session, search="420") == [_sntl(t420)]

    async def test_bare_or_non_numeric_sntl_prefix_is_ignored_for_the_identifier(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        """`SNTL-` alone matches no sequence number; other fields still
        apply to the whole term (here a package-name substring)."""
        await ticket_factory(sequence_id=42)
        named = await ticket_factory(sequence_id=43)
        await ticket_package_factory(ticket_id=named.id, package_name="my-sntl-tool")

        assert await _ids(db_session, search="SNTL-") == [_sntl(named)]
        assert await _ids(db_session, search="SNTL-4a") == []
        assert await _ids(db_session, search="SNTL-SNTL-42") == []
        assert await _ids(db_session, search="4x") == []

    async def test_cve_id_prefix_is_case_insensitive_with_optional_prefix(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        tickets: dict[str, Ticket] = {}
        for sequence, cve_id in (
            (901, "CVE-2024-1234"),
            (902, "CVE-2024-1200"),
            (903, "CVE-2025-1234"),
        ):
            cve = await cve_factory(cve_id=cve_id)
            tickets[cve_id] = await ticket_factory(sequence_id=sequence, cve_id=cve.id)
        both = _set([tickets["CVE-2024-1234"], tickets["CVE-2024-1200"]])

        assert set(await _ids(db_session, search="CVE-2024-12")) == both
        assert set(await _ids(db_session, search="cve-2024-12")) == both
        assert set(await _ids(db_session, search="2024-12")) == both
        assert await _ids(db_session, search="2024-1234") == [
            _sntl(tickets["CVE-2024-1234"])
        ]
        assert len(await _ids(db_session, search="CVE-")) == 3
        # `2024` is not year-number (no hyphen and number) and no stored
        # CVE-ID starts with it.
        assert await _ids(db_session, search="2024") == []
        assert await _ids(db_session, search="2024-") == []
        assert await _ids(db_session, search="24-1234") == []

    async def test_package_name_substring_is_case_insensitive_and_included_only(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        included = await ticket_factory(sequence_id=801)
        await ticket_package_factory(ticket_id=included.id, package_name="openssl-3")
        excluded = await ticket_factory(sequence_id=802)
        await ticket_package_factory(
            ticket_id=excluded.id, package_name="libopenssl", deleted_at=EXCLUDED_AT
        )

        assert await _ids(db_session, search="SSL") == [_sntl(included)]
        assert await _ids(db_session, search="penss") == [_sntl(included)]

    async def test_external_identifier_prefix_is_case_insensitive(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
        cve_external_identifier_factory: Factory,
    ) -> None:
        cve = await cve_factory()
        ticket = await ticket_factory(sequence_id=701, cve_id=cve.id)
        await cve_external_identifier_factory(
            cve_id=cve.id, identifier="GHSA-abcd-efgh-ijkl"
        )
        orphan = await cve_factory()
        await cve_external_identifier_factory(
            cve_id=orphan.id, identifier="GHSA-zzzz-efgh-ijkl"
        )

        assert await _ids(db_session, search="ghsa-abcd") == [_sntl(ticket)]
        assert await _ids(db_session, search="GHSA-ABCD-EFGH-IJKL") == [_sntl(ticket)]
        # Prefix only: an inner fragment does not match.
        assert await _ids(db_session, search="efgh") == []

    async def test_wildcard_characters_are_literal(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        cve_factory: Factory,
        cve_external_identifier_factory: Factory,
    ) -> None:
        by_name: dict[str, Ticket] = {}
        for index, name in enumerate(
            ("lib_foo", "libxfoo", "a%b", "axb", "back\\slash", "backxslash")
        ):
            ticket = await ticket_factory(sequence_id=600 + index)
            await ticket_package_factory(ticket_id=ticket.id, package_name=name)
            by_name[name] = ticket
        cve = await cve_factory(cve_id="CVE-2099-1234")
        await ticket_factory(sequence_id=610, cve_id=cve.id)
        await cve_external_identifier_factory(cve_id=cve.id, identifier="GHSA-1234")

        assert await _ids(db_session, search="lib_") == [_sntl(by_name["lib_foo"])]
        assert await _ids(db_session, search="a%b") == [_sntl(by_name["a%b"])]
        assert await _ids(db_session, search="k\\s") == [_sntl(by_name["back\\slash"])]
        assert await _ids(db_session, search="%") == [_sntl(by_name["a%b"])]
        assert await _ids(db_session, search="CVE-2099-1_3") == []
        assert await _ids(db_session, search="GHSA-%") == []

    @pytest.mark.parametrize("term", ["", " ", "   \t\n "])
    async def test_empty_or_whitespace_only_search_applies_no_filter(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory, term: str
    ) -> None:
        tickets = [await ticket_factory() for _ in range(3)]

        assert set(await _ids(db_session, search=term)) == _set(tickets)

    async def test_fields_combine_with_or_and_fan_out_is_collapsed(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        cve_factory: Factory,
        cve_external_identifier_factory: Factory,
    ) -> None:
        """One Ticket matching through its sequence number, its CVE-ID,
        three package names, and two external identifiers is one row."""
        cve = await cve_factory(cve_id="CVE-2099-55001")
        ticket = await ticket_factory(sequence_id=55, cve_id=cve.id)
        for name in ("pkg-55-a", "pkg-55-b", "pkg-55-c"):
            await ticket_package_factory(ticket_id=ticket.id, package_name=name)
        for identifier in ("55-GHSA-1", "55-GHSA-2"):
            await cve_external_identifier_factory(cve_id=cve.id, identifier=identifier)
        other = await ticket_factory(sequence_id=99)

        page = await _list(db_session, search="55")

        assert [item.ticket_id for item in page.items] == [_sntl(ticket)]
        assert page.total == 1
        assert await _ids(db_session, search="pkg-55") == [_sntl(ticket)]
        assert _sntl(other) not in await _ids(db_session, search="55")


@pytest.mark.integration
class TestTitleSearch:
    """tickets.md, Search: the Ticket's own title and the title of its CVE
    match as case-insensitive substrings; neither description is searched
    (testing-strategy.md, Ticket list title-search tests)."""

    async def test_ticket_title_matches_in_any_letter_case_and_mid_string(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        cve = await cve_factory()
        titled = await ticket_factory(
            title="Fictional Heap Overflow in fictional-LZ4", cve_id=cve.id
        )
        untitled = await ticket_factory()

        for term in ("heap overflow", "OVERFLOW IN FICT", "lz4", "  Heap "):
            assert await _ids(db_session, search=term) == [_sntl(titled)], term
        assert _sntl(untitled) not in await _ids(db_session, search="fictional")

    async def test_cve_title_matches_in_any_letter_case_and_mid_string(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        cve = await cve_factory(title="Fictional Buffer Overread in fictional-zlib")
        with_cve = await ticket_factory(cve_id=cve.id)
        untitled_cve = await cve_factory()
        await ticket_factory(cve_id=untitled_cve.id)
        await ticket_factory()

        for term in ("buffer overread", "OVERREAD IN", "zLiB"):
            assert await _ids(db_session, search=term) == [_sntl(with_cve)], term

    async def test_ticket_and_cve_titles_each_match_the_same_single_row(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        """Both titles are searched whichever represents the Ticket; a term
        found in both titles and in two package names is one row."""
        cve = await cve_factory(title="Fictional alpha flaw, shared-term")
        ticket = await ticket_factory(
            title="Fictional beta flaw, shared-term", cve_id=cve.id
        )
        for name in ("shared-term-a", "shared-term-b"):
            await ticket_package_factory(ticket_id=ticket.id, package_name=name)

        assert await _ids(db_session, search="alpha") == [_sntl(ticket)]
        assert await _ids(db_session, search="BETA") == [_sntl(ticket)]
        page = await _list(db_session, search="shared-term")
        assert [item.ticket_id for item in page.items] == [_sntl(ticket)]
        assert page.total == 1

    async def test_descriptions_are_never_searched(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        """A term found only in the Ticket's description or only in the
        CVE's description matches nothing."""
        cve = await cve_factory(
            title="Fictional title", description="Mentions fictional-quux"
        )
        await ticket_factory(cve_id=cve.id, description="Mentions fictional-corge")
        await ticket_factory(title="Other fictional title")

        assert await _ids(db_session, search="quux") == []
        assert await _ids(db_session, search="corge") == []
        assert await _ids(db_session, search="mentions") == []

    async def test_wildcard_characters_in_titles_are_literal(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        """Percent, underscore, and backslash are literal in both the
        Ticket's title and the CVE's title."""
        by_title: dict[str, Ticket] = {}
        for title in ("ticket a%b", "ticket axb", "ticket lib_q", "ticket libxq"):
            by_title[title] = await ticket_factory(title=title)
        for title in ("cve back\\slash", "cve backxslash", "cve c_d", "cve cxd"):
            cve = await cve_factory(title=title)
            by_title[title] = await ticket_factory(cve_id=cve.id)

        assert await _ids(db_session, search="a%b") == [_sntl(by_title["ticket a%b"])]
        assert await _ids(db_session, search="b_q") == [_sntl(by_title["ticket lib_q"])]
        assert await _ids(db_session, search="k\\s") == [
            _sntl(by_title["cve back\\slash"])
        ]
        assert await _ids(db_session, search="c_d") == [_sntl(by_title["cve c_d"])]
        assert await _ids(db_session, search="%") == [_sntl(by_title["ticket a%b"])]
        assert set(await _ids(db_session, search="_")) == _set(
            [by_title["ticket lib_q"], by_title["cve c_d"]]
        )

    async def test_title_search_combines_with_another_filter_by_and(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        cve = await cve_factory(title="Fictional gamma flaw")
        analysis_cve = await ticket_factory(
            cve_id=cve.id, status=TicketStatus.ANALYSIS.value
        )
        analysis_own = await ticket_factory(
            title="Fictional gamma issue", status=TicketStatus.ANALYSIS.value
        )
        await ticket_factory(title="Fictional gamma report")
        await ticket_factory(
            title="Fictional delta report", status=TicketStatus.ANALYSIS.value
        )

        page = await _list(
            db_session,
            search="GAMMA",
            status=[TicketStatus.ANALYSIS],
            per_page=1,
        )

        assert page.total == 2
        assert set(
            await _ids(db_session, search="GAMMA", status=[TicketStatus.ANALYSIS])
        ) == _set([analysis_cve, analysis_own])

    async def test_confidential_ticket_matched_by_a_title_only_if_visible(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
        user_factory: Factory,
        ticket_access_grant_factory: Factory,
    ) -> None:
        """A confidential Ticket that only its own title or only its CVE
        title matches is listed and counted for a caller who can see it
        (scope `all`, an access grant), and neither listed nor counted for
        one who cannot."""
        caller_user: User = await user_factory()
        restricted = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)
        own_title = await ticket_factory(
            is_confidential=True, title="Fictional embargoed epsilon"
        )
        cve = await cve_factory(title="Fictional embargoed epsilon in a CVE")
        cve_title = await ticket_factory(is_confidential=True, cve_id=cve.id)
        await ticket_access_grant_factory(
            ticket_id=cve_title.id, user_id=caller_user.id
        )

        expectations = {
            ROLELESS_CALLER: [],
            restricted: [cve_title],
            ALL_SCOPE: [own_title, cve_title],
        }
        for caller, visible in expectations.items():
            page = await _list(db_session, caller, search="Epsilon", per_page=1)
            assert page.total == len(visible), caller
            assert set(await _ids(db_session, caller, search="Epsilon")) == _set(
                visible
            ), caller


# ---------------------------------------------------------------------------
# Filters
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestEnumFilters:
    async def test_status_filter_is_or_within_and_empty_matches_nothing(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        by_status = {
            status: await ticket_factory(status=status.value)
            for status in (
                TicketStatus.NEW,
                TicketStatus.ANALYSIS,
                TicketStatus.RESOLVED,
            )
        }

        assert await _ids(db_session, status=[TicketStatus.NEW]) == [
            _sntl(by_status[TicketStatus.NEW])
        ]
        assert set(
            await _ids(db_session, status=[TicketStatus.NEW, TicketStatus.RESOLVED])
        ) == _set([by_status[TicketStatus.NEW], by_status[TicketStatus.RESOLVED]])
        assert await _ids(db_session, status=[]) == []
        assert len(await _ids(db_session, status=None)) == 3

    async def test_ignore_reason_filter_is_or_within_and_matches_only_ignored(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        """ticket-service.md, `list_tickets()` step 3: the filter compares
        the stored reason, so a Ticket outside `Ignored` matches no value;
        an empty collection matches nothing and `None` applies no filter.
        Each summary projects the reason, `None` outside `Ignored`."""
        by_reason = {
            reason: await ticket_factory(
                status=TicketStatus.IGNORED.value, ignore_reason=reason.value
            )
            for reason in TicketIgnoreReason
        }
        active = await ticket_factory(status=TicketStatus.ANALYSIS.value)
        shipped = by_reason[TicketIgnoreReason.NOT_SHIPPED]
        rejected = by_reason[TicketIgnoreReason.CVE_REJECTED]

        assert await _ids(
            db_session, ignore_reason=[TicketIgnoreReason.NOT_SHIPPED]
        ) == [_sntl(shipped)]
        assert set(
            await _ids(
                db_session,
                ignore_reason=[
                    TicketIgnoreReason.NOT_SHIPPED,
                    TicketIgnoreReason.CVE_REJECTED,
                ],
            )
        ) == _set([shipped, rejected])
        assert await _ids(db_session, ignore_reason=[]) == []
        # One Ticket per reason, plus the active one.
        assert len(await _ids(db_session, ignore_reason=None)) == (
            len(TicketIgnoreReason) + 1
        )
        assert (
            await _ids(
                db_session,
                ignore_reason=list(TicketIgnoreReason),
                status=[TicketStatus.ANALYSIS],
            )
            == []
        )
        page = await _list(db_session, per_page=100)
        assert {item.ticket_id: item.ignore_reason for item in page.items} == {
            **{_sntl(t): reason for reason, t in by_reason.items()},
            _sntl(active): None,
        }

    async def test_severity_filter_distinguishes_none_label_from_unresolved(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        critical_cve = await cve_factory(severity=Severity.CRITICAL.value)
        none_cve = await cve_factory(severity=Severity.NONE.value)
        unresolved_cve = await cve_factory(severity=None)
        cve_critical = await ticket_factory(cve_id=critical_cve.id)
        cve_none = await ticket_factory(cve_id=none_cve.id)
        cve_unresolved = await ticket_factory(cve_id=unresolved_cve.id)
        manual_none = await ticket_factory(severity_manual=Severity.NONE.value)
        manual_low = await ticket_factory(severity_manual=Severity.LOW.value)
        manual_unresolved = await ticket_factory()

        assert set(await _ids(db_session, severity=[Severity.NONE])) == _set(
            [cve_none, manual_none]
        )
        assert set(await _ids(db_session, severity=[None])) == _set(
            [cve_unresolved, manual_unresolved]
        )
        assert set(
            await _ids(db_session, severity=[Severity.CRITICAL, Severity.LOW])
        ) == _set([cve_critical, manual_low])
        assert await _ids(db_session, severity=[]) == []

    async def test_priority_filter_uses_the_effective_priority(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        overridden = await ticket_factory(
            priority_auto=TicketPriority.P4.value,
            priority_override=TicketPriority.P1.value,
        )
        override_only = await ticket_factory(priority_override=TicketPriority.P2.value)
        automatic = await ticket_factory(priority_auto=TicketPriority.P4.value)
        unresolved = await ticket_factory()

        assert await _ids(db_session, priority=[TicketPriority.P1]) == [
            _sntl(overridden)
        ]
        assert await _ids(db_session, priority=[TicketPriority.P4]) == [
            _sntl(automatic)
        ]
        assert await _ids(db_session, priority=[None]) == [_sntl(unresolved)]
        assert set(await _ids(db_session, priority=[TicketPriority.P2, None])) == _set(
            [override_only, unresolved]
        )
        assert await _ids(db_session, priority=[]) == []

    async def test_different_filters_combine_with_and(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        match = await ticket_factory(
            status=TicketStatus.ANALYSIS.value,
            severity_manual=Severity.HIGH.value,
            priority_auto=TicketPriority.P2.value,
        )
        await ticket_factory(
            status=TicketStatus.NEW.value,
            severity_manual=Severity.HIGH.value,
            priority_auto=TicketPriority.P2.value,
        )
        await ticket_factory(
            status=TicketStatus.ANALYSIS.value,
            severity_manual=Severity.LOW.value,
            priority_auto=TicketPriority.P2.value,
        )
        await ticket_factory(
            status=TicketStatus.ANALYSIS.value,
            severity_manual=Severity.HIGH.value,
            priority_auto=TicketPriority.P3.value,
        )

        assert await _ids(
            db_session,
            status=[TicketStatus.ANALYSIS],
            severity=[Severity.HIGH],
            priority=[TicketPriority.P2],
        ) == [_sntl(match)]
        assert (
            await _ids(
                db_session,
                status=[TicketStatus.ANALYSIS],
                severity=[Severity.HIGH],
                priority=[],
            )
            == []
        )


@pytest.mark.integration
class TestUserFilters:
    async def test_assignee_by_uuid_username_and_literal_none(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        analyst: User = await user_factory(username="fictional.va")
        # The keyword is handled before User resolution. Username Format
        # reserves `none`, so no writer can create this user; the factory
        # does, to prove that the keyword never selects a user anyway.
        named_none: User = await user_factory(username="none")
        assigned = await ticket_factory(assignee_id=analyst.id)
        assigned_to_none_user = await ticket_factory(assignee_id=named_none.id)
        unassigned = await ticket_factory()

        assert await _ids(db_session, assignee=str(analyst.id)) == [_sntl(assigned)]
        assert await _ids(db_session, assignee="fictional.va") == [_sntl(assigned)]
        assert await _ids(db_session, assignee="none") == [_sntl(unassigned)]
        assert await _ids(db_session, assignee=str(named_none.id)) == [
            _sntl(assigned_to_none_user)
        ]

    @pytest.mark.parametrize(
        "identifier",
        [
            "unknown.user",
            str(uuid.UUID(int=7)),
            "Fictional.VA",
            "NONE",
            "",
            # Email input is not accepted (tickets.md, List Tickets).
            "fictional.va@example.com",
        ],
    )
    async def test_unknown_or_non_exact_user_filter_yields_an_empty_page(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
        identifier: str,
    ) -> None:
        analyst: User = await user_factory(
            username="fictional.va", email="fictional.va@example.com"
        )
        ticket = await ticket_factory(assignee_id=analyst.id)
        package = await ticket_package_factory(ticket_id=ticket.id)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=analyst.id
        )
        await ticket_factory()

        for page in (
            await _list(db_session, assignee=identifier),
            await _list(db_session, maintainer=identifier),
        ):
            assert page.items == ()
            assert page.total == 0

    async def test_maintainer_matches_included_packages_without_fan_out(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        maintainer: User = await user_factory(username="fictional.maint")
        other: User = await user_factory()
        several = await ticket_factory()
        for name in ("pkg-a", "pkg-b", "pkg-c"):
            package = await ticket_package_factory(
                ticket_id=several.id, package_name=name
            )
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=maintainer.id
            )
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=other.id
            )
        excluded_only = await ticket_factory()
        excluded = await ticket_package_factory(
            ticket_id=excluded_only.id, deleted_at=EXCLUDED_AT
        )
        await ticket_package_maintainer_factory(
            ticket_package_id=excluded.id, user_id=maintainer.id
        )
        await ticket_factory()

        for identifier in (str(maintainer.id), "fictional.maint"):
            page = await _list(db_session, maintainer=identifier)
            assert [item.ticket_id for item in page.items] == [_sntl(several)]
            assert page.total == 1
        assert await _ids(db_session, maintainer="unknown.user") == []
        assert await _ids(db_session, maintainer=str(uuid.UUID(int=9))) == []

    async def test_maintainer_filter_never_widens_visibility(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        maintainer: User = await user_factory()
        confidential = await ticket_factory(is_confidential=True)
        package = await ticket_package_factory(ticket_id=confidential.id)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=maintainer.id
        )
        stranger = TicketCaller.authenticated(uuid.uuid4(), Scope.NON_CONFIDENTIAL)

        assert await _ids(db_session, stranger, maintainer=str(maintainer.id)) == []


# ---------------------------------------------------------------------------
# Product and track filters (tickets.md, List Tickets)
# ---------------------------------------------------------------------------

SLES_CPE = "cpe:/o:example:sles:15:sp6"
SLED_CPE = "cpe:/o:example:sled:15:sp6"
SP6_UPDATE = "SUSE:SLE-15-SP6:Update"
SP4_UPDATE = "SUSE:SLE-15-SP4:Update"
SLFO_MAIN = "slfo-main"
SINGLE_FILTERS: tuple[dict[str, Any], ...] = (
    {"product": SLES_CPE},
    {"track": SP6_UPDATE},
)


@pytest.fixture
def occurrence(
    ticket_package_factory: Factory,
    ticket_package_track_factory: Factory,
    ticket_package_product_factory: Factory,
) -> Callable[..., Awaitable[TicketPackageTrack]]:
    """Create one track of `ticket` with an occurrence of each given catalog
    Product, under `package` when given and otherwise under a new package,
    every record included unless a marker is given."""

    async def _create(
        ticket: Ticket,
        reference: str,
        *products: Any,
        package: TicketPackage | None = None,
        workflow_type: WorkflowType = WorkflowType.IBS,
        package_deleted_at: datetime | None = None,
        track_deleted_at: datetime | None = None,
        product_deleted_at: datetime | None = None,
        **track_fields: Any,
    ) -> TicketPackageTrack:
        if package is None:
            package = await ticket_package_factory(
                ticket_id=ticket.id, deleted_at=package_deleted_at
            )
        track: TicketPackageTrack = await ticket_package_track_factory(
            ticket_package_id=package.id,
            reference=reference,
            workflow_type=workflow_type.value,
            deleted_at=track_deleted_at,
            **track_fields,
        )
        for product in products:
            await ticket_package_product_factory(
                ticket_package_track_id=track.id,
                product_id=product.id,
                deleted_at=product_deleted_at,
            )
        return track

    return _create


@pytest.mark.integration
class TestProductAndTrackFilters:
    async def test_product_matches_the_exact_cpe_of_an_included_occurrence(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
    ) -> None:
        sles = await product_factory(cpe=SLES_CPE)
        sled = await product_factory(cpe=SLED_CPE)
        shipped = await ticket_factory()
        await occurrence(shipped, SP6_UPDATE, sles, sled)
        other = await ticket_factory()
        await occurrence(other, SP6_UPDATE, sled)
        await ticket_factory()

        assert await _ids(db_session, product=SLES_CPE) == [_sntl(shipped)]
        assert set(await _ids(db_session, product=SLED_CPE)) == _set([shipped, other])
        for value in (
            SLES_CPE.upper(),
            f" {SLES_CPE}",
            f"{SLES_CPE} ",
            "cpe:/o:example:sles:15",
            "cpe:/o:example:sles:15:sp6%",
            "",
            "cpe:/o:example:unknown:1",
        ):
            page = await _list(db_session, product=value)
            assert page.items == (), value
            assert page.total == 0, value

    async def test_track_matches_the_exact_ibs_or_git_reference(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
    ) -> None:
        sles = await product_factory(cpe=SLES_CPE)
        ibs = await ticket_factory()
        await occurrence(ibs, SP6_UPDATE, sles)
        git = await ticket_factory()
        await occurrence(git, SLFO_MAIN, sles, workflow_type=WorkflowType.GIT)
        ga = await ticket_factory()
        await occurrence(ga, "SUSE:SLE-15-SP6:GA", sles)

        assert await _ids(db_session, track=SP6_UPDATE) == [_sntl(ibs)]
        assert await _ids(db_session, track=SLFO_MAIN) == [_sntl(git)]
        for value in (
            SP6_UPDATE.lower(),
            "SUSE:SLE-15-SP6",
            f"{SP6_UPDATE} ",
            f" {SLFO_MAIN}",
            "slfo-%",
            "",
            "Example:Unknown:Update",
        ):
            page = await _list(db_session, track=value)
            assert page.items == (), value
            assert page.total == 0, value

    async def test_only_manual_exclusion_removes_a_match(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
    ) -> None:
        """Effective exclusion (package-model.md, Manual Exclusion Markers):
        a package or track marker removes both filters' match, a Product
        marker only `product`'s. A track whose Products are all excluded,
        or that has none, is not itself excluded and still matches."""
        sles = await product_factory(cpe=SLES_CPE)
        included = await ticket_factory()
        await occurrence(included, SP6_UPDATE, sles)
        package_excluded = await ticket_factory()
        await occurrence(
            package_excluded, SP6_UPDATE, sles, package_deleted_at=EXCLUDED_AT
        )
        track_excluded = await ticket_factory()
        await occurrence(track_excluded, SP6_UPDATE, sles, track_deleted_at=EXCLUDED_AT)
        product_excluded = await ticket_factory()
        await occurrence(
            product_excluded, SP6_UPDATE, sles, product_deleted_at=EXCLUDED_AT
        )
        no_products = await ticket_factory()
        await occurrence(no_products, SP6_UPDATE)

        assert await _ids(db_session, product=SLES_CPE) == [_sntl(included)]
        assert set(await _ids(db_session, track=SP6_UPDATE)) == _set(
            [included, product_excluded, no_products]
        )
        assert await _ids(db_session, product=SLES_CPE, track=SP6_UPDATE) == [
            _sntl(included)
        ]

    async def test_lifecycle_eligibility_affectedness_delivery_and_status_do_not_matter(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
        ticket_package_product_factory: Factory,
    ) -> None:
        # A General Support end in the past makes the Product EOL on every
        # evaluation date (product-catalog.md, Lifecycle Evaluator).
        eol = await product_factory(
            cpe=SLES_CPE, general_support_end_date=date(2000, 1, 31)
        )
        # Older than the latest snapshot, which observed `eol`: a historical
        # Product (product-catalog.md, List Products).
        historical = await product_factory(
            cpe=SLED_CPE, catalog_last_seen_at=datetime(2020, 1, 1, tzinfo=UTC)
        )
        ineligible = await ticket_factory()
        track = await occurrence(ineligible, SP6_UPDATE)
        await ticket_package_product_factory(
            ticket_package_track_id=track.id,
            product_id=eol.id,
            eligible=False,
            is_eligible_override=True,
        )
        released = await ticket_factory(status=TicketStatus.RESOLVED.value)
        track = await occurrence(
            released,
            SP6_UPDATE,
            status=PackageStatus.FIXED.value,
            delivery_status=DeliveryStatus.RELEASED.value,
        )
        await ticket_package_product_factory(
            ticket_package_track_id=track.id,
            product_id=eol.id,
            released_at=datetime(2026, 3, 1, tzinfo=UTC),
        )
        not_affected = await ticket_factory(status=TicketStatus.IGNORED.value)
        await occurrence(
            not_affected, SP6_UPDATE, eol, status=PackageStatus.NOT_AFFECTED.value
        )
        old_product = await ticket_factory(status=TicketStatus.DUPLICATED.value)
        await occurrence(old_product, SP6_UPDATE, historical)

        expected = _set([ineligible, released, not_affected])
        assert set(await _ids(db_session, product=SLES_CPE)) == expected
        assert set(await _ids(db_session, product=SLES_CPE, track=SP6_UPDATE)) == (
            expected
        )
        assert await _ids(db_session, product=SLED_CPE) == [_sntl(old_product)]
        assert set(await _ids(db_session, track=SP6_UPDATE)) == expected | {
            _sntl(old_product)
        }

    async def test_both_filters_correlate_on_the_same_occurrence(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
    ) -> None:
        sles = await product_factory(cpe=SLES_CPE)
        sled = await product_factory(cpe=SLED_CPE)
        # The track delivers several Products, the filtered one among them.
        shared_track = await ticket_factory()
        await occurrence(shared_track, SP6_UPDATE, sled, sles)
        # The Product reaches the Ticket only through another track.
        other_track = await ticket_factory()
        await occurrence(other_track, SP6_UPDATE, sled)
        await occurrence(other_track, SP4_UPDATE, sles)
        # The Product's occurrence under the track is excluded; another
        # track still delivers it.
        excluded_under_track = await ticket_factory()
        await occurrence(
            excluded_under_track, SP6_UPDATE, sles, product_deleted_at=EXCLUDED_AT
        )
        await occurrence(excluded_under_track, SP4_UPDATE, sles)
        # One package with both tracks: the Product lies only under the
        # other track of the same package.
        same_package = await ticket_factory()
        sp6 = await occurrence(same_package, SP6_UPDATE, sled)
        package = await db_session.get(TicketPackage, sp6.ticket_package_id)
        await occurrence(same_package, SP4_UPDATE, sles, package=package)
        # Two packages qualify: the Ticket is listed and counted once.
        twice = await ticket_factory()
        await occurrence(twice, SP6_UPDATE, sles)
        await occurrence(twice, SP6_UPDATE, sles, sled)
        every = [shared_track, other_track, excluded_under_track, same_package, twice]

        page = await _list(db_session, product=SLES_CPE, track=SP6_UPDATE)
        assert {item.ticket_id for item in page.items} == _set([shared_track, twice])
        assert page.total == 2
        assert set(await _ids(db_session, product=SLES_CPE)) == _set(every)
        assert set(await _ids(db_session, track=SP6_UPDATE)) == _set(every)
        assert set(await _ids(db_session, product=SLES_CPE, track=SP4_UPDATE)) == (
            _set([other_track, excluded_under_track, same_package])
        )
        # A single filter counts each Ticket once despite several qualifying
        # occurrences (`twice`).
        for filters in SINGLE_FILTERS:
            assert (await _list(db_session, per_page=1, **filters)).total == len(
                every
            ), filters

    async def test_filters_combine_with_the_others_by_and_without_fan_out(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
    ) -> None:
        sles = await product_factory(cpe=SLES_CPE)
        sled = await product_factory(cpe=SLED_CPE)
        analysis = await ticket_factory(status=TicketStatus.ANALYSIS.value)
        for _ in range(3):
            await occurrence(analysis, SP6_UPDATE, sles, sled)
            await occurrence(analysis, SP4_UPDATE, sles, sled)
        new = await ticket_factory(status=TicketStatus.NEW.value)
        await occurrence(new, SP6_UPDATE, sles)

        with _StatementRecorder(db_session) as recorder:
            page = await _list(
                db_session,
                product=SLES_CPE,
                track=SP6_UPDATE,
                status=[TicketStatus.ANALYSIS],
                per_page=1,
            )
        assert len(recorder.statements) == 1
        assert [item.ticket_id for item in page.items] == [_sntl(analysis)]
        assert page.total == 1
        assert await _ids(db_session, product=SLES_CPE, search="no-such-package") == []
        for filters in SINGLE_FILTERS:
            page = await _list(db_session, per_page=1, **filters)
            assert page.total == 2, filters
            assert sorted(await _ids(db_session, **filters)) == sorted(
                [_sntl(analysis), _sntl(new)]
            ), filters

    async def test_filters_never_widen_visibility(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        occurrence: Factory,
    ) -> None:
        sles = await product_factory(cpe=SLES_CPE)
        hidden = await ticket_factory(is_confidential=True)
        await occurrence(hidden, SP6_UPDATE, sles)
        stranger = TicketCaller.authenticated(uuid.uuid4(), Scope.NON_CONFIDENTIAL)

        unknown = await _list(db_session, stranger, product="cpe:/o:example:none:1")
        cases: list[dict[str, Any]] = [
            {"product": SLES_CPE},
            {"track": SP6_UPDATE},
            {"product": SLES_CPE, "track": SP6_UPDATE},
        ]
        for filters in cases:
            # Only an invisible Ticket matches: the same response as an
            # unknown value.
            assert await _list(db_session, stranger, **filters) == unknown, filters
            assert await _ids(db_session, **filters) == [_sntl(hidden)], filters

        public = await ticket_factory()
        await occurrence(public, SP6_UPDATE, sles)
        page = await _list(db_session, stranger, product=SLES_CPE, per_page=1)
        assert [item.ticket_id for item in page.items] == [_sntl(public)]
        assert page.total == 1


# ---------------------------------------------------------------------------
# Duplicate filter (tickets.md, List Tickets > Duplicate filter)
# ---------------------------------------------------------------------------

UNKNOWN_TICKET_ID = "SNTL-2147483647"
"""Canonical, with the maximum `n`, and never reached by a test's Tickets."""


@pytest.mark.integration
class TestDuplicateFilter:
    async def test_lists_exactly_the_duplicates_of_the_named_ticket(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        original = await ticket_factory(status=TicketStatus.ANALYSIS.value)
        first = await ticket_factory(duplicate_of_id=original.id)
        second = await ticket_factory(duplicate_of_id=original.id)
        other_original = await ticket_factory(status=TicketStatus.RESOLVED.value)
        await ticket_factory(duplicate_of_id=other_original.id)
        without_duplicates = await ticket_factory(status=TicketStatus.ANALYSIS.value)

        page = await _list(db_session, duplicate_of_ticket_id=_sntl(original))
        assert {item.ticket_id for item in page.items} == _set([first, second])
        assert page.total == 2
        for item in page.items:
            assert item.status is TicketStatus.DUPLICATED
            assert item.duplicate_of_ticket_id == _sntl(original)
        assert (
            await _list(db_session, duplicate_of_ticket_id=_sntl(original), per_page=1)
        ).total == 2
        # A Ticket without duplicates, a Duplicated Ticket (never an
        # original), and an unknown value list nothing.
        for value in (_sntl(without_duplicates), _sntl(first), UNKNOWN_TICKET_ID):
            page = await _list(db_session, duplicate_of_ticket_id=value)
            assert page.items == (), value
            assert page.total == 0, value

    async def test_follows_the_repoint_and_the_non_retroactive_revert(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        system_setting_factory: Factory,
    ) -> None:
        """The filter reads the current link (tickets.md, Mark-as-Duplicate
        Operation, step 6; Revert-Duplicate Operation), through the real
        lifecycle operations."""
        await system_setting_factory(key="default_cvss_version", value="3.1")
        actor: User = await user_factory()
        caller = TicketCaller.authenticated(actor.id, Scope.ALL)
        source = await ticket_factory(
            status=TicketStatus.ANALYSIS.value, severity_manual=Severity.HIGH.value
        )
        target = await ticket_factory(status=TicketStatus.ANALYSIS.value)
        kept = await ticket_factory(duplicate_of_id=source.id)
        reverted = await ticket_factory(
            duplicate_of_id=source.id, severity_manual=Severity.HIGH.value
        )

        await mark_as_duplicate(
            db_session,
            ticket_id=source.id,
            duplicate_of_id=target.id,
            acting_user_id=actor.id,
            caller=caller,
        )
        assert set(await _ids(db_session, duplicate_of_ticket_id=_sntl(target))) == (
            _set([source, kept, reverted])
        )
        assert await _ids(db_session, duplicate_of_ticket_id=_sntl(source)) == []

        await revert_duplicate(
            db_session, ticket_id=reverted.id, acting_user_id=actor.id, caller=caller
        )
        assert set(await _ids(db_session, duplicate_of_ticket_id=_sntl(target))) == (
            _set([source, kept])
        )

        # Non-retroactive: reverting the source leaves its former duplicates
        # under the target.
        await revert_duplicate(
            db_session, ticket_id=source.id, acting_user_id=actor.id, caller=caller
        )
        assert await _ids(db_session, duplicate_of_ticket_id=_sntl(target)) == [
            _sntl(kept)
        ]
        assert await _ids(db_session, duplicate_of_ticket_id=_sntl(source)) == []

    async def test_lists_only_visible_duplicates_whatever_the_original(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_access_grant_factory: Factory,
    ) -> None:
        caller_user: User = await user_factory()
        restricted = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)
        stranger = TicketCaller.authenticated(uuid.uuid4(), Scope.NON_CONFIDENTIAL)
        original = await ticket_factory()
        public = await ticket_factory(duplicate_of_id=original.id)
        granted = await ticket_factory(
            duplicate_of_id=original.id, is_confidential=True
        )
        await ticket_access_grant_factory(ticket_id=granted.id, user_id=caller_user.id)
        hidden = await ticket_factory(duplicate_of_id=original.id, is_confidential=True)

        expectations = {
            stranger: [public],
            restricted: [public, granted],
            ALL_SCOPE: [public, granted, hidden],
        }
        for caller, visible in expectations.items():
            page = await _list(
                db_session, caller, duplicate_of_ticket_id=_sntl(original), per_page=1
            )
            assert page.total == len(visible), caller
            assert set(
                await _ids(db_session, caller, duplicate_of_ticket_id=_sntl(original))
            ) == _set(visible), caller

        # An original that the caller cannot see lists the duplicates that
        # the caller can see.
        confidential_original = await ticket_factory(is_confidential=True)
        visible_duplicate = await ticket_factory(
            duplicate_of_id=confidential_original.id
        )
        page = await _list(
            db_session, stranger, duplicate_of_ticket_id=_sntl(confidential_original)
        )
        assert [item.ticket_id for item in page.items] == [_sntl(visible_duplicate)]
        assert page.items[0].duplicate_of_ticket_id == _sntl(confidential_original)

        # Without such duplicates, it returns the response of an unknown value.
        hidden_original = await ticket_factory(is_confidential=True)
        await ticket_factory(duplicate_of_id=hidden_original.id, is_confidential=True)
        unknown = await _list(
            db_session, stranger, duplicate_of_ticket_id=UNKNOWN_TICKET_ID
        )
        assert unknown.total == 0
        assert (
            await _list(
                db_session, stranger, duplicate_of_ticket_id=_sntl(hidden_original)
            )
            == unknown
        )

    async def test_combines_with_the_other_filters_by_and(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        original = await ticket_factory(status=TicketStatus.ANALYSIS.value)
        high = await ticket_factory(
            duplicate_of_id=original.id, severity_manual=Severity.HIGH.value
        )
        await ticket_factory(
            duplicate_of_id=original.id, severity_manual=Severity.LOW.value
        )
        elsewhere = await ticket_factory(
            duplicate_of_id=(await ticket_factory()).id,
            severity_manual=Severity.HIGH.value,
        )

        with _StatementRecorder(db_session) as recorder:
            page = await _list(
                db_session,
                duplicate_of_ticket_id=_sntl(original),
                severity=[Severity.HIGH],
            )
        assert len(recorder.statements) == 1
        assert [item.ticket_id for item in page.items] == [_sntl(high)]
        assert page.total == 1
        assert set(await _ids(db_session, severity=[Severity.HIGH])) == _set(
            [high, elsewhere]
        )
        # Every duplicate is Duplicated, so no other status matches.
        assert (
            await _ids(
                db_session,
                duplicate_of_ticket_id=_sntl(original),
                status=[TicketStatus.ANALYSIS],
            )
            == []
        )

    async def test_malformed_value_raises_before_any_query(self) -> None:
        """A representative value: the grammar matrix belongs to the Core
        parser (`tests/test_core/test_identifiers.py`) and the HTTP matrix
        to `tests/test_api/test_ticket_list.py`."""
        db = AsyncMock(spec=AsyncSession)

        with pytest.raises(ValueError, match="duplicate_of_ticket_id"):
            await list_tickets(db, caller=ALL_SCOPE, duplicate_of_ticket_id="sntl-1")

        db.execute.assert_not_awaited()


# ---------------------------------------------------------------------------
# Embargo filters (tickets.md, List Tickets > Embargo filters)
# ---------------------------------------------------------------------------

EMBARGO_INSTANT = datetime(2026, 4, 1, 12, 0, 0, 500000, tzinfo=UTC)
"""The controlled evaluation instant of the embargo tests, with a
sub-second part so that a one-microsecond offset is representable."""


@pytest.mark.integration
class TestEmbargoFilters:
    async def test_is_confidential_lists_exactly_each_value(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        clock.instant = EMBARGO_INSTANT
        confidential = [
            await ticket_factory(is_confidential=True),
            await ticket_factory(is_confidential=True, coordinated_release_at=CRD),
            await ticket_factory(
                is_confidential=True, status=TicketStatus.IGNORED.value
            ),
        ]
        public = [
            await ticket_factory(),
            # A CRD retained after declassification does not make the Ticket
            # confidential.
            await ticket_factory(coordinated_release_at=CRD),
        ]

        assert set(await _ids(db_session, is_confidential=True)) == _set(confidential)
        assert set(await _ids(db_session, is_confidential=False)) == _set(public)
        assert (await _list(db_session, is_confidential=True, per_page=1)).total == 3

    async def test_passed_crd_boundary_status_and_inert_values(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        """`true` matches a confidential Ticket whose CRD is at or before the
        one evaluation instant, in every status; `false` matches every other
        Ticket, a confidential Ticket without a CRD and a CRD retained on a
        non-confidential Ticket included."""
        clock.instant = EMBARGO_INSTANT
        at_instant = await ticket_factory(
            is_confidential=True, coordinated_release_at=EMBARGO_INSTANT
        )
        passed = await ticket_factory(
            is_confidential=True,
            coordinated_release_at=EMBARGO_INSTANT - timedelta(days=30),
        )
        passed_in_other_statuses = [
            await ticket_factory(
                is_confidential=True,
                status=status.value,
                coordinated_release_at=EMBARGO_INSTANT - timedelta(days=1),
            )
            for status in (
                TicketStatus.RESOLVED,
                TicketStatus.IGNORED,
                TicketStatus.DUPLICATED,
            )
        ]
        just_after = await ticket_factory(
            is_confidential=True,
            coordinated_release_at=EMBARGO_INSTANT + timedelta(microseconds=1),
        )
        without_crd = await ticket_factory(is_confidential=True)
        retained = await ticket_factory(
            coordinated_release_at=EMBARGO_INSTANT - timedelta(days=1)
        )
        public = await ticket_factory()
        expected_passed = _set([at_instant, passed, *passed_in_other_statuses])
        # The Duplicated Ticket's original is a further non-confidential
        # Ticket without a CRD.
        everything = set(await _ids(db_session))

        assert set(await _ids(db_session, coordinated_release_passed=True)) == (
            expected_passed
        )
        not_passed = set(await _ids(db_session, coordinated_release_passed=False))
        assert not_passed == everything - expected_passed
        assert _set([just_after, without_crd, retained, public]) <= not_passed
        assert (
            await _list(db_session, coordinated_release_passed=True, per_page=1)
        ).total == 5

        # The comparison uses the captured instant: one microsecond earlier,
        # a CRD equal to the former instant has not passed.
        clock.instant = EMBARGO_INSTANT - timedelta(microseconds=1)
        assert set(await _ids(db_session, coordinated_release_passed=True)) == (
            expected_passed - _set([at_instant])
        )
        assert _sntl(at_instant) in await _ids(
            db_session, coordinated_release_passed=False
        )

    async def test_filters_combine_with_each_other_and_other_filters_by_and(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        clock.instant = EMBARGO_INSTANT
        passed_high = await ticket_factory(
            is_confidential=True,
            severity_manual=Severity.HIGH.value,
            coordinated_release_at=EMBARGO_INSTANT - timedelta(days=1),
        )
        passed_low = await ticket_factory(
            is_confidential=True,
            severity_manual=Severity.LOW.value,
            coordinated_release_at=EMBARGO_INSTANT - timedelta(days=1),
        )
        coming = await ticket_factory(
            is_confidential=True,
            coordinated_release_at=EMBARGO_INSTANT + timedelta(days=1),
        )
        without_crd = await ticket_factory(is_confidential=True)
        await ticket_factory(severity_manual=Severity.HIGH.value)

        with _StatementRecorder(db_session) as recorder:
            page = await _list(
                db_session, is_confidential=True, coordinated_release_passed=False
            )
        assert len(recorder.statements) == 1
        assert {item.ticket_id for item in page.items} == _set([coming, without_crd])
        assert page.total == 2
        assert await _ids(
            db_session, coordinated_release_passed=True, severity=[Severity.HIGH]
        ) == [_sntl(passed_high)]
        assert set(
            await _ids(
                db_session, is_confidential=True, coordinated_release_passed=True
            )
        ) == _set([passed_high, passed_low])
        assert (
            await _ids(
                db_session, is_confidential=False, coordinated_release_passed=True
            )
            == []
        )

    async def test_only_visible_confidential_tickets_are_listed_and_counted(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        """The filters narrow the visible Tickets and require no capability:
        a grant or package maintainership shows a confidential Ticket, and
        an invisible one is neither listed nor counted by either value."""
        clock.instant = EMBARGO_INSTANT
        passed_crd = EMBARGO_INSTANT - timedelta(days=1)
        caller_user: User = await user_factory()
        restricted = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)
        granted = await ticket_factory(
            is_confidential=True, coordinated_release_at=passed_crd
        )
        await ticket_access_grant_factory(ticket_id=granted.id, user_id=caller_user.id)
        maintained = await ticket_factory(
            is_confidential=True, coordinated_release_at=passed_crd
        )
        package = await ticket_package_factory(ticket_id=maintained.id)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=caller_user.id
        )
        hidden = await ticket_factory(
            is_confidential=True, coordinated_release_at=passed_crd
        )
        hidden_without_crd = await ticket_factory(is_confidential=True)
        public = await ticket_factory()

        expectations = {
            ROLELESS_CALLER: ([], [public]),
            restricted: ([granted, maintained], [public]),
            ALL_SCOPE: ([granted, maintained, hidden], [public, hidden_without_crd]),
        }
        for caller, (passed, not_passed) in expectations.items():
            for value, visible in ((True, passed), (False, not_passed)):
                page = await _list(
                    db_session, caller, coordinated_release_passed=value, per_page=1
                )
                assert page.total == len(visible), (caller, value)
                assert set(
                    await _ids(db_session, caller, coordinated_release_passed=value)
                ) == _set(visible), (caller, value)
            assert set(await _ids(db_session, caller, is_confidential=True)) == _set(
                [t for t in (*passed, *not_passed) if t is not public]
            ), caller


# ---------------------------------------------------------------------------
# Overdue filter (ticket-deadlines.md, Ticket-Level Overdue Filter)
# ---------------------------------------------------------------------------


def _triage_overdue(case: DeadlineCase) -> bool:
    """Ticket-level triage oracle: status `New`/`Analysis` and the
    matrix-expected triage due date strictly before the instant."""
    expected = case.expected_due_dates()
    return (
        case.ticket_status in {TicketStatus.NEW, TicketStatus.ANALYSIS}
        and expected is not None
        and expected[0] < case.evaluation_instant
    )


@pytest.mark.integration
class TestOverdueMatrix:
    @pytest.mark.parametrize("case", DEADLINE_CASES, ids=lambda case: case.id)
    async def test_overdue_filter_and_due_dates_match_the_shared_matrix(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
        case: DeadlineCase,
    ) -> None:
        """For every shared-matrix case, the list selects the Ticket for a
        later phase exactly when the case's track milestone is `overdue`
        and the Ticket is not `Resolved`, for `triage` by the Ticket-level
        rule, and projects the expected Ticket-level due dates."""
        persisted = await deadline_world.build(case)
        clock.instant = case.evaluation_instant
        sntl = _sntl(persisted.ticket)

        # Other Tickets may exist (a duplicate target, the parent of an
        # uncorrelated request's track); the case's Ticket is asserted by
        # membership.
        (item,) = [
            item
            for item in (await _list(db_session, per_page=100)).items
            if item.ticket_id == sntl
        ]
        expected_due = case.expected_due_dates()
        projected = (
            None
            if item.due_dates is None
            else (
                item.due_dates.triage,
                item.due_dates.submission,
                item.due_dates.um,
                item.due_dates.qa,
                item.due_dates.release,
            )
        )
        assert projected == expected_due

        for phase, index in LATER_PHASE_INDEX.items():
            selected = await _ids(db_session, overdue=[phase])
            expected = (
                case.expected_statuses[index] is O
                and case.ticket_status is not TicketStatus.RESOLVED
            )
            assert (sntl in selected) is expected, phase
        triage = await _ids(db_session, overdue=[MilestonePhase.TRIAGE])
        assert (sntl in triage) is _triage_overdue(case)


def _overdue_track_case(name: str, **changes: Any) -> DeadlineCase:
    """A CVE-associated IBS `AFFECTED` track with one unreleased actionable
    eligible Product and no submission evidence."""
    return dataclasses.replace(
        DeadlineCase(
            id=name,
            expected_offsets_days=None,
            expected_statuses=(None, None, None, None),
            expected_current_phase=None,
        ),
        **changes,
    )


@pytest.mark.integration
class TestOverdueFilter:
    async def test_triage_is_ticket_level_for_tickets_without_packages(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        clock.instant = AFTER_TRIAGE_DUE
        by_status = {
            status: await ticket_factory(status=status.value, created_at=CREATED_AT)
            for status in TicketStatus
            if status is not TicketStatus.DUPLICATED
        }
        duplicated = await ticket_factory(
            status=TicketStatus.DUPLICATED.value,
            created_at=CREATED_AT,
            duplicate_of_id=by_status[TicketStatus.NEW].id,
        )

        selected = set(await _ids(db_session, overdue=[MilestonePhase.TRIAGE]))

        assert selected == _set(
            [by_status[TicketStatus.NEW], by_status[TicketStatus.ANALYSIS]]
        )
        assert _sntl(duplicated) not in selected

    async def test_triage_due_equal_to_the_instant_is_not_overdue(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        ticket = await ticket_factory(created_at=CREATED_AT)

        clock.instant = AT_TRIAGE_DUE
        assert await _ids(db_session, overdue=[MilestonePhase.TRIAGE]) == []
        clock.instant = AT_TRIAGE_DUE + timedelta(microseconds=1)
        assert await _ids(db_session, overdue=[MilestonePhase.TRIAGE]) == [
            _sntl(ticket)
        ]

    async def test_severity_none_never_matches(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        await ticket_factory(severity_manual=Severity.NONE.value, created_at=CREATED_AT)

        assert await _ids(db_session, overdue=list(MilestonePhase)) == []

    async def test_qa_returns_a_ticket_with_an_unreleased_actionable_eligible_product(
        self, db_session: AsyncSession, clock: Clock, deadline_world: DeadlineWorld
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        unreleased = await deadline_world.build(
            _overdue_track_case(
                "unreleased",
                delivery_status=DeliveryStatus.IN_PROGRESS,
                products=(ProductEvidence(released=True), ProductEvidence()),
            )
        )
        await deadline_world.build(
            _overdue_track_case(
                "released",
                track_status=PackageStatus.FIXED,
                delivery_status=DeliveryStatus.RELEASED,
                products=(ProductEvidence(released=True),),
            )
        )

        assert await _ids(db_session, overdue=[MilestonePhase.QA]) == [
            _sntl(unreleased.ticket)
        ]
        assert await _ids(db_session, overdue=[MilestonePhase.SUBMISSION]) == []

    async def test_resolved_ticket_never_matches(
        self, db_session: AsyncSession, clock: Clock, deadline_world: DeadlineWorld
    ) -> None:
        """A `Resolved` Ticket: its applicable `FIXED` track is released to
        every actionable eligible Product; a `NOT_AFFECTED` track has its
        later phases `not_applicable`. A second `Resolved` Ticket whose
        track has every later milestone `overdue`, as after a change that
        invalidates resolution and before its reconciliation, does not
        match either: a later phase is open only for a Ticket that is not
        `Resolved`."""
        clock.instant = AFTER_ALL_DUE
        resolved = await deadline_world.build(
            _overdue_track_case(
                "resolved",
                ticket_status=TicketStatus.RESOLVED,
                track_status=PackageStatus.FIXED,
                delivery_status=DeliveryStatus.RELEASED,
                products=(ProductEvidence(released=True),),
            )
        )
        await deadline_world.build(
            _overdue_track_case(
                "resolved-na",
                ticket_status=TicketStatus.RESOLVED,
                track_status=PackageStatus.NOT_AFFECTED,
            ),
            ticket=resolved.ticket,
        )
        await deadline_world.build(
            _overdue_track_case("unreconciled", ticket_status=TicketStatus.RESOLVED)
        )

        assert await _ids(db_session, overdue=list(MilestonePhase)) == []

    async def test_phases_combine_with_or_and_other_filters_with_and(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
        ticket_factory: Factory,
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        submission = await deadline_world.build(_overdue_track_case("submission"))
        triage_only = await ticket_factory(
            status=TicketStatus.NEW.value, created_at=CREATED_AT
        )
        # A released Git track has `submission` and `um` done, and its `qa`
        # is observed like that of an IBS track: overdue while its Product
        # has no release evidence, done once it has one (ticket-deadlines.md,
        # Observability of Later Phases). `Analyzed` has completed triage.
        git_unreleased = await deadline_world.build(
            _overdue_track_case(
                "git",
                workflow_type=WorkflowType.GIT,
                ticket_status=TicketStatus.ANALYZED,
                track_status=PackageStatus.FIXED,
                delivery_status=DeliveryStatus.RELEASED,
            )
        )
        await deadline_world.build(
            _overdue_track_case(
                "git-released",
                workflow_type=WorkflowType.GIT,
                ticket_status=TicketStatus.ANALYZED,
                track_status=PackageStatus.FIXED,
                delivery_status=DeliveryStatus.RELEASED,
                products=(
                    ProductEvidence(
                        released=True, evidence=ProductReleaseEvidence.SHIPPED_BUILD
                    ),
                ),
            )
        )

        both = [MilestonePhase.SUBMISSION, MilestonePhase.TRIAGE]
        assert set(await _ids(db_session, overdue=both)) == _set(
            [submission.ticket, triage_only]
        )
        assert set(await _ids(db_session, overdue=[MilestonePhase.QA])) == _set(
            [submission.ticket, git_unreleased.ticket]
        )
        assert await _ids(db_session, overdue=both, status=[TicketStatus.NEW]) == [
            _sntl(triage_only)
        ]
        assert await _ids(db_session, overdue=[]) == []

    async def test_several_overdue_tracks_count_the_ticket_once(
        self, db_session: AsyncSession, clock: Clock, deadline_world: DeadlineWorld
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        first = await deadline_world.build(_overdue_track_case("a"))
        for name in ("b", "c"):
            await deadline_world.build(_overdue_track_case(name), ticket=first.ticket)

        page = await _list(
            db_session,
            overdue=[MilestonePhase.SUBMISSION, MilestonePhase.UM, MilestonePhase.QA],
        )

        assert [item.ticket_id for item in page.items] == [_sntl(first.ticket)]
        assert page.total == 1

    async def test_actionability_uses_the_utc_date_of_the_one_instant(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
    ) -> None:
        """The instant 2026-03-29T01:00+02:00 is 2026-03-28T23:00Z: its UTC
        date keeps a Product whose General Support ends on 2026-03-28
        actionable, so the submission milestone (due 2026-03-28T14:37Z)
        is overdue. A local-date evaluation would make it `eol`."""
        persisted = await deadline_world.build(
            _overdue_track_case("lifecycle", products=())
        )
        product = await deadline_world.factory("product_factory")(
            general_support_end_date=date(2026, 3, 28)
        )
        await deadline_world.factory("ticket_package_product_factory")(
            ticket_package_track_id=persisted.track.id, product_id=product.id
        )

        clock.instant = datetime(2026, 3, 29, 1, 0, tzinfo=timezone(timedelta(hours=2)))
        assert await _ids(db_session, overdue=[MilestonePhase.SUBMISSION]) == [
            _sntl(persisted.ticket)
        ]
        clock.instant = datetime(2026, 3, 29, 0, 30, tzinfo=UTC)
        assert await _ids(db_session, overdue=[MilestonePhase.SUBMISSION]) == []

    async def test_track_checks_are_gated_by_the_ticket_status(
        self, db_session: AsyncSession
    ) -> None:
        """Each later-phase existence check over the tracks sits inside a
        `CASE` on the Ticket status, so PostgreSQL evaluates it only for an
        active Ticket instead of turning it into a semi-join over every
        track; with a few hundred thousand Tickets that semi-join takes
        seconds."""
        with _StatementRecorder(db_session) as recorder:
            await _list(db_session, overdue=list(LATER_PHASE_INDEX))

        (statement,) = [s for s in recorder.statements if "filtered" in s]
        checks = re.findall(
            r"(THEN )?EXISTS \(SELECT ticket_package_track_\d+\.id", statement
        )
        assert len(checks) == len(LATER_PHASE_INDEX)
        assert all(checks)


# ---------------------------------------------------------------------------
# Current phase (ticket-deadlines.md, Ticket Current Phase)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestCurrentPhaseMatrix:
    @pytest.mark.parametrize("case", TICKET_PHASE_CASES, ids=lambda case: case.id)
    async def test_list_and_detail_match_the_shared_matrix(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
        case: TicketPhaseCase,
    ) -> None:
        """Requirements 14-15 for every Ticket current phase case: the list
        projects the expected value, its `current_phase` filter selects the
        Ticket exactly for that value, `current_phase_milestone` is
        `overdue` exactly when the Ticket matches the `overdue` value of its
        current phase, a Ticket matching any `overdue` value has its current
        phase overdue (the partition under one SLA), and the detail (pure
        function over the package tree) agrees at the same instant."""
        ticket = await deadline_world.build_ticket(case)
        clock.instant = case.evaluation_instant
        sntl = _sntl(ticket)
        expected = TicketCurrentPhase(
            phase=case.expected_phase, milestone=case.expected_milestone
        )

        # Other Tickets may exist (a duplicate target, the parent of an
        # uncorrelated request's track); the case's Ticket is asserted by
        # membership.
        (item,) = [
            item
            for item in (await _list(db_session, per_page=100)).items
            if item.ticket_id == sntl
        ]
        assert item.current_phase == expected

        for value in CurrentPhase:
            selected = await _ids(db_session, current_phase=[value])
            assert (sntl in selected) is (case.expected_phase is value), value
        overdue_matches = {
            phase
            for phase in MilestonePhase
            if sntl in await _ids(db_session, overdue=[phase])
        }
        matches_own_phase = case.expected_phase is not None and any(
            phase.value == case.expected_phase.value for phase in overdue_matches
        )
        assert (case.expected_milestone is O) is matches_own_phase
        if overdue_matches:
            assert case.expected_milestone is O

        detail = await get_ticket_detail(db_session, ticket_id=sntl, caller=ALL_SCOPE)
        assert detail.current_phase == expected


def _phase_case(name: str, **changes: Any) -> TicketPhaseCase:
    """A Ticket current phase case whose expectations are not asserted."""
    return TicketPhaseCase(
        id=name, expected_phase=None, expected_milestone=None, **changes
    )


@pytest.mark.integration
class TestCurrentPhaseFilter:
    async def test_values_combine_with_or_and_other_filters_with_and(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        triage = await deadline_world.build_ticket(
            _phase_case("triage", ticket_status=TicketStatus.ANALYSIS)
        )
        submission = await deadline_world.build_ticket(
            _phase_case("submission", tracks=(TrackEvidence(),))
        )
        done = await deadline_world.build_ticket(
            _phase_case(
                "done",
                ticket_status=TicketStatus.RESOLVED,
                tracks=(TrackEvidence(products=(ProductEvidence(released=True),)),),
            )
        )

        both = [CurrentPhase.TRIAGE, CurrentPhase.SUBMISSION]
        assert set(await _ids(db_session, current_phase=both)) == _set(
            [triage, submission]
        )
        assert await _ids(db_session, current_phase=[CurrentPhase.DONE]) == [
            _sntl(done)
        ]
        assert await _ids(
            db_session,
            current_phase=both,
            overdue=[MilestonePhase.SUBMISSION],
            status=[TicketStatus.ANALYZED],
        ) == [_sntl(submission)]
        assert (
            await _ids(
                db_session,
                current_phase=[CurrentPhase.SUBMISSION],
                status=[TicketStatus.ANALYSIS],
            )
            == []
        )
        # Every supplied value was invalid: an empty page, not "no filter".
        assert await _ids(db_session, current_phase=[]) == []

    async def test_null_current_phase_matches_no_value(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
        ticket_factory: Factory,
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        await deadline_world.build_ticket(
            _phase_case("cve-less", ticket_has_cve=False, tracks=(TrackEvidence(),))
        )
        await ticket_factory(status=TicketStatus.IGNORED.value, created_at=CREATED_AT)
        await ticket_factory(severity_manual=Severity.NONE.value, created_at=CREATED_AT)

        page = await _list(db_session, per_page=100)

        assert {item.current_phase for item in page.items} == {
            TicketCurrentPhase(phase=None, milestone=None)
        }
        assert await _ids(db_session, current_phase=list(CurrentPhase)) == []

    async def test_several_tracks_count_the_ticket_once(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
    ) -> None:
        clock.instant = AFTER_ALL_DUE
        ticket = await deadline_world.build_ticket(
            _phase_case(
                "fan-out",
                tracks=(
                    TrackEvidence(products=(ProductEvidence(), ProductEvidence())),
                    TrackEvidence(),
                    TrackEvidence(delivery_status=DeliveryStatus.IN_PROGRESS),
                ),
            )
        )

        page = await _list(db_session, current_phase=[CurrentPhase.SUBMISSION])

        assert [item.ticket_id for item in page.items] == [_sntl(ticket)]
        assert page.total == 1
        assert page.items[0].current_phase == TicketCurrentPhase(
            phase=CurrentPhase.SUBMISSION, milestone=MilestoneStatus.OVERDUE
        )


# ---------------------------------------------------------------------------
# Sorting and pagination
# ---------------------------------------------------------------------------


async def _order(
    db: AsyncSession, sort_by: TicketSortField, sort_order: SortOrder
) -> list[str]:
    return await _ids(db, sort_by=sort_by, sort_order=sort_order)


def _current_due_at(
    due: DueDates | None, phase: CurrentPhase | None
) -> datetime | None:
    """The current due date, transcribed from the table of
    ticket-deadlines.md (Current Due Date): the due date of the current
    phase, `release` for a `null` current phase with due dates, and `None`
    for `done` and without an SLA."""
    if due is None:
        return None
    match phase:
        case CurrentPhase.TRIAGE:
            return due.triage
        case CurrentPhase.SUBMISSION:
            return due.submission
        case CurrentPhase.UM:
            return due.um
        case CurrentPhase.QA:
            return due.qa
        case CurrentPhase.DONE:
            return None
        case None:
            return due.release


def _row_current_due(item: TicketSummaryProjection) -> datetime | None:
    """The current due date of a returned row, from its own fields."""
    return _current_due_at(item.due_dates, item.current_phase.phase)


def _days(days: int) -> datetime:
    return CREATED_AT + timedelta(days=days)


@pytest.mark.integration
class TestSorting:
    async def test_default_order_is_created_at_descending(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        tickets = [
            await ticket_factory(created_at=CREATED_AT + timedelta(hours=hours))
            for hours in (2, 0, 1)
        ]

        assert await _ids(db_session) == [
            _sntl(tickets[0]),
            _sntl(tickets[2]),
            _sntl(tickets[1]),
        ]

    async def test_severity_uses_semantic_rank_with_null_last(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        ranked = {
            label: await ticket_factory(severity_manual=label.value)
            for label in (
                Severity.LOW,
                Severity.CRITICAL,
                Severity.NONE,
                Severity.HIGH,
                Severity.MEDIUM,
            )
        }
        unresolved = await ticket_factory()
        ascending = [
            _sntl(ranked[label])
            for label in (
                Severity.NONE,
                Severity.LOW,
                Severity.MEDIUM,
                Severity.HIGH,
                Severity.CRITICAL,
            )
        ]

        assert await _order(db_session, TicketSortField.SEVERITY, SortOrder.ASC) == [
            *ascending,
            _sntl(unresolved),
        ]
        assert await _order(db_session, TicketSortField.SEVERITY, SortOrder.DESC) == [
            *reversed(ascending),
            _sntl(unresolved),
        ]

    async def test_priority_uses_semantic_rank_of_the_effective_priority(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        p1 = await ticket_factory(
            priority_auto=TicketPriority.P4.value,
            priority_override=TicketPriority.P1.value,
        )
        p3 = await ticket_factory(priority_auto=TicketPriority.P3.value)
        p2 = await ticket_factory(priority_override=TicketPriority.P2.value)
        p4 = await ticket_factory(priority_auto=TicketPriority.P4.value)
        unresolved = await ticket_factory()
        ascending = [_sntl(t) for t in (p4, p3, p2, p1)]

        assert await _order(db_session, TicketSortField.PRIORITY, SortOrder.ASC) == [
            *ascending,
            _sntl(unresolved),
        ]
        assert await _order(db_session, TicketSortField.PRIORITY, SortOrder.DESC) == [
            *reversed(ascending),
            _sntl(unresolved),
        ]

    async def test_status_uses_semantic_rank(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        target = await ticket_factory(status=TicketStatus.ANALYZED.value)
        by_status = {
            TicketStatus.ANALYZED: target,
            TicketStatus.DUPLICATED: await ticket_factory(duplicate_of_id=target.id),
        }
        for status in (
            TicketStatus.RESOLVED,
            TicketStatus.NEW,
            TicketStatus.IGNORED,
            TicketStatus.ANALYSIS,
        ):
            by_status[status] = await ticket_factory(status=status.value)
        ascending = [
            _sntl(by_status[status])
            for status in (
                TicketStatus.NEW,
                TicketStatus.ANALYSIS,
                TicketStatus.ANALYZED,
                TicketStatus.RESOLVED,
                TicketStatus.IGNORED,
                TicketStatus.DUPLICATED,
            )
        ]

        assert (
            await _order(db_session, TicketSortField.STATUS, SortOrder.ASC) == ascending
        )
        assert await _order(db_session, TicketSortField.STATUS, SortOrder.DESC) == [
            *reversed(ascending)
        ]

    async def test_ticket_id_sorts_by_numeric_sequence(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        tickets = [await ticket_factory(sequence_id=n) for n in (10, 9, 100)]
        ascending = [_sntl(tickets[1]), _sntl(tickets[0]), _sntl(tickets[2])]

        assert (
            await _order(db_session, TicketSortField.TICKET_ID, SortOrder.ASC)
            == ascending
        )
        assert await _order(db_session, TicketSortField.TICKET_ID, SortOrder.DESC) == [
            *reversed(ascending)
        ]

    @pytest.mark.parametrize(
        "sort_by", [TicketSortField.CREATED_AT, TicketSortField.UPDATED_AT]
    )
    async def test_timestamps_sort_in_both_directions(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        sort_by: TicketSortField,
    ) -> None:
        tickets = [
            await ticket_factory(
                created_at=CREATED_AT + timedelta(hours=hours),
                updated_at=UPDATED_AT - timedelta(hours=hours),
            )
            for hours in (1, 2, 0)
        ]
        by_created = [_sntl(tickets[i]) for i in (2, 0, 1)]
        ascending = (
            by_created if sort_by is TicketSortField.CREATED_AT else by_created[::-1]
        )

        assert await _order(db_session, sort_by, SortOrder.ASC) == ascending
        assert await _order(db_session, sort_by, SortOrder.DESC) == ascending[::-1]

    @pytest.mark.parametrize(
        ("sort_by", "ascending_names"),
        [
            # Expected orders transcribed from the ticket-deadlines.md
            # Formula table (30-day tier 3/18/21/30/30, 90-day 9/54/63/90/90,
            # 180-day 18/108/126/180/180 days) for: `medium` created at
            # +0 d, `critical40` at +40 d, `low` at +0 d, `critical120` at
            # +120 d. Triage 9/43/18/123, submission 54/58/108/138, um
            # 63/61/126/141, qa and release 90/70/180/150 days: each phase
            # has its own order, so a field-to-date mix-up fails.
            (
                TicketSortField.TRIAGE_DUE_AT,
                ["medium", "low", "critical40", "critical120"],
            ),
            (
                TicketSortField.SUBMISSION_DUE_AT,
                ["medium", "critical40", "low", "critical120"],
            ),
            (TicketSortField.UM_DUE_AT, ["critical40", "medium", "low", "critical120"]),
            (TicketSortField.QA_DUE_AT, ["critical40", "medium", "critical120", "low"]),
            (
                TicketSortField.RELEASE_DUE_AT,
                ["critical40", "medium", "critical120", "low"],
            ),
        ],
    )
    async def test_due_dates_sort_by_their_own_date_with_null_last(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        sort_by: TicketSortField,
        ascending_names: list[str],
    ) -> None:
        """Each due-date field sorts by its own Ticket-level date; Ignored
        and severity `None` Tickets have no date and sort last in both
        directions, tie-broken by `Ticket.id` in the requested direction."""
        tickets = {
            name: await ticket_factory(
                severity_manual=severity.value,
                created_at=CREATED_AT + timedelta(days=offset),
            )
            for name, severity, offset in (
                ("medium", Severity.MEDIUM, 0),
                ("critical40", Severity.CRITICAL, 40),
                ("low", Severity.LOW, 0),
                ("critical120", Severity.CRITICAL, 120),
            )
        }
        ignored = await ticket_factory(
            severity_manual=Severity.CRITICAL.value,
            status=TicketStatus.IGNORED.value,
            created_at=CREATED_AT,
        )
        no_sla = await ticket_factory(
            severity_manual=Severity.NONE.value, created_at=CREATED_AT
        )
        nulls = [_sntl(t) for t in sorted([ignored, no_sla], key=lambda t: t.id)]
        ascending = [_sntl(tickets[name]) for name in ascending_names]

        assert await _order(db_session, sort_by, SortOrder.ASC) == [*ascending, *nulls]
        assert await _order(db_session, sort_by, SortOrder.DESC) == [
            *reversed(ascending),
            *reversed(nulls),
        ]

    @pytest.mark.parametrize(
        ("sort_by", "ascending_names"),
        [
            (TicketSortField.TRIAGE_DUE_AT, ["low_crd10", "high_sla", "high_crd60"]),
            (TicketSortField.RELEASE_DUE_AT, ["low_crd10", "high_sla", "high_crd60"]),
            (TicketSortField.CURRENT_DUE_AT, ["low_crd10", "high_sla", "high_crd60"]),
        ],
    )
    async def test_due_date_sorts_follow_the_coordinated_release_window(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        sort_by: TicketSortField,
        ascending_names: list[str],
    ) -> None:
        """Requirement 17: a `Low` Ticket with a CRD 10 days after creation
        (+1 and +10 days) sorts before a `High` Ticket on its 30-day SLA (+3
        and +30), which sorts before a `High` Ticket whose CRD, retained on
        a non-confidential Ticket, is 60 days after creation (+6 and +60).
        The Tickets are `New`, so the current due date is the triage one."""
        clock.instant = CREATED_AT
        tickets = {
            name: await ticket_factory(
                severity_manual=severity.value,
                created_at=CREATED_AT,
                is_confidential=confidential,
                coordinated_release_at=crd,
            )
            for name, severity, confidential, crd in (
                ("high_crd60", Severity.HIGH, False, CREATED_AT + timedelta(days=60)),
                ("high_sla", Severity.HIGH, False, None),
                ("low_crd10", Severity.LOW, True, CREATED_AT + timedelta(days=10)),
            )
        }
        ascending = [_sntl(tickets[name]) for name in ascending_names]

        assert await _order(db_session, sort_by, SortOrder.ASC) == ascending
        assert await _order(db_session, sort_by, SortOrder.DESC) == ascending[::-1]

    async def test_coordinated_release_at_sorts_the_stored_date_with_null_last(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        """tickets.md (List Tickets > Embargo filters): the stored CRD, one
        retained on a non-confidential Ticket included, in both directions;
        Tickets without a CRD sort last in both, and equal keys are
        tie-broken by `Ticket.id` in the requested direction. The Tickets
        share one creation instant and the insertion order differs from the
        CRD order."""
        clock.instant = EMBARGO_INSTANT
        coming_crd = EMBARGO_INSTANT + timedelta(days=2)
        # Equal creation instants, before every CRD: no `created_at` order.
        created = {"created_at": EMBARGO_INSTANT - timedelta(days=30)}
        coming = await ticket_factory(
            is_confidential=True, coordinated_release_at=coming_crd, **created
        )
        without_crd = await ticket_factory(is_confidential=True, **created)
        retained = await ticket_factory(
            coordinated_release_at=EMBARGO_INSTANT - timedelta(days=5), **created
        )
        passed = await ticket_factory(
            is_confidential=True,
            coordinated_release_at=EMBARGO_INSTANT - timedelta(days=1),
            **created,
        )
        twin = await ticket_factory(
            is_confidential=True, coordinated_release_at=coming_crd, **created
        )
        public = await ticket_factory(**created)
        ascending = [
            _sntl(t)
            for t in (retained, passed, *sorted([coming, twin], key=lambda t: t.id))
        ]
        nulls = [_sntl(t) for t in sorted([without_crd, public], key=lambda t: t.id)]
        sort_by = TicketSortField.COORDINATED_RELEASE_AT

        assert await _order(db_session, sort_by, SortOrder.ASC) == [*ascending, *nulls]
        assert await _order(db_session, sort_by, SortOrder.DESC) == [
            *reversed(ascending),
            *reversed(nulls),
        ]
        pages = [
            await _list(
                db_session,
                sort_by=sort_by,
                sort_order=SortOrder.ASC,
                page=n,
                per_page=1,
            )
            for n in range(1, 7)
        ]
        assert [p.items[0].ticket_id for p in pages] == [*ascending, *nulls]
        assert {p.total for p in pages} == {6}

        # The Embargo view: the confidential Tickets, earliest CRD first, and
        # those without one last; the order agrees with the rows.
        page = await _list(
            db_session, is_confidential=True, sort_by=sort_by, sort_order=SortOrder.ASC
        )
        assert [item.ticket_id for item in page.items] == [
            _sntl(passed),
            *ascending[2:],
            _sntl(without_crd),
        ]
        assert [item.coordinated_release_at for item in page.items] == [
            EMBARGO_INSTANT - timedelta(days=1),
            coming_crd,
            coming_crd,
            None,
        ]

    async def test_current_due_at_sorts_by_the_due_date_of_the_current_phase(
        self, db_session: AsyncSession, clock: Clock, deadline_world: DeadlineWorld
    ) -> None:
        """Requirement 16 (ticket-deadlines.md, Current Due Date): each
        Ticket sorts by the due date of its current phase, by
        `release_due_at` for a `null` current phase with due dates, and
        `done` and a Ticket without an SLA sort last in both directions.
        30-day tier, days from CREATED_AT: triage 20 + 3 = 23, submission
        0 + 18 = 18, um 1 + 21 = 22, qa -10 + 30 = 20, and release
        (`Analyzed` without a CVE) -9 + 30 = 21. No single due-date field
        gives this order."""
        clock.instant = AFTER_ALL_DUE
        tickets = {
            name: await deadline_world.build_ticket(
                _phase_case(name, created_at=_days(offset), **changes)
            )
            for name, offset, changes in (
                ("triage", 20, {"ticket_status": TicketStatus.ANALYSIS}),
                ("submission", 0, {"tracks": (TrackEvidence(),)}),
                (
                    "um",
                    1,
                    {
                        "tracks": (
                            TrackEvidence(delivery_status=DeliveryStatus.IN_PROGRESS),
                        )
                    },
                ),
                (
                    "qa",
                    -10,
                    {"tracks": (TrackEvidence(requests=(RequestEvidence(),)),)},
                ),
                (
                    "release",
                    -9,
                    {"ticket_has_cve": False, "tracks": (TrackEvidence(),)},
                ),
            )
        }
        done = await deadline_world.build_ticket(
            _phase_case(
                "done",
                ticket_status=TicketStatus.RESOLVED,
                tracks=(TrackEvidence(products=(ProductEvidence(released=True),)),),
            )
        )
        no_sla = await deadline_world.build_ticket(
            _phase_case("no-sla", ticket_status=TicketStatus.IGNORED)
        )
        names = ("submission", "qa", "release", "um", "triage")
        ascending = [_sntl(tickets[name]) for name in names]
        nulls = [_sntl(t) for t in sorted([done, no_sla], key=lambda t: t.id)]

        page = await _list(
            db_session,
            sort_by=TicketSortField.CURRENT_DUE_AT,
            sort_order=SortOrder.ASC,
            per_page=100,
        )

        assert [item.ticket_id for item in page.items] == [*ascending, *nulls]
        # The order agrees with the current phase and due dates of each row.
        assert [_row_current_due(item) for item in page.items] == [
            *(_days(days) for days in (18, 20, 21, 22, 23)),
            None,
            None,
        ]
        assert await _order(
            db_session, TicketSortField.CURRENT_DUE_AT, SortOrder.DESC
        ) == [*reversed(ascending), *reversed(nulls)]

    async def test_priority_then_current_due_orders_each_priority_by_current_due(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        """Requirement 16 (ticket-deadlines.md, Current Due Date): `desc`
        lists `P1` first and, within one priority and among the Tickets
        without one, the earliest current due date first, so a past date
        comes before a future one, with `null` last; `asc` reverses both
        keys and keeps `null` last at both levels. The Tickets are `New`
        on the 30-day tier, so the current due date is `triage_due_at`,
        `created_at` + 3 days; an `Ignored` Ticket and the `None` severity
        label have none. Within every group the creation order, and
        therefore the internal tie-breaker, differs from the expected
        order in both directions."""
        clock.instant = CREATED_AT
        p1_past = await ticket_factory(
            priority_auto=TicketPriority.P1.value, created_at=_days(-10)
        )
        p1_future = await ticket_factory(
            priority_auto=TicketPriority.P4.value,
            priority_override=TicketPriority.P1.value,
            created_at=_days(2),
        )
        p1_without_due = await ticket_factory(
            priority_auto=TicketPriority.P1.value,
            status=TicketStatus.IGNORED.value,
            created_at=_days(-20),
        )
        p2 = await ticket_factory(
            priority_auto=TicketPriority.P2.value, created_at=_days(-1)
        )
        p3_past = await ticket_factory(
            priority_auto=TicketPriority.P3.value, created_at=_days(-5)
        )
        p3_future = await ticket_factory(
            priority_auto=TicketPriority.P3.value, created_at=_days(0)
        )
        p4 = await ticket_factory(
            priority_auto=TicketPriority.P4.value, created_at=_days(4)
        )
        unprioritized_past = await ticket_factory(created_at=_days(-8))
        unprioritized_future = await ticket_factory(created_at=_days(1))
        unprioritized_without_due = await ticket_factory(
            severity_manual=Severity.NONE.value, created_at=_days(-30)
        )
        descending = [
            p1_past,
            p1_future,
            p1_without_due,
            p2,
            p3_past,
            p3_future,
            p4,
            unprioritized_past,
            unprioritized_future,
            unprioritized_without_due,
        ]
        ascending = [
            p4,
            p3_future,
            p3_past,
            p2,
            p1_future,
            p1_past,
            p1_without_due,
            unprioritized_future,
            unprioritized_past,
            unprioritized_without_due,
        ]
        sort_by = TicketSortField.PRIORITY_THEN_CURRENT_DUE

        page = await _list(db_session, sort_by=sort_by, per_page=100)

        assert [item.ticket_id for item in page.items] == [_sntl(t) for t in descending]
        # The order agrees with the priority and current due date of each row.
        assert [(item.priority, _row_current_due(item)) for item in page.items] == [
            (TicketPriority.P1, _days(-7)),
            (TicketPriority.P1, _days(5)),
            (TicketPriority.P1, None),
            (TicketPriority.P2, _days(2)),
            (TicketPriority.P3, _days(-2)),
            (TicketPriority.P3, _days(3)),
            (TicketPriority.P4, _days(7)),
            (None, _days(-5)),
            (None, _days(4)),
            (None, None),
        ]
        assert await _order(db_session, sort_by, SortOrder.ASC) == [
            _sntl(t) for t in ascending
        ]
        # The order holds across pages and composes with the filters.
        pages = [
            await _list(db_session, sort_by=sort_by, page=n, per_page=2)
            for n in range(1, 6)
        ]
        assert [item.ticket_id for p in pages for item in p.items] == [
            _sntl(t) for t in descending
        ]
        assert {p.total for p in pages} == {10}
        assert await _ids(db_session, sort_by=sort_by, status=[TicketStatus.NEW]) == [
            _sntl(t) for t in descending if t is not p1_without_due
        ]

    async def test_current_due_date_uses_the_current_phase_at_the_one_instant(
        self, db_session: AsyncSession, clock: Clock, deadline_world: DeadlineWorld
    ) -> None:
        """The order and the rows use the one evaluation instant. On the UTC
        date 2026-03-28 the only Product of the lifecycle Ticket is in
        General Support, so its current phase is `submission`, due
        2026-03-28T14:37Z, before the other Ticket's (2026-03-29T14:37Z).
        From 2026-03-29 the Product is `eol`, its track opens no phase, the
        `Analyzed` Ticket is `done`, and it sorts last."""
        lifecycle = await deadline_world.build(
            _overdue_track_case(
                "lifecycle", ticket_status=TicketStatus.ANALYZED, products=()
            )
        )
        product = await deadline_world.factory("product_factory")(
            general_support_end_date=date(2026, 3, 28)
        )
        await deadline_world.factory("ticket_package_product_factory")(
            ticket_package_track_id=lifecycle.track.id, product_id=product.id
        )
        later = await deadline_world.build_ticket(
            _phase_case("later", created_at=_days(1), tracks=(TrackEvidence(),))
        )
        sort: dict[str, Any] = {
            "sort_by": TicketSortField.CURRENT_DUE_AT,
            "sort_order": SortOrder.ASC,
        }

        clock.instant = datetime(2026, 3, 28, 23, 0, tzinfo=UTC)
        before = await _list(db_session, **sort)
        clock.instant = datetime(2026, 3, 29, 0, 30, tzinfo=UTC)
        after = await _list(db_session, **sort)

        assert [item.ticket_id for item in before.items] == [
            _sntl(lifecycle.ticket),
            _sntl(later),
        ]
        assert before.items[0].current_phase.phase is CurrentPhase.SUBMISSION
        assert [item.ticket_id for item in after.items] == [
            _sntl(later),
            _sntl(lifecycle.ticket),
        ]
        assert after.items[1].current_phase.phase is CurrentPhase.DONE

    @pytest.mark.parametrize("sort_order", list(SortOrder))
    @pytest.mark.parametrize(
        "sort_by",
        [
            TicketSortField.SEVERITY,
            TicketSortField.PRIORITY,
            TicketSortField.STATUS,
            TicketSortField.CREATED_AT,
            TicketSortField.TRIAGE_DUE_AT,
            TicketSortField.CURRENT_DUE_AT,
            TicketSortField.PRIORITY_THEN_CURRENT_DUE,
            TicketSortField.COORDINATED_RELEASE_AT,
        ],
    )
    async def test_equal_keys_page_deterministically_by_internal_id(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        sort_by: TicketSortField,
        sort_order: SortOrder,
    ) -> None:
        """Equal primary keys are tie-broken by `Ticket.id` in the requested
        direction: paging one row at a time neither repeats nor skips."""
        tickets = [
            await ticket_factory(
                severity_manual=Severity.HIGH.value,
                priority_auto=TicketPriority.P2.value,
                created_at=CREATED_AT,
            )
            for _ in range(5)
        ]
        expected = [
            _sntl(t)
            for t in sorted(
                tickets,
                key=lambda ticket: ticket.id,
                reverse=sort_order is SortOrder.DESC,
            )
        ]

        pages = [
            await _list(
                db_session, sort_by=sort_by, sort_order=sort_order, page=n, per_page=1
            )
            for n in range(1, 6)
        ]

        assert [page.items[0].ticket_id for page in pages] == expected
        assert {page.total for page in pages} == {5}


@pytest.mark.integration
class TestPagination:
    async def test_total_is_computed_before_slicing(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        tickets = [
            await ticket_factory(created_at=CREATED_AT + timedelta(minutes=n))
            for n in range(5)
        ]

        page = await _list(db_session, page=2, per_page=2)

        assert page.total == 5
        assert (page.page, page.per_page) == (2, 2)
        assert [item.ticket_id for item in page.items] == [
            _sntl(tickets[2]),
            _sntl(tickets[1]),
        ]

    async def test_page_beyond_the_last_is_empty_with_the_correct_total(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        for _ in range(3):
            await ticket_factory()

        page = await _list(db_session, page=4, per_page=1)

        assert page.items == ()
        assert page.total == 3

    async def test_empty_table_yields_an_empty_page(
        self, db_session: AsyncSession, clock: Clock
    ) -> None:
        page = await _list(db_session)

        assert page == TicketPage(items=(), total=0, page=1, per_page=20)

    @pytest.mark.parametrize(
        ("page", "per_page"), [(0, 20), (-1, 20), (1, 0), (1, 101)]
    )
    async def test_out_of_range_pagination_raises_before_any_query(
        self, page: int, per_page: int
    ) -> None:
        db = AsyncMock(spec=AsyncSession)

        with pytest.raises(ValueError, match="page"):
            await list_tickets(db, caller=ALL_SCOPE, page=page, per_page=per_page)

        db.execute.assert_not_awaited()

    async def test_database_error_propagates(self) -> None:
        db = AsyncMock(spec=AsyncSession)
        failure = OperationalError("SELECT 1", {}, Exception("connection lost"))
        db.execute.side_effect = failure

        with pytest.raises(OperationalError) as excinfo:
            await list_tickets(db, caller=ALL_SCOPE)

        assert excinfo.value is failure


# ---------------------------------------------------------------------------
# Visibility (testing-strategy.md, Ticket Accessibility > list and count)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestVisibility:
    async def test_mixed_visibility_rows_and_total(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        caller_user: User = await user_factory()
        public = await ticket_factory()
        granted = await ticket_factory(is_confidential=True)
        await ticket_access_grant_factory(ticket_id=granted.id, user_id=caller_user.id)
        maintained = await ticket_factory(is_confidential=True)
        package = await ticket_package_factory(ticket_id=maintained.id)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=caller_user.id
        )
        excluded_maintained = await ticket_factory(is_confidential=True)
        excluded = await ticket_package_factory(
            ticket_id=excluded_maintained.id, deleted_at=EXCLUDED_AT
        )
        await ticket_package_maintainer_factory(
            ticket_package_id=excluded.id, user_id=caller_user.id
        )
        hidden = await ticket_factory(is_confidential=True)
        restricted = TicketCaller.authenticated(caller_user.id, Scope.NON_CONFIDENTIAL)
        no_path = TicketCaller.authenticated(uuid.uuid4(), Scope.NON_CONFIDENTIAL)

        expectations = {
            no_path: [public],
            restricted: [public, granted, maintained],
            ALL_SCOPE: [public, granted, maintained, excluded_maintained, hidden],
        }
        for caller, visible in expectations.items():
            page = await _list(db_session, caller, per_page=1)
            assert page.total == len(visible), caller
            assert set(await _ids(db_session, caller)) == _set(visible), caller

    async def test_filters_and_search_apply_only_to_visible_candidates(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        clock.instant = AFTER_TRIAGE_DUE
        hidden = await ticket_factory(
            is_confidential=True,
            severity_manual=Severity.CRITICAL.value,
            created_at=CREATED_AT,
            coordinated_release_at=CREATED_AT,
        )
        await ticket_package_factory(ticket_id=hidden.id, package_name="secret-pkg")

        for filters in (
            {"search": "secret"},
            {"severity": [Severity.CRITICAL]},
            {"overdue": [MilestonePhase.TRIAGE]},
            {"current_phase": [CurrentPhase.TRIAGE]},
            {"is_confidential": True},
            {"coordinated_release_passed": True},
            {"sort_by": TicketSortField.SEVERITY},
            {"sort_by": TicketSortField.COORDINATED_RELEASE_AT},
        ):
            page = await _list(db_session, ROLELESS_CALLER, **filters)
            assert page.items == ()
            assert page.total == 0


# ---------------------------------------------------------------------------
# One statement, one instant, no side effects
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestBoundedRead:
    async def test_one_statement_regardless_of_page_size(
        self,
        db_session: AsyncSession,
        clock: Clock,
        ticket_factory: Factory,
        user_factory: Factory,
        cve_factory: Factory,
        cve_external_identifier_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        """No per-row loading: every page size runs exactly one statement
        (fan-out through packages, maintainers, and external IDs)."""
        for index in range(12):
            assignee = await user_factory()
            cve = await cve_factory()
            ticket = await ticket_factory(cve_id=cve.id, assignee_id=assignee.id)
            await cve_external_identifier_factory(cve_id=cve.id)
            for name in ("a", "b"):
                package = await ticket_package_factory(
                    ticket_id=ticket.id, package_name=f"{name}-{index}"
                )
                await ticket_package_maintainer_factory(
                    ticket_package_id=package.id, user_id=assignee.id
                )

        counts = []
        for per_page in (1, 5, 12):
            with _StatementRecorder(db_session) as recorder:
                page = await _list(db_session, search="-", per_page=per_page)
            assert page.total == 12
            assert len(page.items) == per_page
            counts.append(len(recorder.statements))

        assert counts == [1, 1, 1]

    async def test_one_instant_is_captured_per_list(
        self, db_session: AsyncSession, clock: Clock, ticket_factory: Factory
    ) -> None:
        await ticket_factory()

        await _list(
            db_session,
            overdue=list(MilestonePhase),
            current_phase=list(CurrentPhase),
            coordinated_release_passed=False,
            sort_by=TicketSortField.TRIAGE_DUE_AT,
        )

        assert len(clock.calls) == 1

    async def test_list_writes_no_row_and_creates_no_event(
        self,
        db_session: AsyncSession,
        clock: Clock,
        deadline_world: DeadlineWorld,
    ) -> None:
        """Requirement 11: listing, filtering, and sorting by deadlines and
        the current phase only read; nothing is persisted and no audit
        event is created."""
        clock.instant = AFTER_ALL_DUE
        persisted = await deadline_world.build(_overdue_track_case("side-effects"))
        snapshot = select(
            Ticket.status,
            Ticket.updated_at,
            Ticket.priority_auto,
            Ticket.assignee_id,
        ).where(Ticket.id == persisted.ticket.id)
        before = (await db_session.execute(snapshot)).one()

        with _StatementRecorder(db_session) as recorder:
            page = await _list(
                db_session,
                overdue=list(MilestonePhase),
                current_phase=list(CurrentPhase),
                sort_by=TicketSortField.SUBMISSION_DUE_AT,
            )

        after = (await db_session.execute(snapshot)).one()
        events = await db_session.scalar(
            select(func.count()).select_from(TicketAuditEvent)
        )
        assert [item.ticket_id for item in page.items] == [_sntl(persisted.ticket)]
        assert after == before
        assert events == 0
        assert not db_session.new
        assert not db_session.dirty
        assert [s.lstrip()[:4].upper() for s in recorder.statements] == ["WITH"]


# ---------------------------------------------------------------------------
# Independent-session races (one coherent observation)
# ---------------------------------------------------------------------------

_RACE_PACKAGE = "fictional-list-race"


class _CommittedWorld:
    """Commits fixture rows through an independent session and deletes them
    at teardown in FK-safe order (committed data is not rolled back)."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.ticket_ids: list[uuid.UUID] = []
        self.user_ids: list[uuid.UUID] = []

    async def user(self) -> User:
        user = User(
            username=f"fictional.list.{uuid.uuid4().hex[:10]}",
            email=f"list.{uuid.uuid4().hex[:10]}@example.com",
            password_hash="$2b$12$" + "a" * 53,
        )
        self.session.add(user)
        await self.session.commit()
        self.user_ids.append(user.id)
        return user

    async def ticket(
        self, *, is_confidential: bool, maintainer: User | None = None
    ) -> tuple[Ticket, TicketPackage]:
        ticket = Ticket(is_confidential=is_confidential)
        self.session.add(ticket)
        await self.session.flush()
        self.ticket_ids.append(ticket.id)
        package = TicketPackage(ticket_id=ticket.id, package_name=_RACE_PACKAGE)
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
        tracks = select(TicketPackageTrack.id).where(
            TicketPackageTrack.ticket_package_id.in_(packages)
        )
        for statement in (
            delete(TicketPackageProduct).where(
                TicketPackageProduct.ticket_package_track_id.in_(tracks)
            ),
            delete(TicketPackageTrack).where(
                TicketPackageTrack.ticket_package_id.in_(packages)
            ),
            delete(TicketPackageMaintainer).where(
                TicketPackageMaintainer.ticket_package_id.in_(packages)
            ),
            delete(TicketPackage).where(TicketPackage.ticket_id.in_(self.ticket_ids)),
            delete(TicketAccessGrant).where(
                TicketAccessGrant.ticket_id.in_(self.ticket_ids)
            ),
            delete(Ticket).where(Ticket.id.in_(self.ticket_ids)),
            delete(UserRole).where(UserRole.user_id.in_(self.user_ids)),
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


async def _race_page(reader: AsyncSession, caller: TicketCaller) -> TicketPage:
    return await list_tickets(reader, caller=caller, search=_RACE_PACKAGE)


@pytest.mark.integration
class TestListRaces:
    """Session R lists once (the access decision a split implementation
    would reuse), session W commits a visibility change, and R lists
    again on the same connection. The list is one statement, so R's rows
    and total both reflect the committed change; no row selected after
    access was lost is returned and the count never disagrees with the
    page."""

    async def test_confidentiality_set_between_lists(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        user = await committed_world.user()
        ticket, _ = await committed_world.ticket(is_confidential=False)
        await committed_world.ticket(is_confidential=False)
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)

        assert (await _race_page(reader, caller)).total == 2
        await _commit(
            writer,
            update(Ticket).where(Ticket.id == ticket.id).values(is_confidential=True),
        )
        after = await _race_page(reader, caller)

        assert after.total == 1 == len(after.items)
        assert _sntl(ticket) not in {item.ticket_id for item in after.items}

    async def test_grant_revoked_between_lists(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        user = await committed_world.user()
        granter = await committed_world.user()
        ticket, _ = await committed_world.ticket(is_confidential=True)
        await committed_world.grant(ticket, user, granter)
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)

        assert [i.ticket_id for i in (await _race_page(reader, caller)).items] == [
            _sntl(ticket)
        ]
        await _commit(
            writer,
            delete(TicketAccessGrant).where(TicketAccessGrant.ticket_id == ticket.id),
        )

        assert await _race_page(reader, caller) == TicketPage(
            items=(), total=0, page=1, per_page=20
        )

    async def test_last_maintained_package_excluded_between_lists(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        user = await committed_world.user()
        ticket, package = await committed_world.ticket(
            is_confidential=True, maintainer=user
        )
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)

        assert (await _race_page(reader, caller)).total == 1
        await _commit(
            writer,
            update(TicketPackage)
            .where(TicketPackage.id == package.id)
            .values(deleted_at=datetime.now(UTC)),
        )
        after = await list_tickets(reader, caller=caller)

        assert _sntl(ticket) not in {item.ticket_id for item in after.items}
        assert after.total == len(after.items)

    async def test_visibility_acquired_between_lists_is_observed_whole(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        user = await committed_world.user()
        granter = await committed_world.user()
        ticket, _ = await committed_world.ticket(is_confidential=True)
        reader = await db_session_factory()
        writer = await db_session_factory()
        caller = TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)

        assert (await _race_page(reader, caller)).total == 0
        writer.add(
            TicketAccessGrant(
                ticket_id=ticket.id, user_id=user.id, granted_by_id=granter.id
            )
        )
        await _commit(
            writer,
            update(Ticket)
            .where(Ticket.id == ticket.id)
            .values(severity_manual=Severity.HIGH.value),
        )
        after = await _race_page(reader, caller)

        assert after.total == 1
        (item,) = after.items
        assert item.ticket_id == _sntl(ticket)
        assert item.severity is Severity.HIGH
        assert item.package_names == (_RACE_PACKAGE,)

    async def test_concurrent_role_change_does_not_alter_the_resolved_caller(
        self,
        committed_world: _CommittedWorld,
        db_session_factory: Callable[[], Awaitable[AsyncSession]],
    ) -> None:
        """The service consumes the request-resolved scope: a role removal
        committed during the request does not narrow its visibility; the
        next request's newly resolved caller is narrowed."""
        user = await committed_world.user()
        committed_world.session.add(
            UserRole(user_id=user.id, role=Role.VULNERABILITY_ANALYST.value)
        )
        await committed_world.session.commit()
        ticket, _ = await committed_world.ticket(is_confidential=True)
        reader = await db_session_factory()
        writer = await db_session_factory()
        in_flight = TicketCaller.authenticated(user.id, Scope.ALL)

        await _commit(writer, delete(UserRole).where(UserRole.user_id == user.id))

        assert [i.ticket_id for i in (await _race_page(reader, in_flight)).items] == [
            _sntl(ticket)
        ]
        next_request = TicketCaller.authenticated(user.id, Scope.NON_CONFIDENTIAL)
        assert (await _race_page(reader, next_request)).total == 0
