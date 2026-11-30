"""End-to-end tests for the Ticket list endpoint (`GET /api/v1/tickets`).

See docs/features/tickets/tickets.md (List Tickets, Response Schemas >
TicketSummary, CVESummary, UserSummary), docs/features/tickets/
ticket-priority.md (API Surface; Testing Requirement 9),
docs/features/tickets/ticket-deadlines.md (Ticket-Level Overdue Filter,
Ticket Current Phase, Sorting, API Surface), docs/api-spec.md (Authentication and
Authorization, Query Parameter Length Limit, Undeclared Query
Parameters, Pagination, Enum Filter Validation, Sort Parameter
Validation, Response Format), and docs/features/platform/
testing-strategy.md (API Endpoints; Ticket Accessibility). Search,
filter, sort, fan-out, N+1, evaluation-instant, and independent-session
race coverage lives in tests/test_services/test_ticket_list.py; these
tests cover the HTTP contract.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1 import tickets as route
from app.core.enums import (
    CurrentPhase,
    ExploitationEvidenceKind,
    ExploitationLevel,
    MilestonePhase,
    MilestoneStatus,
    Role,
    Severity,
    SortOrder,
    TicketIgnoreReason,
    TicketPriority,
    TicketSortField,
    TicketStatus,
)
from app.core.identifiers import format_ticket_id
from app.main import app
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.user import User
from app.models.user_role import UserRole
from app.services import ticket_service
from app.services.cve_projection import CNASummaryProjection
from app.services.ticket_deadlines import DueDates, TicketCurrentPhase
from app.services.ticket_priority import ExploitationEvidence
from app.services.ticket_service import (
    CVESummaryProjection,
    PriorityBasisProjection,
    TicketPage,
    TicketSummaryProjection,
    TicketUserProjection,
)

Factory = Callable[..., Awaitable[Any]]

_PATH = "/api/v1/tickets"
_UNAUTHENTICATED = {
    "code": "AUTH_NOT_AUTHENTICATED",
    "detail": "Authentication required",
}
_CREATED_AT = datetime(2026, 3, 10, 14, 37, 21, tzinfo=UTC)
_UPDATED_AT = datetime(2026, 3, 10, 16, 0, tzinfo=UTC)
_NOW = datetime(2026, 3, 11, 12, 0, tzinfo=UTC)
_DUE_FIELDS = (
    "triage_due_at",
    "submission_due_at",
    "um_due_at",
    "qa_due_at",
    "release_due_at",
)
_TICKET_SUMMARY_FIELDS = {
    "ticket_id",
    "status",
    "ignore_reason",
    "severity",
    "priority",
    "priority_automatic",
    "priority_override",
    "priority_override_by",
    "priority_override_at",
    "priority_automatic_basis",
    "assignee",
    "title",
    "cve",
    "duplicate_of_ticket_id",
    "is_confidential",
    "coordinated_release_at",
    *_DUE_FIELDS,
    "current_phase",
    "current_phase_milestone",
    "package_names",
    "created_at",
    "updated_at",
}


def _sntl(ticket: Ticket) -> str:
    return format_ticket_id(ticket.sequence_id)


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


@pytest.fixture
def authenticated_user(
    _authenticated_user_and_client: tuple[User, AsyncClient],
) -> User:
    """The role-less `User` behind `authenticated_client`."""
    return _authenticated_user_and_client[0]


@pytest.fixture
def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    calls: list[datetime] = []

    def now() -> datetime:
        calls.append(_NOW)
        return _NOW

    monkeypatch.setattr(ticket_service, "_utc_now", now)
    return calls


async def _ids(client: AsyncClient, **params: Any) -> list[str]:
    response = await client.get(_PATH, params={"per_page": 100, **params})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["meta"]["total"] == len(body["data"])
    return [item["ticket_id"] for item in body["data"]]


@pytest.mark.e2e
class TestListEndpoint:
    async def test_returns_the_paginated_summary_envelope_in_the_wire_format(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        cve_factory: Factory,
        user_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        # A bot assignee proves the marker comes from the current User row.
        assignee: User = await user_factory(
            username="fictional.analyst", full_name="Fictional Analyst", bot=True
        )
        cve = await cve_factory(
            cve_id="CVE-2099-50001",
            title="Fictional title",
            description=None,
            severity=Severity.CRITICAL.value,
        )
        # Critical without exploitation evidence is the P2 cell.
        ticket: Ticket = await ticket_factory(
            cve_id=cve.id,
            assignee_id=assignee.id,
            status=TicketStatus.ANALYSIS.value,
            priority_auto=TicketPriority.P2.value,
            created_at=_CREATED_AT,
            updated_at=_UPDATED_AT,
        )
        await ticket_package_factory(ticket_id=ticket.id, package_name="openssl-3")
        await ticket_package_factory(ticket_id=ticket.id, package_name="curl")

        response = await authenticated_client.get(_PATH)

        assert response.status_code == 200
        body = response.json()
        assert body["meta"] == {"total": 1, "page": 1, "per_page": 20}
        (item,) = body["data"]
        assert set(item) == _TICKET_SUMMARY_FIELDS
        assert item == {
            "ticket_id": _sntl(ticket),
            "status": "analysis",
            "ignore_reason": None,
            "severity": "critical",
            "priority": "p2",
            "priority_automatic": "p2",
            "priority_override": None,
            "priority_override_by": None,
            "priority_override_at": None,
            "priority_automatic_basis": {
                "severity": "critical",
                "exploitation": "unknown",
                "evidence": [],
            },
            "assignee": {
                "id": str(assignee.id),
                "username": "fictional.analyst",
                "full_name": "Fictional Analyst",
                "active": True,
                "bot": True,
                "avatar_url": None,
            },
            "title": None,
            "cve": {
                "cve_id": "CVE-2099-50001",
                "title": "Fictional title",
                "cna": None,
            },
            "duplicate_of_ticket_id": None,
            "is_confidential": False,
            "coordinated_release_at": None,
            # 30-day tier: +3/+18/+21/+30/+30 days (ticket-deadlines.md).
            "triage_due_at": _iso(_CREATED_AT + timedelta(days=3)),
            "submission_due_at": _iso(_CREATED_AT + timedelta(days=18)),
            "um_due_at": _iso(_CREATED_AT + timedelta(days=21)),
            "qa_due_at": _iso(_CREATED_AT + timedelta(days=30)),
            "release_due_at": _iso(_CREATED_AT + timedelta(days=30)),
            # An `Analysis` Ticket is in Ticket-level triage, not yet due.
            "current_phase": "triage",
            "current_phase_milestone": "pending",
            "package_names": ["curl", "openssl-3"],
            "created_at": _iso(_CREATED_AT),
            "updated_at": _iso(_UPDATED_AT),
        }
        assert len(fixed_clock) == 1

    async def test_null_severity_priority_and_due_dates_serialize_as_null(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        target = await ticket_factory()
        await ticket_factory(
            duplicate_of_id=target.id, severity_manual=Severity.NONE.value
        )

        response = await authenticated_client.get(
            _PATH, params={"status": "duplicated", "severity": "none"}
        )

        (item,) = response.json()["data"]
        assert item["status"] == "duplicated"
        assert item["severity"] == "none"
        assert item["priority"] is None
        assert item["duplicate_of_ticket_id"] == _sntl(target)
        assert {field: item[field] for field in _DUE_FIELDS} == dict.fromkeys(
            _DUE_FIELDS
        )
        assert (item["current_phase"], item["current_phase_milestone"]) == (
            None,
            None,
        )

    async def test_repeatable_filters_parse_wire_values_and_ignore_invalid_ones(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        new = await ticket_factory(
            status=TicketStatus.NEW.value,
            severity_manual=Severity.HIGH.value,
            priority_auto=TicketPriority.P1.value,
        )
        analysis = await ticket_factory(status=TicketStatus.ANALYSIS.value)

        assert set(
            await _ids(authenticated_client, status=["new", "analysis", "bogus"])
        ) == {
            _sntl(new),
            _sntl(analysis),
        }
        assert await _ids(authenticated_client, severity=["high", "HIGH"]) == [
            _sntl(new)
        ]
        assert await _ids(authenticated_client, severity=["unresolved"]) == [
            _sntl(analysis)
        ]
        assert await _ids(authenticated_client, priority=["p1"]) == [_sntl(new)]
        assert await _ids(authenticated_client, priority=["unresolved"]) == [
            _sntl(analysis)
        ]

    @pytest.mark.parametrize(
        "params",
        [
            {"status": "bogus"},
            {"status": "new,analysis"},
            {"status": "New"},
            {"severity": ["unknown", "CRITICAL"]},
            {"priority": "P1"},
            {"overdue": ["release", "late"]},
            {"current_phase": ["null", "Triage", "overdue"]},
            {"ignore_reason": ["Other", "not_for_us", "not_shipped,other"]},
        ],
    )
    async def test_all_invalid_supplied_filter_returns_an_empty_page(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        params: dict[str, Any],
    ) -> None:
        await ticket_factory(
            status=TicketStatus.NEW.value,
            severity_manual=Severity.CRITICAL.value,
            priority_auto=TicketPriority.P1.value,
        )

        response = await authenticated_client.get(_PATH, params=params)

        assert response.status_code == 200
        assert response.json() == {
            "data": [],
            "meta": {"total": 0, "page": 1, "per_page": 20},
        }

    async def test_ignore_reason_filter_parses_reasons_and_serializes_them(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        """tickets.md, List Tickets: repeatable, OR semantics, invalid values
        ignored, and a Ticket that is not `ignored` matches no value; each
        item serializes its `ignore_reason`, `null` outside `ignored`."""
        shipped = await ticket_factory(
            status=TicketStatus.IGNORED.value,
            ignore_reason=TicketIgnoreReason.NOT_SHIPPED.value,
        )
        other = await ticket_factory(
            status=TicketStatus.IGNORED.value,
            ignore_reason=TicketIgnoreReason.OTHER.value,
        )
        active = await ticket_factory(status=TicketStatus.ANALYSIS.value)

        assert set(
            await _ids(
                authenticated_client, ignore_reason=["not_shipped", "other", "x"]
            )
        ) == {_sntl(shipped), _sntl(other)}
        assert await _ids(authenticated_client, ignore_reason=["cve_rejected"]) == []
        response = await authenticated_client.get(
            _PATH, params={"ignore_reason": "not_shipped", "status": "ignored"}
        )
        (item,) = response.json()["data"]
        assert (item["ticket_id"], item["status"], item["ignore_reason"]) == (
            _sntl(shipped),
            "ignored",
            "not_shipped",
        )
        listed = (await authenticated_client.get(_PATH)).json()["data"]
        reasons = {item["ticket_id"]: item["ignore_reason"] for item in listed}
        assert reasons == {
            _sntl(shipped): "not_shipped",
            _sntl(other): "other",
            _sntl(active): None,
        }

    async def test_ignore_reason_cna_policy_lists_the_tickets_of_the_policy(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        """cna.md, A Curated Policy per CNA: analysts review the Tickets
        that the policy ignored with `ignore_reason=cna_policy`."""
        policy = await ticket_factory(
            status=TicketStatus.IGNORED.value,
            ignore_reason=TicketIgnoreReason.CNA_POLICY.value,
        )
        await ticket_factory(
            status=TicketStatus.IGNORED.value,
            ignore_reason=TicketIgnoreReason.OTHER.value,
        )
        await ticket_factory(status=TicketStatus.NEW.value)

        assert await _ids(authenticated_client, ignore_reason=["cna_policy"]) == [
            _sntl(policy)
        ]
        response = await authenticated_client.get(
            _PATH, params={"ignore_reason": "cna_policy"}
        )
        (item,) = response.json()["data"]
        assert (item["status"], item["ignore_reason"]) == ("ignored", "cna_policy")

    async def test_overdue_filter_parses_phases(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        late = datetime(2026, 3, 20, tzinfo=UTC)
        monkeypatch.setattr(ticket_service, "_utc_now", lambda: late)
        overdue = await ticket_factory(created_at=_CREATED_AT)
        await ticket_factory(created_at=late - timedelta(hours=1))

        assert await _ids(authenticated_client, overdue=["triage", "bogus"]) == [
            _sntl(overdue)
        ]

    async def test_current_phase_filter_parses_phases(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        triage = await ticket_factory(status=TicketStatus.NEW.value)
        done = await ticket_factory(status=TicketStatus.RESOLVED.value)
        await ticket_factory(status=TicketStatus.IGNORED.value)

        assert await _ids(authenticated_client, current_phase=["triage", "bogus"]) == [
            _sntl(triage)
        ]
        assert set(
            await _ids(authenticated_client, current_phase=["done", "triage"])
        ) == {_sntl(triage), _sntl(done)}
        assert (
            await _ids(authenticated_client, current_phase="triage", overdue="triage")
            == []
        )

    async def test_assignee_and_maintainer_accept_uuid_username_and_unknown(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        user_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        analyst: User = await user_factory(username="fictional.va")
        assigned = await ticket_factory(assignee_id=analyst.id)
        unassigned = await ticket_factory()
        package = await ticket_package_factory(ticket_id=unassigned.id)
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=analyst.id
        )

        assert await _ids(authenticated_client, assignee=str(analyst.id)) == [
            _sntl(assigned)
        ]
        assert await _ids(authenticated_client, assignee="fictional.va") == [
            _sntl(assigned)
        ]
        assert await _ids(authenticated_client, assignee="none") == [_sntl(unassigned)]
        assert await _ids(authenticated_client, maintainer=str(analyst.id)) == [
            _sntl(unassigned)
        ]
        assert await _ids(authenticated_client, maintainer="fictional.va") == [
            _sntl(unassigned)
        ]
        for params in (
            {"assignee": "unknown.user"},
            {"maintainer": "unknown.user"},
            {"maintainer": "none"},
        ):
            response = await authenticated_client.get(_PATH, params=params)
            assert response.status_code == 200, params
            assert response.json()["meta"]["total"] == 0, params

    async def test_product_and_track_reach_the_service_on_the_same_occurrence(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        product_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_track_factory: Factory,
        ticket_package_product_factory: Factory,
    ) -> None:
        sles = await product_factory(cpe="cpe:/o:example:sles:15:sp6")
        sled = await product_factory(cpe="cpe:/o:example:sled:15:sp6")
        through_update = await ticket_factory()
        package = await ticket_package_factory(ticket_id=through_update.id)
        update = await ticket_package_track_factory(
            ticket_package_id=package.id, reference="SUSE:SLE-15-SP6:Update"
        )
        await ticket_package_product_factory(
            ticket_package_track_id=update.id, product_id=sles.id
        )
        through_git = await ticket_factory()
        package = await ticket_package_factory(ticket_id=through_git.id)
        update = await ticket_package_track_factory(
            ticket_package_id=package.id, reference="SUSE:SLE-15-SP6:Update"
        )
        await ticket_package_product_factory(
            ticket_package_track_id=update.id, product_id=sled.id
        )
        slfo = await ticket_package_track_factory(
            ticket_package_id=package.id, reference="slfo-main", workflow_type="git"
        )
        await ticket_package_product_factory(
            ticket_package_track_id=slfo.id, product_id=sles.id
        )

        assert set(
            await _ids(authenticated_client, product="cpe:/o:example:sles:15:sp6")
        ) == {_sntl(through_update), _sntl(through_git)}
        assert await _ids(authenticated_client, track="slfo-main") == [
            _sntl(through_git)
        ]
        assert await _ids(
            authenticated_client,
            product="cpe:/o:example:sles:15:sp6",
            track="SUSE:SLE-15-SP6:Update",
        ) == [_sntl(through_update)]

    async def test_duplicate_of_ticket_id_lists_the_visible_duplicates(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        """A canonical value is never a `404`: the visibility of the named
        Ticket has no effect, and an unknown value yields an empty page."""
        original = await ticket_factory(is_confidential=True)
        public = await ticket_factory(duplicate_of_id=original.id)
        await ticket_factory(duplicate_of_id=original.id, is_confidential=True)

        response = await authenticated_client.get(
            _PATH, params={"duplicate_of_ticket_id": _sntl(original)}
        )
        assert response.status_code == 200
        body = response.json()
        assert [item["ticket_id"] for item in body["data"]] == [_sntl(public)]
        assert body["data"][0]["status"] == "duplicated"
        assert body["data"][0]["duplicate_of_ticket_id"] == _sntl(original)
        assert body["meta"]["total"] == 1
        for value in (_sntl(public), "SNTL-2147483647"):
            response = await authenticated_client.get(
                _PATH, params={"duplicate_of_ticket_id": value}
            )
            assert response.status_code == 200, value
            assert response.json() == {
                "data": [],
                "meta": {"total": 0, "page": 1, "per_page": 20},
            }, value

    @pytest.mark.parametrize(
        "value",
        [
            "sntl-42",
            " SNTL-42",
            "SNTL-42 ",
            "SNTL-0",
            "SNTL-0042",
            "SNTL--42",
            "SNTL-2147483648",
            "SNTL-",
            "42",
            "",
            "01994c20-7c00-7000-8000-000000000002",
            "SNTL-" + "4" * 496,
        ],
    )
    async def test_malformed_duplicate_of_ticket_id_returns_422(
        self,
        authenticated_client: AsyncClient,
        value: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        spy = AsyncMock()
        monkeypatch.setattr(ticket_service, "list_tickets", spy)

        response = await authenticated_client.get(
            _PATH, params={"duplicate_of_ticket_id": value}
        )

        assert response.status_code == 422
        body = response.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert [error["loc"] for error in body["errors"]] == [
            ["query", "duplicate_of_ticket_id"]
        ]
        spy.assert_not_awaited()

    async def test_embargo_filters_and_crd_sort_reach_the_service(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        user_role_factory: Factory,
    ) -> None:
        """tickets.md (List Tickets > Embargo filters): both boolean values
        of each filter and the CRD sort over HTTP, against the server's one
        evaluation instant. The creation order differs from the CRD order,
        so a sort that falls back to `created_at` fails."""
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
        )
        # One creation instant before every CRD: equal `created_at` keys,
        # so only the CRD sort can produce the expected order.
        created_at = _NOW - timedelta(days=30)
        coming = await ticket_factory(
            is_confidential=True,
            coordinated_release_at=_NOW + timedelta(days=1),
            created_at=created_at,
        )
        passed = await ticket_factory(
            is_confidential=True,
            coordinated_release_at=_NOW - timedelta(days=1),
            created_at=created_at,
        )
        without_crd = await ticket_factory(is_confidential=True, created_at=created_at)
        retained = await ticket_factory(
            coordinated_release_at=_NOW - timedelta(days=2), created_at=created_at
        )

        assert set(await _ids(authenticated_client, is_confidential="true")) == {
            _sntl(t) for t in (passed, coming, without_crd)
        }
        assert await _ids(authenticated_client, is_confidential="false") == [
            _sntl(retained)
        ]
        assert await _ids(authenticated_client, coordinated_release_passed="true") == [
            _sntl(passed)
        ]
        assert set(
            await _ids(authenticated_client, coordinated_release_passed="false")
        ) == {_sntl(t) for t in (coming, without_crd, retained)}

        response = await authenticated_client.get(
            _PATH,
            params={
                "is_confidential": "true",
                "sort_by": "coordinated_release_at",
                "sort_order": "asc",
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert [
            (item["ticket_id"], item["coordinated_release_at"]) for item in body["data"]
        ] == [
            (_sntl(passed), _iso(_NOW - timedelta(days=1))),
            (_sntl(coming), _iso(_NOW + timedelta(days=1))),
            (_sntl(without_crd), None),
        ]
        assert body["meta"]["total"] == 3

    async def test_search_and_sort_reach_the_service(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        first = await ticket_factory(sequence_id=42, created_at=_CREATED_AT)
        second = await ticket_factory(
            sequence_id=420, created_at=_CREATED_AT + timedelta(hours=1)
        )
        await ticket_factory(sequence_id=1042)

        assert await _ids(
            authenticated_client, search=" sntl-42 ", sort_by="created_at"
        ) == [
            _sntl(second),
            _sntl(first),
        ]
        assert await _ids(
            authenticated_client, search="42", sort_by="ticket_id", sort_order="asc"
        ) == [_sntl(first), _sntl(second)]

    async def test_summary_returns_the_ticket_title_and_no_description(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        """tickets.md, TicketSummary and Title and Description (No
        description in a list): the Ticket's own `title` is returned as
        stored beside `cve.title`, `null` when absent, and neither the
        Ticket's description nor the CVE's is part of the row, although
        both are stored; a title search through the query parameter
        matches either title, never a description."""
        cve = await cve_factory(
            cve_id="CVE-2099-50002",
            title="Fictional CVE title",
            description="Fictional CVE description",
        )
        texted: Ticket = await ticket_factory(
            cve_id=cve.id,
            title=" Fictional Ticket title ",
            description="Fictional Ticket description\n",
        )
        plain: Ticket = await ticket_factory()

        response = await authenticated_client.get(
            _PATH, params={"search": "ticket TITLE"}
        )
        everything = await authenticated_client.get(_PATH, params={"per_page": 100})

        assert response.status_code == 200
        (item,) = response.json()["data"]
        assert (item["ticket_id"], item["title"]) == (
            _sntl(texted),
            " Fictional Ticket title ",
        )
        assert "description" not in item
        assert item["cve"] == {
            "cve_id": "CVE-2099-50002",
            "title": "Fictional CVE title",
            "cna": None,
        }
        by_id = {i["ticket_id"]: i for i in everything.json()["data"]}
        assert by_id[_sntl(plain)]["title"] is None
        assert await _ids(authenticated_client, search="cve title") == [_sntl(texted)]
        assert await _ids(authenticated_client, search="description") == []

    async def test_page_beyond_the_last_is_empty_with_the_correct_total(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        for _ in range(3):
            await ticket_factory()

        response = await authenticated_client.get(
            _PATH, params={"page": 3, "per_page": 2}
        )

        assert response.status_code == 200
        assert response.json() == {
            "data": [],
            "meta": {"total": 3, "page": 3, "per_page": 2},
        }

    @pytest.mark.parametrize(
        ("params", "field"),
        [
            ({"page": 0}, "page"),
            ({"page": "x"}, "page"),
            ({"per_page": 0}, "per_page"),
            ({"per_page": 101}, "per_page"),
            ({"sort_by": "title"}, "sort_by"),
            ({"sort_by": "Created_At"}, "sort_by"),
            ({"sort_order": "up"}, "sort_order"),
            ({"search": "x" * 501}, "search"),
            ({"assignee": "x" * 501}, "assignee"),
            ({"maintainer": "x" * 501}, "maintainer"),
            ({"product": "x" * 501}, "product"),
            ({"track": "x" * 501}, "track"),
            ({"product": "cpe:/o:example\x00"}, "product"),
            ({"track": "slfo-main\x00"}, "track"),
            ({"status": ["new", "x" * 501]}, "status"),
            ({"ignore_reason": ["other", "x" * 501]}, "ignore_reason"),
            ({"is_confidential": "maybe"}, "is_confidential"),
            ({"coordinated_release_passed": "2"}, "coordinated_release_passed"),
        ],
    )
    async def test_invalid_pagination_sort_and_length_return_422(
        self,
        authenticated_client: AsyncClient,
        params: dict[str, Any],
        field: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        spy = AsyncMock()
        monkeypatch.setattr(ticket_service, "list_tickets", spy)

        response = await authenticated_client.get(_PATH, params=params)

        assert response.status_code == 422
        body = response.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert [error["loc"] for error in body["errors"]] == [["query", field]]
        spy.assert_not_awaited()

    async def test_limits_accept_boundary_values(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        await ticket_factory()

        response = await authenticated_client.get(
            _PATH, params={"per_page": 100, "search": "x" * 500, "page": 1}
        )

        assert response.status_code == 200
        assert response.json()["meta"] == {"total": 0, "page": 1, "per_page": 100}

    async def test_undeclared_query_parameters_are_ignored(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        ticket = await ticket_factory()

        response = await authenticated_client.get(
            _PATH,
            params={"evaluation_date": "2020-01-01", "caller": "x", "q": "y" * 600},
        )

        assert response.status_code == 200
        assert [item["ticket_id"] for item in response.json()["data"]] == [
            _sntl(ticket)
        ]

    async def test_every_sort_field_and_order_is_accepted(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
    ) -> None:
        await ticket_factory()

        for sort_by in TicketSortField:
            for sort_order in SortOrder:
                response = await authenticated_client.get(
                    _PATH,
                    params={"sort_by": sort_by.value, "sort_order": sort_order.value},
                )
                assert response.status_code == 200, (sort_by, sort_order)
                assert response.json()["meta"]["total"] == 1


@pytest.mark.e2e
class TestAuthenticationAndVisibility:
    async def test_request_without_credential_returns_401_before_the_query(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spy = AsyncMock()
        monkeypatch.setattr(ticket_service, "list_tickets", spy)

        response = await client.get(_PATH)

        assert response.status_code == 401
        assert response.json() == _UNAUTHENTICATED
        spy.assert_not_awaited()

    async def test_invalid_credential_returns_401_before_the_query(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spy = AsyncMock()
        monkeypatch.setattr(ticket_service, "list_tickets", spy)

        response = await client.get(
            _PATH, headers={"Authorization": "Bearer invalid-token"}
        )

        assert response.status_code == 401
        assert response.json() == _UNAUTHENTICATED
        spy.assert_not_awaited()

    async def test_mixed_visibility_rows_and_total(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        user_role_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        """The role-less caller first holds no grant or maintainership, then
        gains both, then the `all` scope of a role."""
        public = await ticket_factory()
        granted = await ticket_factory(is_confidential=True)
        maintained = await ticket_factory(is_confidential=True)
        package = await ticket_package_factory(ticket_id=maintained.id)
        excluded_maintained = await ticket_factory(is_confidential=True)
        excluded = await ticket_package_factory(
            ticket_id=excluded_maintained.id, deleted_at=_NOW
        )
        hidden = await ticket_factory(is_confidential=True)

        assert await _ids(authenticated_client) == [_sntl(public)]
        await ticket_access_grant_factory(
            ticket_id=granted.id, user_id=authenticated_user.id
        )
        await ticket_package_maintainer_factory(
            ticket_package_id=package.id, user_id=authenticated_user.id
        )
        await ticket_package_maintainer_factory(
            ticket_package_id=excluded.id, user_id=authenticated_user.id
        )
        assert set(await _ids(authenticated_client)) == {
            _sntl(public),
            _sntl(granted),
            _sntl(maintained),
        }
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
        )
        assert set(await _ids(authenticated_client)) == {
            _sntl(t) for t in (public, granted, maintained, excluded_maintained, hidden)
        }

    async def test_access_lost_before_the_protected_selection_is_not_listed(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        ticket_access_grant_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Caller resolution happened before the grant is revoked; the one
        protected selection alone decides rows and total."""
        target = await ticket_factory(is_confidential=True)
        await ticket_access_grant_factory(
            ticket_id=target.id, user_id=authenticated_user.id
        )
        original = ticket_service.list_tickets

        async def _revoke_then_list(db: AsyncSession, **kwargs: Any) -> TicketPage:
            await db.execute(
                delete(TicketAccessGrant).where(
                    TicketAccessGrant.ticket_id == target.id
                )
            )
            return await original(db, **kwargs)

        monkeypatch.setattr(ticket_service, "list_tickets", _revoke_then_list)

        response = await authenticated_client.get(_PATH)

        assert response.status_code == 200
        assert response.json()["data"] == []
        assert response.json()["meta"]["total"] == 0

    async def test_role_removed_during_the_request_applies_to_the_next_request(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        fixed_clock: list[datetime],
        ticket_factory: Factory,
        user_role_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        target = await ticket_factory(is_confidential=True)
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
        )
        original = ticket_service.list_tickets

        async def _remove_role_then_list(db: AsyncSession, **kwargs: Any) -> TicketPage:
            await db.execute(
                delete(UserRole).where(UserRole.user_id == authenticated_user.id)
            )
            return await original(db, **kwargs)

        monkeypatch.setattr(ticket_service, "list_tickets", _remove_role_then_list)
        in_flight = await _ids(authenticated_client)
        monkeypatch.setattr(ticket_service, "list_tickets", original)
        next_request = await _ids(authenticated_client)

        assert in_flight == [_sntl(target)]
        assert next_request == []


@pytest.mark.unit
class TestSerializer:
    def test_summary_serializes_lowercase_values_and_expanded_due_dates(
        self,
    ) -> None:
        due = DueDates(
            triage=_CREATED_AT,
            submission=_CREATED_AT + timedelta(days=1),
            um=_CREATED_AT + timedelta(days=2),
            qa=_CREATED_AT + timedelta(days=3),
            release=_CREATED_AT + timedelta(days=3),
        )
        serialized = route.serialize_ticket_summary(
            TicketSummaryProjection(
                ticket_id="SNTL-1",
                status=TicketStatus.ANALYZED,
                ignore_reason=None,
                severity=Severity.LOW,
                priority=TicketPriority.P4,
                priority_automatic=TicketPriority.P3,
                priority_override=TicketPriority.P4,
                priority_override_by=TicketUserProjection(
                    id=uuid.UUID(int=2),
                    username="fictional.lead",
                    full_name="Fictional Lead",
                    active=True,
                    bot=True,
                    avatar_url=None,
                ),
                priority_override_at=_UPDATED_AT,
                priority_basis=PriorityBasisProjection(
                    severity=Severity.LOW,
                    exploitation=ExploitationLevel.ACTIVE,
                    evidence=(
                        ExploitationEvidence(
                            ExploitationEvidenceKind.SSVC_EXPLOITATION, "active"
                        ),
                    ),
                ),
                assignee=TicketUserProjection(
                    id=uuid.UUID(int=1),
                    username="fictional.user",
                    full_name=None,
                    active=False,
                    bot=False,
                    avatar_url=None,
                ),
                title=None,
                cve=CVESummaryProjection(
                    cve_id="CVE-2099-1",
                    title=None,
                    cna=CNASummaryProjection(org_id=uuid.UUID(int=3), name=None),
                ),
                duplicate_of_ticket_id=None,
                is_confidential=True,
                coordinated_release_at=_NOW,
                due_dates=due,
                current_phase=TicketCurrentPhase(
                    phase=CurrentPhase.UM, milestone=MilestoneStatus.OVERDUE
                ),
                package_names=("a", "b"),
                created_at=_CREATED_AT,
                updated_at=_UPDATED_AT,
            )
        )

        assert (serialized.status, serialized.severity, serialized.priority) == (
            "analyzed",
            "low",
            "p4",
        )
        assert (serialized.priority_automatic, serialized.priority_override) == (
            "p3",
            "p4",
        )
        assert serialized.priority_override_by is not None
        assert serialized.priority_override_by.model_dump(mode="json") == {
            "id": str(uuid.UUID(int=2)),
            "username": "fictional.lead",
            "full_name": "Fictional Lead",
            "active": True,
            "bot": True,
            "avatar_url": None,
        }
        assert serialized.priority_override_at == _UPDATED_AT
        assert serialized.priority_automatic_basis.model_dump(mode="json") == {
            "severity": "low",
            "exploitation": "active",
            "evidence": [{"kind": "ssvc_exploitation", "value": "active"}],
        }
        assert serialized.um_due_at == due.um
        assert serialized.release_due_at == due.release
        assert (serialized.current_phase, serialized.current_phase_milestone) == (
            "um",
            "overdue",
        )
        assert serialized.package_names == ["a", "b"]
        assert serialized.assignee is not None
        assert serialized.assignee.active is False
        assert serialized.cve is not None
        assert serialized.cve.cve_id == "CVE-2099-1"
        assert serialized.cve.model_dump(mode="json")["cna"] == {
            "org_id": str(uuid.UUID(int=3)),
            "name": None,
        }

    def test_wire_filter_maps_cover_every_domain_member(self) -> None:
        assert set(route._STATUS_FILTER.values()) == set(TicketStatus)
        assert set(route._SEVERITY_FILTER) == {
            "critical",
            "high",
            "medium",
            "low",
            "none",
            "unresolved",
        }
        assert route._SEVERITY_FILTER["unresolved"] is None
        assert set(route._PRIORITY_FILTER) == {"p1", "p2", "p3", "p4", "unresolved"}
        assert route._PRIORITY_FILTER["unresolved"] is None
        assert set(route._OVERDUE_FILTER) == {"triage", "submission", "um", "qa"}
        assert set(route._OVERDUE_FILTER.values()) == set(MilestonePhase)
        assert set(route._CURRENT_PHASE_FILTER) == {
            "triage",
            "submission",
            "um",
            "qa",
            "done",
        }
        assert set(route._CURRENT_PHASE_FILTER.values()) == set(CurrentPhase)
        assert route._IGNORE_REASON_FILTER == {
            "not_shipped": TicketIgnoreReason.NOT_SHIPPED,
            "cve_rejected": TicketIgnoreReason.CVE_REJECTED,
            "cna_policy": TicketIgnoreReason.CNA_POLICY,
            "other": TicketIgnoreReason.OTHER,
        }


@pytest.mark.unit
class TestOpenApiContract:
    def _operation(self) -> dict[str, Any]:
        operation: dict[str, Any] = app.openapi()["paths"][_PATH]["get"]
        return operation

    def _schemas(self) -> dict[str, Any]:
        schemas: dict[str, Any] = app.openapi()["components"]["schemas"]
        return schemas

    def test_declares_exactly_the_specified_query_parameters(self) -> None:
        parameters = self._operation()["parameters"]

        assert {p["name"] for p in parameters if p["in"] == "query"} == {
            "search",
            "status",
            "ignore_reason",
            "cna",
            "assignee",
            "severity",
            "priority",
            "overdue",
            "current_phase",
            "maintainer",
            "product",
            "track",
            "duplicate_of_ticket_id",
            "is_confidential",
            "coordinated_release_passed",
            "page",
            "per_page",
            "sort_by",
            "sort_order",
        }
        assert [p for p in parameters if p["in"] == "path"] == []

    def test_embargo_filters_are_optional_booleans(self) -> None:
        """tickets.md (List Tickets > Embargo filters): published as plain
        booleans, without `null` (docs/api-spec.md, Parameter Nullability)
        and without a default, whose omission applies no filter."""
        parameters = {p["name"]: p for p in self._operation()["parameters"]}

        for name in ("is_confidential", "coordinated_release_passed"):
            schema = parameters[name]["schema"]
            assert parameters[name]["required"] is False, name
            assert schema["type"] == "boolean", name
            assert not {"anyOf", "default", "enum", "maxLength"} & set(schema), name
        description = parameters["coordinated_release_passed"]["description"]
        assert "at or before" in description
        assert "never matches `true`" in description

    def test_duplicate_of_ticket_id_publishes_the_request_body_grammar(self) -> None:
        """tickets.md (List Tickets): the pattern and length bound of the
        request-body `duplicate_of_ticket_id`, and the range of `n` in the
        description (docs/api-spec.md, Published Input Constraints)."""
        parameters = {p["name"]: p for p in self._operation()["parameters"]}
        schema = parameters["duplicate_of_ticket_id"]["schema"]
        body_member = self._schemas()["TicketDuplicateRequest"]["properties"][
            "duplicate_of_ticket_id"
        ]

        assert parameters["duplicate_of_ticket_id"]["required"] is False
        assert schema["type"] == "string"
        assert schema["pattern"] == body_member["pattern"] == "^SNTL-[1-9][0-9]*$"
        assert schema["maxLength"] == body_member["maxLength"] == 15
        assert not {"enum", "items", "default", "anyOf"} & set(schema)
        assert "`n` at most 2147483647" in schema["description"]

    def test_product_and_track_are_single_bounded_strings(self) -> None:
        parameters = {p["name"]: p for p in self._operation()["parameters"]}

        for name in ("product", "track"):
            schema = parameters[name]["schema"]
            assert parameters[name]["required"] is False, name
            assert schema["type"] == "string", name
            assert schema["maxLength"] == 500, name
            assert not {"enum", "pattern", "items", "default"} & set(schema), name

    def test_repeatable_filters_are_arrays(self) -> None:
        parameters = {p["name"]: p for p in self._operation()["parameters"]}

        for name in ("status", "severity", "priority", "overdue", "current_phase"):
            assert parameters[name]["schema"]["type"] == "array", name

    def test_sort_by_enumerates_the_specified_fields(self) -> None:
        parameters = {p["name"]: p for p in self._operation()["parameters"]}
        sort_by = parameters["sort_by"]["schema"]
        enum_schema = (
            self._schemas()[sort_by["$ref"].rsplit("/", 1)[1]]
            if "$ref" in sort_by
            else sort_by
        )

        assert set(enum_schema["enum"]) == {field.value for field in TicketSortField}
        assert sort_by.get("default") == "created_at"

    def test_sort_by_describes_the_current_due_date_sorts(self) -> None:
        """ticket-deadlines.md (Current Due Date): the description states the
        current due date of a `null` current phase with due dates, the
        direction of each key of `priority_then_current_due` under each
        `sort_order`, and that `null` sorts last for each key."""
        parameters = {p["name"]: p for p in self._operation()["parameters"]}
        description = parameters["sort_by"]["description"]

        for fragment in (
            "`current_due_at` (the due date of the Ticket's `current_phase`, "
            "or `release_due_at` when `current_phase` is `null` and the Ticket "
            "has due dates;",
            "`priority_then_current_due` (the effective priority, then the "
            "current due date: `desc` lists `p1` first and, within one "
            "priority, the earliest current due date first; `asc` reverses "
            "both keys)",
            "`null` values sort last in both directions, for each key.",
        ):
            assert fragment in description, fragment

    def test_paginated_envelope_and_summary_fields(self) -> None:
        schemas = self._schemas()
        operation = self._operation()

        assert operation["tags"] == ["Tickets"]
        assert set(schemas["TicketListResponse"]["properties"]) == {"data", "meta"}
        properties = schemas["TicketSummary"]["properties"]
        assert set(properties) == _TICKET_SUMMARY_FIELDS
        assert not {
            "id",
            "identifier",
            "ticket_sequence_id",
            "duplicate_of_id",
            "packages",
        } & set(properties)
        # tickets.md, Title and Description (No description in a list).
        assert set(schemas["CVESummary"]["properties"]) == {
            "cve_id",
            "title",
            "cna",
        }
        assert "description" not in properties
        assert "description" in schemas["TicketDetail"]["properties"]
        assert "description" in schemas["CVEDetail"]["properties"]

    def test_summary_and_detail_share_the_consumer_guidance(self) -> None:
        schemas = self._schemas()
        summary = schemas["TicketSummary"]["properties"]
        detail = schemas["TicketDetail"]["properties"]

        for field in (
            *_DUE_FIELDS,
            "current_phase",
            "current_phase_milestone",
            "severity",
            "priority",
            "priority_automatic",
            "priority_override",
            "priority_override_by",
            "priority_override_at",
            "priority_automatic_basis",
            "ticket_id",
            "status",
            "title",
        ):
            assert summary[field]["description"] == detail[field]["description"]
            assert summary[field].get("anyOf") == detail[field].get("anyOf")
            assert summary[field].get("$ref") == detail[field].get("$ref")
        assert "VA (Vulnerability Analyst)" in summary["triage_due_at"]["description"]
        assert "qa_due_at" in summary["release_due_at"]["description"]

    def test_ticket_text_is_a_required_nullable_string_in_both_schemas(self) -> None:
        """tickets.md, TicketSummary and TicketDetail: `title` in both and
        `description` in `TicketDetail` are `string | null`, always
        present."""
        schemas = self._schemas()

        for name, fields in (
            ("TicketSummary", ("title",)),
            ("TicketDetail", ("title", "description")),
        ):
            schema = schemas[name]
            for field in fields:
                assert schema["properties"][field]["anyOf"] == [
                    {"type": "string"},
                    {"type": "null"},
                ], (name, field)
                assert field in schema["required"], (name, field)
        assert (
            "cve.title"
            in schemas["TicketSummary"]["properties"]["title"]["description"]
        )
        assert "search" in {p["name"] for p in self._operation()["parameters"]}
        search = next(
            p for p in self._operation()["parameters"] if p["name"] == "search"
        )
        assert "title" in search["description"]
        assert "descriptions are not searched" in search["description"]
