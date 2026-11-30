"""End-to-end tests for the Update Ticket endpoint
(`PATCH /api/v1/tickets/{ticket_id}`, `backend/app/api/v1/tickets.py`) and
the Ticket text of the Create Ticket endpoint (`POST /api/v1/tickets`).

See docs/features/tickets/tickets.md (Title and Description; Create
Ticket; Update Ticket; Response Schemas > TicketDetail; Endpoint -> Schema
Mapping), docs/features/tickets/ticket-service.md (`update_ticket`;
`create_ticket`; `get_ticket_detail()` mutation assembly),
docs/api-spec.md (Authorization Chain Evaluation Order flow 3; Global
Responses; Ticket Accessibility Check; Manual-Zone Mutability Guard
exceptions; Partial Update Semantics; Published Input Constraints),
docs/features/identity/rbac.md (Endpoint Permission Map: `triage_ticket`
on `PATCH /api/v1/tickets/{ticket_id}`), docs/features/tickets/
ticket-audit-log.md (Testing Requirement 34: the events of a confidential
Ticket only for a caller who can see it), and
docs/features/platform/testing-strategy.md (Tier Responsibility and
Proportionality; Ticket Accessibility > Ticket text tests, Authentication,
authorization, and anti-enumeration, Ticket identifier and read-contract
coverage; OpenAPI Response Contract Check).

These tests cover only the HTTP boundary: authentication, the capability
before any Ticket lookup, the identical 404 family, request validation (the
length bounds, empty, whitespace-only, and non-string values, the empty
body, JSON `null`), the response shape beside the CVE's text, the
manual-zone opt-out, the audit events through the Ticket audit endpoint,
the handler-owned steps (one captured date, the final `TicketDetail`
assembly with its rollback, the mapping of the locked-current denial), and
OpenAPI. The service matrix (exact event values, no-op classification,
guard and lock order, every status, injected failures, and the
independent-session races) is proven once in
`tests/test_services/test_update_ticket.py`,
`tests/test_services/test_update_ticket_atomicity.py`, and, for creation,
`tests/test_services/test_create_ticket.py`.

Expected values are transcribed from the specifications, never computed
with the module under test.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, date, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1 import tickets as route
from app.core.enums import Role, Scope, TicketStatus
from app.main import app
from app.models.cve import CVE
from app.models.ticket import Ticket
from app.models.user import User
from app.services import ticket_mutations, ticket_service
from app.services.ticket_service import TicketDetailProjection
from app.services.ticket_visibility import TicketCaller
from tests.support.ticket_api import (
    FORBIDDEN,
    INTERNAL_ERROR,
    INVALID_LOCATORS,
    MAX_SEQUENCE,
    NOT_FOUND,
    TICKET_DETAIL_FIELDS,
    UNAUTHENTICATED,
    Clock,
    CommittedApp,
    committed_app_client,
    event_count,
    force_production_error_page,
    locator,
    validation_error,
)
from tests.support.ticket_creation import creation_events
from tests.support.ticket_mutations import EventRow, ticket_events_by_id

pytestmark = pytest.mark.usefixtures("no_fetch_single_sources")
"""An empty fetch-single registry: the freshness refresh of a creation with
a CVE takes its no-eligible-source branch."""

Factory = Callable[..., Awaitable[Any]]

_TICKETS = "/api/v1/tickets"
_TITLE = "Fictional heap overflow in fictional-libarchive"
_DESCRIPTION = "Reported by a fictional researcher."
_CVE_TITLE = "Fictional flaw CVE-2099-0501"
_CVE_DESCRIPTION = "A fictional description written by a fictional CNA."
_SECRET = "Fictional embargoed flaw"


def _url(target: Ticket | str) -> str:
    return f"{_TICKETS}/{target if isinstance(target, str) else locator(target)}"


def _audit_url(target: Ticket) -> str:
    return f"{_url(target)}/audit-log"


async def _state(db: AsyncSession, ticket_id: uuid.UUID) -> dict[str, Any]:
    """The persisted Ticket columns the endpoint may (or must not) change."""
    row = (
        await db.execute(
            select(
                Ticket.title,
                Ticket.description,
                Ticket.status,
                Ticket.assignee_id,
                Ticket.duplicate_of_id,
                Ticket.priority_auto,
                Ticket.updated_at,
            )
            .where(Ticket.id == ticket_id)
            .execution_options(populate_existing=True)
        )
    ).one()
    return dict(row._mapping)


def _title(user: User, old: str | None, new: str | None) -> EventRow:
    return EventRow("title_changed", user.id, old, new, None, None)


def _description(user: User, old: str | None, new: str | None) -> EventRow:
    return EventRow("description_changed", user.id, old, new, None, None)


def _forbid_lookups(monkeypatch: pytest.MonkeyPatch) -> tuple[AsyncMock, AsyncMock]:
    """Replace the Ticket lookup and the mutation with spies that must stay
    unused."""
    resolver, mutation = AsyncMock(), AsyncMock()
    monkeypatch.setattr(ticket_service, "resolve_ticket_locator", resolver)
    monkeypatch.setattr(ticket_service, "update_ticket", mutation)
    return resolver, mutation


@pytest.fixture
def authenticated_user(
    _authenticated_user_and_client: tuple[User, AsyncClient],
) -> User:
    """The role-less `User` behind `authenticated_client`."""
    return _authenticated_user_and_client[0]


@pytest_asyncio.fixture
async def va_user(authenticated_user: User, user_role_factory: Factory) -> User:
    """`authenticated_client`'s user holding only `vulnerability_analyst`
    (`triage_ticket` with scope `all`)."""
    await user_role_factory(
        user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
    )
    return authenticated_user


@pytest_asyncio.fixture
async def ra_user(authenticated_user: User, user_role_factory: Factory) -> User:
    """`authenticated_client`'s user holding only `restricted_analyst`
    (`triage_ticket` with scope `non_confidential`)."""
    await user_role_factory(
        user_id=authenticated_user.id, role=Role.RESTRICTED_ANALYST.value
    )
    return authenticated_user


@pytest_asyncio.fixture
async def committed_app(
    db_session_factory: Callable[[], Awaitable[AsyncSession]],
) -> AsyncGenerator[tuple[CommittedApp, AsyncClient]]:
    async with committed_app_client(db_session_factory) as (world, committed_client):
        yield world, committed_client


# ---------------------------------------------------------------------------
# Authentication and capability (flow 3, step 1)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestAuthenticationAndCapability:
    @pytest.mark.parametrize(
        "headers",
        [
            pytest.param({}, id="missing"),
            pytest.param({"Authorization": "Bearer invalid-token"}, id="invalid"),
        ],
    )
    async def test_credential_failure_returns_401_before_any_lookup(
        self,
        client: AsyncClient,
        ticket_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
        headers: dict[str, str],
    ) -> None:
        target: Ticket = await ticket_factory()
        resolver, mutation = _forbid_lookups(monkeypatch)

        for path in (_url(target), _url(f"SNTL-{MAX_SEQUENCE}")):
            response = await client.patch(path, json={"title": _TITLE}, headers=headers)
            assert response.status_code == 401
            assert response.json() == UNAUTHENTICATED

        resolver.assert_not_awaited()
        mutation.assert_not_awaited()

    @pytest.mark.parametrize(
        "roles",
        [
            pytest.param([], id="no-roles"),
            pytest.param([Role.ADMIN], id="admin"),
        ],
    )
    async def test_caller_without_triage_ticket_gets_403_before_lookup(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        user_role_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
        roles: list[Role],
    ) -> None:
        """The same generic 403 for a visible Ticket, a missing one, and a
        malformed locator, also for an invalid body; no lookup, mutation,
        write, or event happens."""
        for role in roles:
            await user_role_factory(user_id=authenticated_user.id, role=role.value)
        visible: Ticket = await ticket_factory()
        before = await _state(db_session, visible.id)
        resolver, mutation = _forbid_lookups(monkeypatch)

        responses = [
            await authenticated_client.patch(_url(path), json=body)
            for path in (visible, f"SNTL-{MAX_SEQUENCE}", "not-a-ticket")
            for body in ({"title": _TITLE}, {})
        ]

        assert {r.status_code for r in responses} == {403}
        assert len({r.content for r in responses}) == 1
        assert responses[0].json() == FORBIDDEN
        resolver.assert_not_awaited()
        mutation.assert_not_awaited()
        assert await _state(db_session, visible.id) == before
        assert await event_count(db_session, visible.id) == 0


# ---------------------------------------------------------------------------
# Ticket accessibility and identifier resolution (identical 404)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestTicketNotFound:
    @pytest.mark.parametrize(
        "build_locator",
        [pytest.param(build, id=name) for name, build in INVALID_LOCATORS],
    )
    async def test_invalid_or_missing_locator_returns_the_identical_404(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        build_locator: Callable[[Ticket], str],
    ) -> None:
        target: Ticket = await ticket_factory()
        before = await _state(db_session, target.id)

        response = await authenticated_client.patch(
            _url(build_locator(target)), json={"title": _TITLE}
        )

        assert response.status_code == 404
        assert response.content == NOT_FOUND
        assert await _state(db_session, target.id) == before
        assert await event_count(db_session, target.id) == 0

    async def test_inaccessible_ticket_is_indistinguishable_from_a_missing_one(
        self,
        authenticated_client: AsyncClient,
        ra_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        ticket_access_grant_factory: Factory,
    ) -> None:
        """A `restricted_analyst` (holder of `triage_ticket` with scope
        `non_confidential`) without a visibility path gets the identical
        404, also for a request that would be a no-op; with an explicit
        grant the same request is served."""
        hidden: Ticket = await ticket_factory(is_confidential=True, title=_TITLE)
        await ticket_access_grant_factory(ticket_id=hidden.id)
        before = await _state(db_session, hidden.id)

        responses = [
            await authenticated_client.patch(_url(target), json=body)
            for target in (hidden, f"SNTL-{MAX_SEQUENCE}")
            for body in ({"title": "Fictional other title"}, {"title": _TITLE})
        ]

        assert {r.status_code for r in responses} == {404}
        assert {r.content for r in responses} == {NOT_FOUND}
        assert await _state(db_session, hidden.id) == before
        assert await event_count(db_session, hidden.id) == 0

        await ticket_access_grant_factory(ticket_id=hidden.id, user_id=ra_user.id)
        granted = await authenticated_client.patch(
            _url(hidden), json={"description": _DESCRIPTION}
        )
        assert granted.status_code == 200
        assert granted.json()["data"]["description"] == _DESCRIPTION


# ---------------------------------------------------------------------------
# Request validation (global 422)
# ---------------------------------------------------------------------------


def _field_error(field: str, msg: str, type_: str) -> dict[str, Any]:
    return {"loc": ["body", field], "msg": msg, "type": type_}


def _too_short(field: str) -> dict[str, Any]:
    return _field_error(
        field, "String should have at least 1 character", "string_too_short"
    )


def _too_long(field: str, length: int) -> dict[str, Any]:
    return _field_error(
        field, f"String should have at most {length} characters", "string_too_long"
    )


def _whitespace(field: str) -> dict[str, Any]:
    return _field_error(
        field, "Value error, Value must not be whitespace-only.", "value_error"
    )


def _not_a_string(field: str) -> dict[str, Any]:
    return _field_error(field, "Input should be a valid string", "string_type")


_TEXT_CASES = [
    pytest.param({"title": ""}, [_too_short("title")], id="empty-title"),
    pytest.param({"title": "   "}, [_whitespace("title")], id="spaces-title"),
    pytest.param(
        {"title": "\t\n\u2003\u3000"}, [_whitespace("title")], id="unicode-ws-title"
    ),
    pytest.param(
        {"title": _SECRET + "t" * (257 - len(_SECRET))},
        [_too_long("title", 256)],
        id="257-title",
    ),
    pytest.param(
        {"description": ""}, [_too_short("description")], id="empty-description"
    ),
    pytest.param(
        {"description": " \r\n "},
        [_whitespace("description")],
        id="whitespace-description",
    ),
    pytest.param(
        {"description": _SECRET + "d" * (4097 - len(_SECRET))},
        [_too_long("description", 4096)],
        id="4097-description",
    ),
    pytest.param(
        {"title": _TITLE, "description": "  "},
        [_whitespace("description")],
        id="valid-title-beside-invalid-description",
    ),
    *[
        pytest.param({field: value}, [_not_a_string(field)], id=f"{field}-{name}")
        for field in ("title", "description")
        for name, value in (
            ("int", 42),
            ("bool", True),
            ("list", ["Fictional"]),
            ("object", {"text": "Fictional"}),
        )
    ],
]
"""Invalid Ticket text, shared by both request bodies (tickets.md, Title and
Description). The over-length values start with `_SECRET`, which the
response must never echo."""


@pytest.mark.e2e
class TestRequestValidation:
    @pytest.mark.parametrize(
        ("body", "errors"),
        [
            *_TEXT_CASES,
            pytest.param(
                {},
                [
                    {
                        "loc": ["body"],
                        "msg": "Value error, At least one field must be provided.",
                        "type": "value_error",
                    }
                ],
                id="empty-body",
            ),
            pytest.param(
                {"unknown": "Fictional"},
                [
                    {
                        "loc": ["body"],
                        "msg": "Value error, At least one field must be provided.",
                        "type": "value_error",
                    }
                ],
                id="only-an-undeclared-member",
            ),
            pytest.param(
                [],
                [
                    {
                        "loc": ["body"],
                        "msg": "Input should be a valid dictionary or object to "
                        "extract fields from",
                        "type": "model_attributes_type",
                    }
                ],
                id="non-object-body",
            ),
        ],
    )
    async def test_invalid_body_returns_the_validation_envelope_without_effect(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
        body: Any,
        errors: list[dict[str, Any]],
    ) -> None:
        target: Ticket = await ticket_factory(title=_TITLE)
        before = await _state(db_session, target.id)
        mutation = AsyncMock()
        monkeypatch.setattr(ticket_service, "update_ticket", mutation)

        response = await authenticated_client.patch(_url(target), json=body)

        assert response.status_code == 422
        assert response.json() == validation_error(*errors)
        assert _SECRET not in response.text
        mutation.assert_not_awaited()
        assert await _state(db_session, target.id) == before
        assert await event_count(db_session, target.id) == 0

    async def test_absent_body_is_a_validation_error(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        ticket_factory: Factory,
    ) -> None:
        target: Ticket = await ticket_factory()

        response = await authenticated_client.patch(_url(target))

        assert response.status_code == 422
        assert response.json() == validation_error(
            {"loc": ["body"], "msg": "Field required", "type": "missing"}
        )


# ---------------------------------------------------------------------------
# Update Ticket (200 TicketDetail)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestUpdateTicket:
    async def test_set_returns_the_detail_beside_the_cve_text(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        cve_factory: Factory,
    ) -> None:
        """The complete `TicketDetail` equals a subsequent GET and returns
        the Ticket's own text beside the unchanged `cve.title` and
        `cve.description`; the audit endpoint lists both events."""
        cve: CVE = await cve_factory(
            cve_id="CVE-2099-0501", title=_CVE_TITLE, description=_CVE_DESCRIPTION
        )
        target: Ticket = await ticket_factory(
            cve_id=cve.id, status=TicketStatus.ANALYSIS.value, assignee_id=va_user.id
        )

        response = await authenticated_client.patch(
            _url(target), json={"title": _TITLE, "description": _DESCRIPTION}
        )
        detail = await authenticated_client.get(_url(target))
        audit = await authenticated_client.get(_audit_url(target))

        assert response.status_code == 200
        assert set(response.json()) == {"data"}
        data = response.json()["data"]
        assert set(data) == TICKET_DETAIL_FIELDS
        assert data == detail.json()["data"]
        assert (data["ticket_id"], data["status"]) == (locator(target), "analysis")
        assert (data["title"], data["description"]) == (_TITLE, _DESCRIPTION)
        assert (data["cve"]["title"], data["cve"]["description"]) == (
            _CVE_TITLE,
            _CVE_DESCRIPTION,
        )
        assert await ticket_events_by_id(db_session, target.id) == [
            _title(va_user, None, _TITLE),
            _description(va_user, None, _DESCRIPTION),
        ]
        assert audit.status_code == 200
        events = audit.json()["data"]
        # Newest first (`created_at DESC, id DESC`).
        assert [
            (e["event_type"], e["old_value"], e["new_value"], e["comment"], e["detail"])
            for e in events
        ] == [
            ("description_changed", None, _DESCRIPTION, None, None),
            ("title_changed", None, _TITLE, None, None),
        ]
        assert {e["actor"]["id"] for e in events} == {str(va_user.id)}

    async def test_change_then_clear_keeps_the_omitted_field(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
    ) -> None:
        """A string replaces, JSON `null` clears, and an omitted member
        keeps its value."""
        target: Ticket = await ticket_factory(title="Fictional old title")

        changed = await authenticated_client.patch(_url(target), json={"title": _TITLE})
        described = await authenticated_client.patch(
            _url(target), json={"description": _DESCRIPTION}
        )
        cleared = await authenticated_client.patch(_url(target), json={"title": None})

        assert [r.status_code for r in (changed, described, cleared)] == [200] * 3
        assert (
            changed.json()["data"]["title"],
            changed.json()["data"]["description"],
        ) == (
            _TITLE,
            None,
        )
        assert described.json()["data"]["title"] == _TITLE
        assert (
            cleared.json()["data"]["title"],
            cleared.json()["data"]["description"],
        ) == (None, _DESCRIPTION)
        assert await ticket_events_by_id(db_session, target.id) == [
            _title(va_user, "Fictional old title", _TITLE),
            _description(va_user, None, _DESCRIPTION),
            _title(va_user, _TITLE, None),
        ]

    async def test_bounds_and_surrounding_whitespace_are_kept(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
    ) -> None:
        """256 and 4096 characters are accepted and returned exactly as
        sent, surrounding whitespace included (257 and 4097 are rejected in
        `TestRequestValidation`)."""
        title = " " + "T" * 254 + "\n"
        description = "\t" + "D" * 4094 + " "
        target: Ticket = await ticket_factory()

        response = await authenticated_client.patch(
            _url(target), json={"title": title, "description": description}
        )

        assert response.status_code == 200
        data = response.json()["data"]
        assert (data["title"], data["description"]) == (title, description)
        state = await _state(db_session, target.id)
        assert (state["title"], state["description"]) == (title, description)

    @pytest.mark.parametrize(
        ("stored", "body"),
        [
            pytest.param((_TITLE, _DESCRIPTION), {"title": _TITLE}, id="same-title"),
            pytest.param(
                (_TITLE, _DESCRIPTION),
                {"title": _TITLE, "description": _DESCRIPTION},
                id="same-both",
            ),
            pytest.param((None, None), {"title": None}, id="null-only"),
            pytest.param(
                (None, None), {"title": None, "description": None}, id="null-both"
            ),
        ],
    )
    async def test_unchanged_body_returns_the_detail_without_effect(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        stored: tuple[str | None, str | None],
        body: dict[str, Any],
    ) -> None:
        target: Ticket = await ticket_factory(title=stored[0], description=stored[1])
        before = await _state(db_session, target.id)

        response = await authenticated_client.patch(_url(target), json=body)

        assert response.status_code == 200
        data = response.json()["data"]
        assert (data["title"], data["description"]) == stored
        assert await _state(db_session, target.id) == before
        assert await event_count(db_session, target.id) == 0

    @pytest.mark.parametrize("status", [TicketStatus.IGNORED, TicketStatus.DUPLICATED])
    async def test_manual_zone_ticket_is_not_subject_to_the_mutability_guard(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
        status: TicketStatus,
    ) -> None:
        """A supplementary editorial metadata opt-out (api-spec.md,
        Manual-Zone Mutability Guard exceptions): the text changes and the
        Ticket stays in the manual zone, unassigned, never
        `409 TICKET_NOT_MUTABLE`."""
        target: Ticket = await ticket_factory(status=status.value)
        before = await _state(db_session, target.id)

        response = await authenticated_client.patch(
            _url(target), json={"title": _TITLE, "description": _DESCRIPTION}
        )

        assert response.status_code == 200
        data = response.json()["data"]
        assert (data["status"], data["assignee"], data["title"]) == (
            status.value.lower(),
            None,
            _TITLE,
        )
        state = await _state(db_session, target.id)
        assert (state["status"], state["duplicate_of_id"], state["assignee_id"]) == (
            before["status"],
            before["duplicate_of_id"],
            None,
        )
        assert await ticket_events_by_id(db_session, target.id) == [
            _title(va_user, None, _TITLE),
            _description(va_user, None, _DESCRIPTION),
        ]

    async def test_unassigned_new_ticket_stays_new_and_unassigned(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        ticket_factory: Factory,
    ) -> None:
        """The caller is eligible to be the assignee; the editorial update
        never auto-assigns, promotes, or refreshes the priority."""
        target: Ticket = await ticket_factory(severity_manual="High")

        response = await authenticated_client.patch(
            _url(target), json={"title": _TITLE}
        )

        assert response.status_code == 200
        data = response.json()["data"]
        assert (data["status"], data["assignee"], data["priority"]) == (
            "new",
            None,
            None,
        )
        assert await ticket_events_by_id(db_session, target.id) == [
            _title(va_user, None, _TITLE)
        ]


# ---------------------------------------------------------------------------
# Create Ticket with the Ticket's text (POST /api/v1/tickets)
# ---------------------------------------------------------------------------


async def _created_uuid(db: AsyncSession, ticket_id: str) -> uuid.UUID:
    sequence = int(ticket_id.removeprefix("SNTL-"))
    return (
        await db.execute(select(Ticket.id).where(Ticket.sequence_id == sequence))
    ).scalar_one()


@pytest.mark.e2e
class TestCreateTicketText:
    @pytest.mark.parametrize("cve_id", [None, "CVE-2099-0502"], ids=["no-cve", "cve"])
    @pytest.mark.parametrize(
        ("body", "expected"),
        [
            pytest.param(
                {"title": _TITLE, "description": _DESCRIPTION},
                (_TITLE, _DESCRIPTION),
                id="both",
            ),
            pytest.param({"title": _TITLE}, (_TITLE, None), id="title"),
            pytest.param(
                {"description": _DESCRIPTION}, (None, _DESCRIPTION), id="description"
            ),
            pytest.param({}, (None, None), id="omitted"),
            pytest.param({"title": None, "description": None}, (None, None), id="null"),
        ],
    )
    async def test_created_ticket_returns_and_stores_its_text(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        body: dict[str, Any],
        expected: tuple[str | None, str | None],
        cve_id: str | None,
    ) -> None:
        """`null` equals omission; the response and a following GET show
        the text, and the placeholder CVE has none."""
        request = {**body, **({"cve_id": cve_id} if cve_id else {})}

        response = await authenticated_client.post(_TICKETS, json=request)

        assert response.status_code == 201
        data = response.json()["data"]
        assert (data["title"], data["description"]) == expected
        detail = await authenticated_client.get(_url(data["ticket_id"]))
        assert (
            detail.json()["data"]["title"],
            detail.json()["data"]["description"],
        ) == (expected)
        if cve_id is not None:
            assert (data["cve"]["title"], data["cve"]["description"]) == (None, None)
        ticket_uuid = await _created_uuid(db_session, data["ticket_id"])
        assert await ticket_events_by_id(db_session, ticket_uuid) == creation_events(
            creator_id=va_user.id,
            assignee_username=va_user.username,
            title=expected[0],
            description=expected[1],
            cve_id=cve_id,
        )

    async def test_bounds_and_surrounding_whitespace_are_kept(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
    ) -> None:
        title = "\n" + "T" * 255
        description = "D" * 4095 + "\t"

        response = await authenticated_client.post(
            _TICKETS, json={"title": title, "description": description}
        )

        assert response.status_code == 201
        data = response.json()["data"]
        assert (data["title"], data["description"]) == (title, description)

    @pytest.mark.parametrize(("body", "errors"), _TEXT_CASES)
    async def test_invalid_text_returns_the_validation_envelope_without_effect(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        db_session: AsyncSession,
        monkeypatch: pytest.MonkeyPatch,
        body: dict[str, Any],
        errors: list[dict[str, Any]],
    ) -> None:
        creation = AsyncMock()
        monkeypatch.setattr(ticket_service, "create_ticket", creation)
        tickets_before = (await db_session.execute(select(Ticket.id))).scalars().all()

        response = await authenticated_client.post(_TICKETS, json=body)

        assert response.status_code == 422
        assert response.json() == validation_error(*errors)
        assert _SECRET not in response.text
        creation.assert_not_awaited()
        tickets_after = (await db_session.execute(select(Ticket.id))).scalars().all()
        assert tickets_after == tickets_before


# ---------------------------------------------------------------------------
# The audit events of a confidential Ticket (ticket-audit-log.md, TR 34)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestConfidentialTextEvents:
    async def test_events_are_listed_only_for_a_caller_who_can_see_the_ticket(
        self,
        authenticated_client: AsyncClient,
        ra_user: User,
        db_session: AsyncSession,
        user_factory: Factory,
        ticket_factory: Factory,
        ticket_access_grant_factory: Factory,
    ) -> None:
        """Another user wrote the complete texts of a confidential Ticket; a
        `restricted_analyst` without a visibility path receives the scoped
        404 of the audit endpoint, identical to a missing Ticket's, and the
        same caller with a grant receives both events with their complete
        texts."""
        writer: User = await user_factory(username="fictional.writer")
        hidden: Ticket = await ticket_factory(is_confidential=True)
        await ticket_service.update_ticket(
            db_session,
            ticket_id=hidden.id,
            title=_TITLE,
            description=_DESCRIPTION,
            acting_user_id=writer.id,
            caller=TicketCaller.authenticated(writer.id, Scope.ALL),
        )

        denied = await authenticated_client.get(_audit_url(hidden))
        missing = await authenticated_client.get(
            f"{_url(f'SNTL-{MAX_SEQUENCE}')}/audit-log"
        )
        assert denied.status_code == missing.status_code == 404
        assert denied.content == missing.content == NOT_FOUND
        assert _TITLE not in denied.text

        await ticket_access_grant_factory(ticket_id=hidden.id, user_id=ra_user.id)
        allowed = await authenticated_client.get(_audit_url(hidden))
        assert allowed.status_code == 200
        assert [
            (e["event_type"], e["actor"]["id"], e["old_value"], e["new_value"])
            for e in allowed.json()["data"]
        ] == [
            ("description_changed", str(writer.id), None, _DESCRIPTION),
            ("title_changed", str(writer.id), None, _TITLE),
        ]


# ---------------------------------------------------------------------------
# Handler-owned final assembly in the real request transaction
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestMutationAssembly:
    async def test_detail_is_assembled_from_the_uncommitted_post_state(
        self,
        committed_app: tuple[CommittedApp, AsyncClient],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        world, committed_client = committed_app
        _, headers = await world.va_headers()
        target = await world.ticket()
        observed: list[tuple[Any, Any]] = []
        original = ticket_service.assemble_ticket_detail

        async def _observe(db: AsyncSession, **kwargs: Any) -> TicketDetailProjection:
            independent = await world.session()
            observed.append(
                (
                    (await _state(db, target.id))["title"],
                    (await _state(independent, target.id))["title"],
                )
            )
            await independent.rollback()
            return await original(db, **kwargs)

        monkeypatch.setattr(ticket_service, "assemble_ticket_detail", _observe)

        response = await committed_client.patch(
            _url(target), json={"title": _TITLE}, headers=headers
        )

        assert response.status_code == 200
        assert response.json()["data"]["title"] == _TITLE
        # The request's own session sees the change; the commit follows.
        assert observed == [(_TITLE, None)]
        fresh = await world.session()
        assert (await _state(fresh, target.id))["title"] == _TITLE

    async def test_failed_assembly_rolls_back_the_text_and_its_events(
        self,
        committed_app: tuple[CommittedApp, AsyncClient],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        world, committed_client = committed_app
        _, headers = await world.va_headers()
        target = await world.ticket(title="Fictional old title")
        before = await _state(await world.session(), target.id)
        reached: list[tuple[Any, Any, int]] = []

        async def _fail(db: AsyncSession, **kwargs: Any) -> TicketDetailProjection:
            state = await _state(db, target.id)
            reached.append(
                (state["title"], state["description"], await event_count(db, target.id))
            )
            raise RuntimeError("simulated assembly failure")

        monkeypatch.setattr(ticket_service, "assemble_ticket_detail", _fail)
        force_production_error_page(monkeypatch)

        response = await committed_client.patch(
            _url(target),
            json={"title": _TITLE, "description": _DESCRIPTION},
            headers=headers,
        )

        assert response.status_code == 500
        assert response.json() == INTERNAL_ERROR
        assert reached == [(_TITLE, _DESCRIPTION, 2)]
        fresh = await world.session()
        assert await _state(fresh, target.id) == before
        assert await event_count(fresh, target.id) == 0


# ---------------------------------------------------------------------------
# Controlled clock: one handler-captured date across UTC midnight
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestEvaluationDate:
    async def test_one_date_captured_before_midnight_reaches_the_assembly(
        self,
        authenticated_client: AsyncClient,
        va_user: User,
        ticket_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The handler captures one UTC date just before midnight; the
        mutation receives no date at all, and the final assembly receives
        the handler's date."""
        handler_clock = Clock(datetime(2026, 9, 27, 23, 59, 59, 999000, tzinfo=UTC))
        service_clock = Clock(datetime(2026, 9, 28, 0, 0, 0, 1000, tzinfo=UTC))
        mutation_clock = Clock(datetime(2026, 9, 28, 0, 0, 0, 1000, tzinfo=UTC))
        monkeypatch.setattr(route, "_utc_now", handler_clock.now)
        monkeypatch.setattr(ticket_service, "_utc_now", service_clock.now)
        monkeypatch.setattr(ticket_mutations, "_utc_now", mutation_clock.now)
        mutation_kwargs: list[set[str]] = []
        assembly_dates: list[date] = []
        original_mutation = ticket_service.update_ticket
        original_assembly = ticket_service.assemble_ticket_detail

        async def _mutation(db: AsyncSession, **kwargs: Any) -> Ticket:
            mutation_kwargs.append(set(kwargs))
            return await original_mutation(db, **kwargs)

        async def _assembly(db: AsyncSession, **kwargs: Any) -> TicketDetailProjection:
            assembly_dates.append(kwargs["evaluation_date"])
            return await original_assembly(db, **kwargs)

        monkeypatch.setattr(ticket_service, "update_ticket", _mutation)
        monkeypatch.setattr(ticket_service, "assemble_ticket_detail", _assembly)
        target: Ticket = await ticket_factory()

        response = await authenticated_client.patch(
            _url(target), json={"description": _DESCRIPTION}
        )

        assert response.status_code == 200
        assert mutation_kwargs == [
            {"ticket_id", "title", "description", "acting_user_id", "caller"}
        ]
        assert assembly_dates == [date(2026, 9, 27)]
        assert handler_clock.calls == 1
        assert mutation_clock.calls == 0


# ---------------------------------------------------------------------------
# Locked-current accessibility through HTTP (handler mapping of the
# service's authoritative denial; api-spec.md, flow 3)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestIndependentRaces:
    async def test_visibility_lost_to_a_committed_change_after_the_preliminary_check(
        self,
        committed_app: tuple[CommittedApp, AsyncClient],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A `restricted_analyst` passes the preliminary check on a
        non-confidential Ticket; another session then commits the
        confidentiality flag before the service locks the Ticket. The
        locked-current denial maps to the identical `404 TICKET_NOT_FOUND`
        with no effect. The service tier owns the race matrix; this proves
        only the handler's mapping of that denial."""
        world, committed_client = committed_app
        _, headers = await world.va_headers(role=Role.RESTRICTED_ANALYST)
        target = await world.ticket()
        ticket_id = target.id
        before = await _state(await world.session(), ticket_id)
        original = ticket_service.update_ticket
        reached: list[bool] = []

        async def _lose_then_call(db: AsyncSession, **kwargs: Any) -> Ticket:
            reached.append(True)
            racer = await world.session()
            await racer.execute(
                update(Ticket)
                .where(Ticket.id == ticket_id)
                .values(is_confidential=True)
            )
            await racer.commit()
            return await original(db, **kwargs)

        monkeypatch.setattr(ticket_service, "update_ticket", _lose_then_call)

        response = await committed_client.patch(
            _url(target), json={"title": _TITLE}, headers=headers
        )

        assert response.status_code == 404
        assert response.content == NOT_FOUND
        assert reached == [True]
        fresh = await world.session()
        after = await _state(fresh, ticket_id)
        assert {k: v for k, v in after.items() if k != "updated_at"} == {
            k: v for k, v in before.items() if k != "updated_at"
        }
        assert await event_count(fresh, ticket_id) == 0


# ---------------------------------------------------------------------------
# OpenAPI contract
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestOpenApiContract:
    @staticmethod
    def _spec() -> dict[str, Any]:
        spec: dict[str, Any] = app.openapi()
        return spec

    def _schema(self, name: str) -> dict[str, Any]:
        schema: dict[str, Any] = self._spec()["components"]["schemas"][name]
        return schema

    @staticmethod
    def _ref_name(content: dict[str, Any]) -> str:
        ref: str = content["application/json"]["schema"]["$ref"]
        return ref.rsplit("/", 1)[-1]

    def _operation(self) -> dict[str, Any]:
        operation: dict[str, Any] = self._spec()["paths"][
            "/api/v1/tickets/{ticket_id}"
        ]["patch"]
        return operation

    def test_operation_publishes_the_update_ticket_body(self) -> None:
        operation = self._operation()

        assert operation["tags"] == ["Tickets"]
        assert operation["summary"] == "Update Ticket"
        assert "`triage_ticket`" in operation["description"]
        request_body = operation["requestBody"]
        assert request_body["required"] is True
        assert self._ref_name(request_body["content"]) == "TicketUpdateRequest"
        schema = self._schema("TicketUpdateRequest")
        assert "required" not in schema
        assert set(schema["properties"]) == {"title", "description"}

    @pytest.mark.parametrize(
        "request_schema", ["TicketUpdateRequest", "TicketCreateRequest"]
    )
    @pytest.mark.parametrize(
        ("field", "max_length"), [("title", 256), ("description", 4096)]
    )
    def test_text_members_are_nullable_bounded_strings(
        self, request_schema: str, field: str, max_length: int
    ) -> None:
        """api-spec.md, Published Input Constraints: the lengths as
        `minLength`/`maxLength` on the string alternative, `null` accepted,
        no published default, and the whitespace rule stated in the
        description."""
        member = self._schema(request_schema)["properties"][field]

        assert member["anyOf"] == [
            {"type": "string", "maxLength": max_length, "minLength": 1},
            {"type": "null"},
        ]
        assert "default" not in member
        assert "whitespace-only" in member["description"]
        assert "not trimmed" in member["description"]

    def test_responses_are_exactly_the_specified_set(self) -> None:
        responses = self._operation()["responses"]

        assert set(responses) == {"200", "401", "403", "404", "422", "500"}
        assert self._ref_name(responses["200"]["content"]) == "TicketDetailResponse"
        assert self._ref_name(responses["404"]["content"]) == "ErrorResponse"
        assert "TICKET_NOT_FOUND" in responses["404"]["description"]
        assert "VALIDATION_ERROR" in responses["422"]["description"]
        assert not any(
            "TICKET_NOT_MUTABLE" in response.get("description", "")
            for response in responses.values()
        )

    def test_audit_event_type_publishes_both_text_events(self) -> None:
        values = self._schema("TicketAuditEventType")["enum"]

        assert {"title_changed", "description_changed"} <= set(values)
