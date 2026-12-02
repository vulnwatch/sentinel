"""End-to-end tests for the Ticket assignees endpoint
(`GET /api/v1/tickets/assignees`, `backend/app/api/v1/tickets.py`).

See docs/features/tickets/tickets.md (List Ticket Assignees) for the
endpoint contract, docs/api-spec.md (Ticket Identifier Resolution,
Pagination, Query Parameter Length Limit, Undeclared Query Parameters,
User References in Responses) for the shared rules, and
docs/features/platform/testing-strategy.md (Ticket Accessibility). The
candidate set, search, order, and race coverage lives in
tests/test_services/test_ticket_assignees.py; these tests cover the HTTP
contract.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient

from app.core.enums import Role, TicketStatus
from app.main import app
from app.models.ticket import Ticket
from app.models.user import User
from app.services import ticket_service

Factory = Callable[..., Awaitable[Any]]

_PATH = "/api/v1/tickets/assignees"
_UNAUTHENTICATED = {
    "code": "AUTH_NOT_AUTHENTICATED",
    "detail": "Authentication required",
}
_NOT_FOUND = {"code": "TICKET_NOT_FOUND", "detail": "Ticket not found."}


def _reference(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "username": user.username,
        "full_name": user.full_name,
        "active": user.active,
        "bot": user.bot,
        "avatar_url": user.avatar_url,
    }


@pytest.fixture
def authenticated_user(
    _authenticated_user_and_client: tuple[User, AsyncClient],
) -> User:
    """The role-less `User` behind `authenticated_client`."""
    return _authenticated_user_and_client[0]


@pytest.mark.e2e
class TestAuthentication:
    async def test_request_without_credential_returns_401_before_the_read(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        lister = AsyncMock()
        monkeypatch.setattr(ticket_service, "list_ticket_assignees", lister)

        response = await client.get(_PATH)

        assert response.status_code == 401
        assert response.json() == _UNAUTHENTICATED
        lister.assert_not_awaited()


@pytest.mark.e2e
class TestListTicketAssigneesEndpoint:
    async def test_returns_the_visible_assignees_as_user_references(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        """A role-less caller lists the assignees of the non-confidential
        Tickets: an inactive user and a bot account of closed Tickets
        included, the assignee only of a confidential Ticket excluded."""
        former: User = await user_factory(
            username="fictional.former", full_name="Fictional Former", active=False
        )
        scanner: User = await user_factory(username="fictional.scanner", bot=True)
        analyst: User = await user_factory(username="fictional.analyst")
        secret: User = await user_factory(username="fictional.secret")
        await ticket_factory(status=TicketStatus.RESOLVED, assignee_id=former.id)
        await ticket_factory(status=TicketStatus.IGNORED, assignee_id=scanner.id)
        await ticket_factory(assignee_id=analyst.id)
        await ticket_factory(assignee_id=analyst.id)
        await ticket_factory(is_confidential=True, assignee_id=secret.id)
        await ticket_factory()

        response = await authenticated_client.get(_PATH)

        assert response.status_code == 200
        assert response.json() == {
            "data": [_reference(u) for u in (analyst, former, scanner)],
            "meta": {"total": 3, "page": 1, "per_page": 20},
        }

    async def test_scope_all_and_an_access_grant_reveal_confidential_assignees(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        user_factory: Factory,
        user_role_factory: Factory,
        ticket_access_grant_factory: Factory,
    ) -> None:
        granted: User = await user_factory(username="fictional.granted")
        hidden: User = await user_factory(username="fictional.hidden")
        ticket: Ticket = await ticket_factory(
            is_confidential=True, assignee_id=granted.id
        )
        await ticket_factory(is_confidential=True, assignee_id=hidden.id)
        await ticket_access_grant_factory(
            ticket_id=ticket.id, user_id=authenticated_user.id
        )

        granted_only = await authenticated_client.get(_PATH)
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
        )
        scope_all = await authenticated_client.get(_PATH)

        assert granted_only.status_code == 200
        assert granted_only.json()["data"] == [_reference(granted)]
        assert granted_only.json()["meta"]["total"] == 1
        assert scope_all.status_code == 200
        assert scope_all.json()["data"] == [_reference(granted), _reference(hidden)]
        assert scope_all.json()["meta"]["total"] == 2

    async def test_search_pagination_and_undeclared_parameters(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        names = ("fictional.ada", "fictional.bea", "fictional.cy", "other.dee")
        users = {name: await user_factory(username=name) for name in names}
        for user in users.values():
            await ticket_factory(assignee_id=user.id)

        searched = await authenticated_client.get(
            _PATH,
            params={
                "search": "FICTIONAL",
                "page": 2,
                "per_page": 2,
                "sort_by": "email",
                "sort_order": "desc",
                "status": "new",
            },
        )

        assert searched.status_code == 200
        assert searched.json() == {
            "data": [_reference(users["fictional.cy"])],
            "meta": {"total": 3, "page": 2, "per_page": 2},
        }

    async def test_a_caller_without_an_assigned_ticket_gets_an_empty_page(
        self, authenticated_client: AsyncClient
    ) -> None:
        response = await authenticated_client.get(_PATH, params={"page": 7})

        assert response.status_code == 200
        assert response.json() == {
            "data": [],
            "meta": {"total": 0, "page": 7, "per_page": 20},
        }

    @pytest.mark.parametrize(
        "params",
        [
            {"search": ""},
            {"search": "a"},
            {"search": "a" * 501},
            {"page": 0},
            {"page": 2_147_483_648},
            {"per_page": 0},
            {"per_page": 101},
        ],
        ids=[
            "empty-search",
            "one-character-search",
            "search-over-500",
            "page-zero",
            "page-overflow",
            "per-page-zero",
            "per-page-over-100",
        ],
    )
    async def test_invalid_input_is_the_global_422(
        self,
        authenticated_client: AsyncClient,
        monkeypatch: pytest.MonkeyPatch,
        params: dict[str, Any],
    ) -> None:
        lister = AsyncMock()
        monkeypatch.setattr(ticket_service, "list_ticket_assignees", lister)

        response = await authenticated_client.get(_PATH, params=params)

        assert response.status_code == 422
        assert response.json()["code"] == "VALIDATION_ERROR"
        lister.assert_not_awaited()

    async def test_a_two_character_search_is_accepted(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        user_factory: Factory,
    ) -> None:
        user: User = await user_factory(username="fictional.zq")
        await ticket_factory(assignee_id=user.id)

        response = await authenticated_client.get(_PATH, params={"search": "zq"})

        assert response.status_code == 200
        assert response.json()["data"] == [_reference(user)]


@pytest.mark.e2e
class TestRoutePrecedence:
    async def test_the_literal_segment_takes_precedence_over_get_ticket(
        self,
        authenticated_client: AsyncClient,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        detail = AsyncMock()
        monkeypatch.setattr(ticket_service, "get_ticket_detail", detail)

        response = await authenticated_client.get(_PATH)

        assert response.status_code == 200
        detail.assert_not_awaited()

    async def test_another_ticket_route_keeps_the_malformed_locator_outcome(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        user_role_factory: Factory,
    ) -> None:
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
        )

        nested = await authenticated_client.get(f"{_PATH}/audit-log")
        patched = await authenticated_client.patch(_PATH, json={"title": "Fictional"})

        assert (nested.status_code, nested.json()) == (404, _NOT_FOUND)
        assert (patched.status_code, patched.json()) == (404, _NOT_FOUND)


@pytest.mark.unit
class TestOpenApiContract:
    def test_operation_publishes_search_and_pagination_only(self) -> None:
        operation = app.openapi()["paths"][_PATH]["get"]
        parameters = {p["name"]: p for p in operation["parameters"]}

        assert set(parameters) == {"search", "page", "per_page"}
        assert all(p["in"] == "query" for p in parameters.values())
        assert parameters["search"]["schema"]["minLength"] == 2
        assert parameters["search"]["schema"]["maxLength"] == 500
        assert parameters["page"]["schema"]["minimum"] == 1
        assert parameters["per_page"]["schema"]["maximum"] == 100

    def test_response_is_a_paginated_list_of_user_references(self) -> None:
        schema = app.openapi()
        operation = schema["paths"][_PATH]["get"]
        body = operation["responses"]["200"]["content"]["application/json"]["schema"]
        response = schema["components"]["schemas"][body["$ref"].rsplit("/", 1)[-1]]

        assert set(response["properties"]) == {"data", "meta"}
        assert response["properties"]["data"]["items"] == {
            "$ref": "#/components/schemas/UserReference"
        }
        assert response["properties"]["meta"] == {
            "$ref": "#/components/schemas/PaginationMeta"
        }
        assert "404" not in operation["responses"]
