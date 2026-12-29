"""End-to-end tests for the Ticket pull request list endpoint in
`backend/app/api/v1/ticket_pull_requests.py`: List Pull Requests
(`GET /api/v1/tickets/{ticket_id}/pull-requests`).

See docs/features/packages/git-track-release-detection.md (Public API >
List Pull Requests, Security and Privacy, Testing Requirements 16 and 17),
docs/api-spec.md (Authentication and Authorization, Authorization Chain
Evaluation Order flow 1, Query Parameter Length Limit, Undeclared Query
Parameters, Inadmissible Characters in Request Input, Pagination, Enum
Filter Validation, Sort Parameter Validation, Deterministic Pagination
Ordering, Nullable Sort Field Ordering, Response Format, Global
Responses, Ticket Accessibility Check, Response Applicability Derivation,
Ticket Identifier Resolution), docs/conventions.md (Timestamps &
Timezones), and docs/features/platform/testing-strategy.md (Tier
Responsibility and Proportionality; Mandatory Test Scenarios > API
Endpoints; Ticket Accessibility > Authentication, authorization, and
anti-enumeration and Ticket identifier and read-contract coverage).

These tests cover only the HTTP boundary: mandatory authentication and its
operational effects, one role resolution per request, the identical
`TICKET_NOT_FOUND` family, accessibility as observed through HTTP, the
global `422 VALIDATION_ERROR` bodies (which precede the scoped 404 and
never echo the offending value), the invalid `pull_request_type` and
`state` empty page, ignored undeclared parameters, the exact success
envelope with exactly the documented fields (Testing Requirement 17), one
wiring proof for filters, sorting, and pagination, and OpenAPI. The
service matrix (every filter, both sort fields with `null` last, ordering
ties, history scope, visibility branches, and the independent-session
races) is proven once in
`tests/test_services/test_packages/test_git_pull_request_lists.py` and
`tests/test_services/test_packages/test_git_pull_request_lists_races.py`.

Expected values are transcribed from the specifications, never computed
with the module under test. Pydantic validation messages are transcribed
from the framework's documented output.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Final
from unittest.mock import AsyncMock

import httpx
import pytest
import redis.asyncio as redis_asyncio
from httpx import AsyncClient

from app.api import dependencies
from app.api.dependencies import SESSION_COOKIE_NAME
from app.config import settings
from app.core.enums import Role, WorkflowType
from app.core.jwt import issue_token
from app.main import app
from app.models.git_track_pull_request import GitTrackPullRequest
from app.models.session import Session
from app.models.ticket import Ticket
from app.models.ticket_package import TicketPackage
from app.models.ticket_package_track import TicketPackageTrack
from app.models.user import User
from app.services import user_service
from app.services.packages import git_pull_request_lists
from tests.support.inadmissible import REQUEST_INPUT_ERROR
from tests.support.ticket_api import (
    MAX_SEQUENCE,
    NOT_FOUND,
    UNAUTHENTICATED,
    locator,
    validation_error,
)

Factory = Callable[..., Awaitable[Any]]

_PATH: Final = "/api/v1/tickets/{ticket_id}/pull-requests"
_CODESTREAM: Final = "EXAMPLE:Main:1.0"
_OTHER_CODESTREAM: Final = "EXAMPLE:Main:1.1"
_PACKAGE: Final = "example-pkg"
_CEST: Final = timezone(timedelta(hours=2))
_EMPTY_PAGE: Final = {"data": [], "meta": {"total": 0, "page": 1, "per_page": 20}}
"""An empty first page with the default `per_page` (api-spec.md, Response
Format, Pagination)."""

_ITEM_FIELDS: Final = {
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
"""git-track-release-detection.md, List Pull Requests > Response: 200."""

_TYPES: Final = ["package", "codestream"]
_STATES: Final = ["open", "merged", "closed"]
"""git-track-release-detection.md, List Pull Requests > Query parameters."""

_SORT_BY_ERROR: Final = "Input should be 'upstream_created_at' or 'upstream_closed_at'"


def _url(target: Ticket | str) -> str:
    ticket_id = target if isinstance(target, str) else locator(target)
    return _PATH.format(ticket_id=ticket_id)


def _spy(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """Replace the service function with a spy that must stay unused."""
    spy = AsyncMock()
    monkeypatch.setattr(git_pull_request_lists, "list_pull_requests", spy)
    return spy


def _make_api_key_credential() -> tuple[str, str]:
    """Return `(plaintext_token, sha256_hex_digest)` for a synthetic key."""
    token = "stl_ak_" + secrets.token_hex(16)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return token, digest


def _ids(response: httpx.Response) -> list[str]:
    return [item["id"] for item in response.json()["data"]]


@dataclass(frozen=True, slots=True)
class _Seed:
    """Builds Git tracks and their pull request rows from the shared model
    factories."""

    package_factory: Factory
    track_factory: Factory
    pull_request_factory: Factory

    async def track(
        self,
        ticket: Ticket,
        reference: str = _CODESTREAM,
        *,
        package: TicketPackage | None = None,
        package_name: str = _PACKAGE,
    ) -> TicketPackageTrack:
        """A Git track of `reference` under `package`, or under a fresh
        package of `ticket`."""
        if package is None:
            package = await self.package_factory(
                ticket_id=ticket.id, package_name=package_name
            )
        track: TicketPackageTrack = await self.track_factory(
            ticket_package_id=package.id,
            workflow_type=WorkflowType.GIT.value,
            reference=reference,
        )
        return track

    async def pull_request(
        self, track: TicketPackageTrack, **fields: Any
    ) -> GitTrackPullRequest:
        row: GitTrackPullRequest = await self.pull_request_factory(
            ticket_package_track_id=track.id, **fields
        )
        return row


@pytest.fixture
def seed(
    ticket_package_factory: Factory,
    ticket_package_track_factory: Factory,
    git_track_pull_request_factory: Factory,
) -> _Seed:
    return _Seed(
        ticket_package_factory,
        ticket_package_track_factory,
        git_track_pull_request_factory,
    )


@pytest.fixture
def authenticated_user(
    _authenticated_user_and_client: tuple[User, AsyncClient],
) -> User:
    """The `User` behind `authenticated_client` and `admin_client`."""
    return _authenticated_user_and_client[0]


async def _ticket_with_pull_request(
    ticket_factory: Factory, seed: _Seed, **columns: Any
) -> tuple[Ticket, GitTrackPullRequest]:
    """A Ticket with one Git track that has one pull request row."""
    ticket: Ticket = await ticket_factory(**columns)
    row = await seed.pull_request(await seed.track(ticket))
    return ticket, row


# ---------------------------------------------------------------------------
# Authentication (flow 1 step 1)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestAuthentication:
    async def test_request_without_credential_returns_401_before_the_service(
        self,
        client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The global 401 precedes visibility evaluation for a
        non-confidential, confidential, missing, or malformed Ticket
        (testing-strategy.md, Ticket Accessibility)."""
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        hidden, _ = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )
        spy = _spy(monkeypatch)

        for target in (
            locator(ticket),
            locator(hidden),
            f"SNTL-{MAX_SEQUENCE}",
            "not-a-ticket",
        ):
            response = await client.get(_url(target))
            assert response.status_code == 401
            assert response.json() == UNAUTHENTICATED
            assert "set-cookie" not in response.headers

        spy.assert_not_awaited()

    async def test_valid_session_cookie_is_accepted(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """A role-less caller (the read-only profile) reads a
        non-confidential Ticket."""
        ticket, row = await _ticket_with_pull_request(ticket_factory, seed)

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        assert _ids(response) == [str(row.id)]

    async def test_valid_api_key_is_accepted_and_processed(
        self,
        client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        user_factory: Factory,
        api_key_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A valid selected API key authenticates the caller and runs the
        API-key operational effect (`last_used_at` debouncing)."""
        ticket, row = await _ticket_with_pull_request(ticket_factory, seed)
        user: User = await user_factory()
        token, digest = _make_api_key_credential()
        key = await api_key_factory(user_id=user.id, key_hash=digest)
        touch = AsyncMock()
        monkeypatch.setattr(dependencies._last_used_debouncer, "touch", touch)

        response = await client.get(
            _url(ticket), headers={"Authorization": f"Bearer {token}"}
        )

        assert response.status_code == 200
        assert _ids(response) == [str(row.id)]
        touch.assert_awaited_once()
        assert touch.await_args is not None
        assert touch.await_args.args[0] == key.id

    async def test_eligible_jwt_triggers_sliding_refresh(
        self,
        client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        session_factory: Callable[..., Awaitable[Session]],
        redis_client: redis_asyncio.Redis,
    ) -> None:
        """Authentication is wired end-to-end through `get_current_user`,
        so a valid JWT participates in sliding session refresh
        (authentication.md, Token refresh)."""
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        session = await session_factory()
        old_iat = datetime.now(UTC) - timedelta(hours=settings.jwt_expiry_hours * 0.6)
        issued = issue_token(
            user_id=session.user_id,
            session_id=session.id,
            issued_at=old_iat,
            session_deadline=session.expires_at,
            jwt_expiry_hours=settings.jwt_expiry_hours,
            secret_key=settings.jwt_secret_key.get_secret_value(),
        )

        response = await client.get(
            _url(ticket), headers={"Authorization": f"Bearer {issued.token}"}
        )

        assert response.status_code == 200
        assert response.headers["set-cookie"].startswith(f"{SESSION_COOKIE_NAME}=")

    @pytest.mark.parametrize(
        "credential",
        [
            {"headers": {"Authorization": "Bearer invalid-token"}},
            {"headers": {"Authorization": "Bearer stl_ak_" + "0" * 32}},
            {"cookies": {SESSION_COOKIE_NAME: "invalid-session-token"}},
        ],
        ids=["bearer", "unknown-api-key", "cookie"],
    )
    async def test_invalid_selected_credential_returns_401_before_the_service(
        self,
        client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
        credential: dict[str, dict[str, str]],
    ) -> None:
        """Never a fallback to an unauthenticated read, even for a
        non-confidential Ticket, a missing Ticket, or a malformed locator."""
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        spy = _spy(monkeypatch)
        for name, value in credential.get("cookies", {}).items():
            client.cookies.set(name, value)

        for target in (locator(ticket), f"SNTL-{MAX_SEQUENCE}", "not-a-ticket"):
            response = await client.get(
                _url(target), headers=credential.get("headers", {})
            )
            assert response.status_code == 401
            assert response.json() == UNAUTHENTICATED

        spy.assert_not_awaited()

    async def test_invalid_bearer_never_falls_back_to_a_valid_cookie(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        spy = _spy(monkeypatch)

        response = await authenticated_client.get(
            _url(ticket), headers={"Authorization": "Bearer invalid-token"}
        )

        assert response.status_code == 401
        assert response.json() == UNAUTHENTICATED
        spy.assert_not_awaited()


@pytest.mark.e2e
class TestRolesResolvedOnce:
    async def test_roles_are_loaded_once_per_request(
        self,
        admin_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ticket, row = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )
        calls: list[uuid.UUID] = []
        original = user_service.get_user_roles

        async def _spy_roles(db: Any, user_id: uuid.UUID) -> list[Role]:
            calls.append(user_id)
            return await original(db, user_id)

        monkeypatch.setattr(user_service, "get_user_roles", _spy_roles)

        response = await admin_client.get(_url(ticket))

        assert response.status_code == 200
        assert _ids(response) == [str(row.id)]
        assert calls == [authenticated_user.id]


# ---------------------------------------------------------------------------
# Ticket identifier resolution and accessibility (identical 404)
# ---------------------------------------------------------------------------

_LOCATOR_SHAPES = [
    pytest.param(lambda t: "SNTL-0", id="zero"),
    pytest.param(lambda t: "sntl-1", id="lowercase-literal"),
    pytest.param(lambda t: "SNTL-01", id="zero-padded-literal"),
    pytest.param(lambda t: "not-a-ticket", id="free-text"),
    pytest.param(lambda t: f"sntl-{t.sequence_id}", id="lowercase-of-existing"),
    pytest.param(lambda t: f"SNTL-0{t.sequence_id}", id="zero-padded-of-existing"),
    pytest.param(lambda t: f"SNTL-{MAX_SEQUENCE + 1}", id="overflow"),
    pytest.param(lambda t: str(t.id), id="ticket-uuid"),
    pytest.param(lambda t: f"SNTL-{MAX_SEQUENCE}", id="well-formed-missing"),
]
"""Every non-canonical or missing locator; the Ticket's canonical locator
would succeed (testing-strategy.md, Ticket identifier and read-contract
coverage)."""


@pytest.mark.e2e
class TestTicketNotFound:
    @pytest.mark.parametrize("build_locator", _LOCATOR_SHAPES)
    async def test_invalid_or_missing_locator_returns_the_identical_404(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        build_locator: Callable[[Ticket], str],
    ) -> None:
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        assert (await authenticated_client.get(_url(ticket))).status_code == 200

        response = await authenticated_client.get(_url(build_locator(ticket)))

        assert response.status_code == 404
        assert response.content == NOT_FOUND

    async def test_non_entitled_authenticated_read_is_the_identical_404(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """A role-less caller (effective scope `non_confidential`) without
        a grant or maintainership."""
        hidden, _ = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )

        inaccessible = await authenticated_client.get(_url(hidden))
        missing = await authenticated_client.get(_url(f"SNTL-{MAX_SEQUENCE}"))

        assert inaccessible.status_code == missing.status_code == 404
        assert inaccessible.content == missing.content == NOT_FOUND

    @pytest.mark.parametrize("name", ["pull_request_type", "state"])
    async def test_invalid_enum_filter_on_an_inaccessible_ticket_is_the_404(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        name: str,
    ) -> None:
        """Parent accessibility precedes the invalid-filter empty page."""
        hidden, _ = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )

        responses = [
            await authenticated_client.get(_url(target), params={name: "bogus"})
            for target in (locator(hidden), f"SNTL-{MAX_SEQUENCE}", "not-a-ticket")
        ]

        assert [r.status_code for r in responses] == [404, 404, 404]
        assert {r.content for r in responses} == {NOT_FOUND}


# ---------------------------------------------------------------------------
# Accessibility of the read through HTTP (canonical predicate branches)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestAccessibility:
    @pytest.mark.parametrize(
        ("branch", "visible"),
        [
            pytest.param("grant", True, id="explicit-grant"),
            pytest.param("maintainer", True, id="included-package-maintainer"),
            pytest.param("restricted", False, id="restricted-analyst-denied"),
            pytest.param("excluded-maintainer", False, id="excluded-package"),
        ],
    )
    async def test_confidential_ticket_visibility_branches(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        user_role_factory: Factory,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_maintainer_factory: Factory,
        seed: _Seed,
        branch: str,
        visible: bool,
    ) -> None:
        ticket, row = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.RESTRICTED_ANALYST.value
        )
        if branch == "grant":
            await ticket_access_grant_factory(
                ticket_id=ticket.id, user_id=authenticated_user.id
            )
        elif branch in ("maintainer", "excluded-maintainer"):
            package = await ticket_package_factory(
                ticket_id=ticket.id,
                deleted_at=(
                    datetime(2026, 12, 20, tzinfo=UTC)
                    if branch == "excluded-maintainer"
                    else None
                ),
            )
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=authenticated_user.id
            )

        response = await authenticated_client.get(_url(ticket))

        if visible:
            assert response.status_code == 200
            assert _ids(response) == [str(row.id)]
        else:
            assert response.status_code == 404
            assert response.content == NOT_FOUND

    async def test_scope_all_caller_reads_a_confidential_ticket(
        self, admin_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """`admin` has scope `all`: no grant or maintainership needed."""
        ticket, row = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )

        response = await admin_client.get(_url(ticket))

        assert response.status_code == 200
        assert _ids(response) == [str(row.id)]


# ---------------------------------------------------------------------------
# Request validation (global 422)
# ---------------------------------------------------------------------------


def _query_error(name: str, msg: str, type_: str) -> dict[str, Any]:
    return {"loc": ["query", name], "msg": msg, "type": type_}


_GE_1 = ("Input should be greater than or equal to 1", "greater_than_equal")
_LE_INT_MAX = ("Input should be less than or equal to 2147483647", "less_than_equal")
_INT_PARSING = (
    "Input should be a valid integer, unable to parse string as an integer",
    "int_parsing",
)

_INVALID = [
    pytest.param(
        "sort_by", "fictional_sort_field", _SORT_BY_ERROR, "enum", id="sort-by-unknown"
    ),
    pytest.param(
        "sort_by", "created_at", _SORT_BY_ERROR, "enum", id="sort-by-local-chronology"
    ),
    pytest.param(
        "sort_by",
        "upstream_updated_at",
        _SORT_BY_ERROR,
        "enum",
        id="sort-by-ibs-field",
    ),
    pytest.param(
        "sort_by",
        "UPSTREAM_CREATED_AT",
        _SORT_BY_ERROR,
        "enum",
        id="sort-by-uppercase",
    ),
    pytest.param(
        "sort_order",
        "sideways",
        "Input should be 'asc' or 'desc'",
        "enum",
        id="sort-order-unknown",
    ),
    pytest.param(
        "sort_order",
        "ASC",
        "Input should be 'asc' or 'desc'",
        "enum",
        id="sort-order-uppercase",
    ),
    pytest.param("page", "0", *_GE_1, id="page-0"),
    pytest.param("page", "-1", *_GE_1, id="page-negative"),
    pytest.param("page", "abc", *_INT_PARSING, id="page-not-a-number"),
    pytest.param("page", "2147483648", *_LE_INT_MAX, id="page-int-max-plus-1"),
    pytest.param("per_page", "0", *_GE_1, id="per-page-0"),
    pytest.param(
        "per_page",
        "101",
        "Input should be less than or equal to 100",
        "less_than_equal",
        id="per-page-101",
    ),
    pytest.param("per_page", "1.5", *_INT_PARSING, id="per-page-fraction"),
]

_LENGTH_LIMITED = ["package_name", "codestream_name", "pull_request_type", "state"]
_TOO_LONG = (
    "String should have at most 500 characters",
    "string_too_long",
)


@pytest.mark.e2e
class TestRequestValidation:
    @pytest.mark.parametrize(("name", "value", "msg", "type_"), _INVALID)
    async def test_invalid_parameter_returns_the_validation_envelope(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
        value: str,
        msg: str,
        type_: str,
    ) -> None:
        """api-spec.md, Sort Parameter Validation and Pagination: never a
        silent fallback or clamp."""
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        spy = _spy(monkeypatch)

        response = await authenticated_client.get(_url(ticket), params={name: value})

        assert response.status_code == 422
        assert response.json() == validation_error(_query_error(name, msg, type_))
        spy.assert_not_awaited()

    async def test_pagination_bounds_are_accepted(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        ticket, row = await _ticket_with_pull_request(ticket_factory, seed)

        first = await authenticated_client.get(
            _url(ticket), params={"page": "1", "per_page": "1"}
        )
        last = await authenticated_client.get(
            _url(ticket), params={"page": "2147483647", "per_page": "100"}
        )

        assert first.status_code == 200
        assert _ids(first) == [str(row.id)]
        assert first.json()["meta"] == {"total": 1, "page": 1, "per_page": 1}
        assert last.status_code == 200
        assert last.json() == {
            "data": [],
            "meta": {"total": 1, "page": 2147483647, "per_page": 100},
        }

    @pytest.mark.parametrize("name", _LENGTH_LIMITED)
    async def test_string_parameter_over_500_characters_is_a_validation_error(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
        name: str,
    ) -> None:
        """api-spec.md, Query Parameter Length Limit; exactly 500 is
        accepted (and matches nothing)."""
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)

        accepted = await authenticated_client.get(
            _url(ticket), params={name: "x" * 500}
        )
        spy = _spy(monkeypatch)
        rejected = await authenticated_client.get(
            _url(ticket), params={name: "x" * 501}
        )

        assert accepted.status_code == 200
        assert accepted.json() == _EMPTY_PAGE
        assert rejected.status_code == 422
        assert rejected.json() == validation_error(_query_error(name, *_TOO_LONG))
        spy.assert_not_awaited()

    async def test_nul_in_a_string_parameter_is_a_validation_error(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """One representative of the shared check (api-spec.md, Inadmissible
        Characters in Request Input), before the scoped 404."""
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        spy = _spy(monkeypatch)

        for target in (locator(ticket), f"SNTL-{MAX_SEQUENCE}"):
            response = await authenticated_client.get(
                f"{_url(target)}?package_name=fictional%00package"
            )
            assert response.status_code == 422
            assert response.json() == validation_error(
                {"loc": ["query", "package_name"], **REQUEST_INPUT_ERROR}
            )
            assert "fictional" not in response.text

        spy.assert_not_awaited()

    async def test_validation_precedes_the_scoped_not_found(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """An invalid `sort_by` on a missing, malformed, or inaccessible
        Ticket is the 422, not `TICKET_NOT_FOUND`."""
        hidden, _ = await _ticket_with_pull_request(
            ticket_factory, seed, is_confidential=True
        )
        expected = validation_error(_query_error("sort_by", _SORT_BY_ERROR, "enum"))

        for target in (f"SNTL-{MAX_SEQUENCE}", "not-a-ticket", locator(hidden)):
            response = await authenticated_client.get(
                _url(target), params={"sort_by": "fictional_sort_field"}
            )
            assert response.status_code == 422
            assert response.json() == expected

    async def test_rejected_values_are_never_echoed(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        ticket, _ = await _ticket_with_pull_request(ticket_factory, seed)
        params: list[dict[str, str]] = [
            {"sort_by": "fictional-marker"},
            {"sort_order": "fictional-marker"},
            {"page": "fictional-marker"},
            {"per_page": "fictional-marker"},
            {"package_name": "fictional-marker" + "x" * 500},
            {"pull_request_type": "fictional-marker" + "x" * 500},
            {"state": "fictional-marker" + "x" * 500},
        ]

        for query in params:
            response = await authenticated_client.get(_url(ticket), params=query)
            assert response.status_code == 422
            assert "fictional-marker" not in response.text


# ---------------------------------------------------------------------------
# Enum filters and undeclared parameters
# ---------------------------------------------------------------------------

_INVALID_ENUM_VALUES = [
    pytest.param("bogus", id="unknown"),
    pytest.param("open,merged", id="comma-separated"),
    pytest.param("package,codestream", id="comma-separated-types"),
    pytest.param("OPEN", id="wrong-case"),
    pytest.param("Package", id="wrong-case-type"),
    pytest.param("", id="empty"),
]


@pytest.mark.e2e
class TestQueryShape:
    @pytest.mark.parametrize("name", ["pull_request_type", "state"])
    @pytest.mark.parametrize("value", _INVALID_ENUM_VALUES)
    async def test_invalid_enum_filter_is_an_empty_page(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        name: str,
        value: str,
    ) -> None:
        """api-spec.md, Enum Filter Validation: an all-invalid filter set
        returns an empty result, never an error; the Ticket has a row of
        every type and state."""
        ticket: Ticket = await ticket_factory()
        track = await seed.track(ticket)
        for pull_request_type in _TYPES:
            for state in _STATES:
                await seed.pull_request(
                    track, pull_request_type=pull_request_type, state=state
                )

        response = await authenticated_client.get(_url(ticket), params={name: value})

        assert response.status_code == 200
        assert response.json() == _EMPTY_PAGE

    async def test_repeated_enum_filter_is_single_valued(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """Not `repeatable` (api-spec.md, Enum Filter Validation): one value
        is applied, never an OR of both."""
        ticket: Ticket = await ticket_factory()
        track = await seed.track(ticket)
        for state in _STATES:
            await seed.pull_request(track, state=state)

        response = await authenticated_client.get(
            f"{_url(ticket)}?state=open&state=merged"
        )

        assert response.status_code == 200
        assert response.json()["meta"]["total"] == 1
        assert {item["state"] for item in response.json()["data"]} <= {"open", "merged"}

    async def test_undeclared_parameters_are_ignored(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """Unknown names (including a lookalike `sort`) are ignored, even
        with a value a declared parameter of that name would reject."""
        ticket: Ticket = await ticket_factory()
        track = await seed.track(ticket)
        for _ in range(2):
            await seed.pull_request(track)

        plain = await authenticated_client.get(_url(ticket))
        decorated = await authenticated_client.get(
            _url(ticket),
            params={
                "foo": "bar",
                "sort": "x",
                "order": "sideways",
                "limit": "abc",
                "type": "bogus",
                "incident_number": "abc",
            },
        )

        assert plain.status_code == 200
        assert plain.json()["meta"]["total"] == 2
        assert decorated.status_code == 200
        assert decorated.content == plain.content


# ---------------------------------------------------------------------------
# Envelope and exact item JSON (Testing Requirement 17)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
class TestEnvelope:
    async def test_example_item(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        seed: _Seed,
    ) -> None:
        """The List Pull Requests response example. The upstream time is
        persisted with a +02:00 offset and serialized as the same UTC
        instant with `Z`; an open pull request has `upstream_closed_at:
        null`. The item has exactly the documented fields."""
        ticket: Ticket = await ticket_factory()
        package = await ticket_package_factory(
            ticket_id=ticket.id, package_name="example-package"
        )
        track = await seed.track(ticket, "SUSE:SLFO:1.2", package=package)
        row = await seed.pull_request(
            track,
            pull_request_type="package",
            repository="pool/example-package",
            number=12,
            state="open",
            upstream_created_at=datetime(2026, 12, 10, 11, 15, tzinfo=_CEST),
        )

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        body = response.json()
        assert body == {
            "data": [
                {
                    "id": str(row.id),
                    "pull_request_type": "package",
                    "package_name": "example-package",
                    "codestream_name": "SUSE:SLFO:1.2",
                    "repository": "pool/example-package",
                    "number": 12,
                    "state": "open",
                    "url": "https://src.suse.de/pool/example-package/pulls/12",
                    "upstream_created_at": "2026-12-10T09:15:00Z",
                    "upstream_closed_at": None,
                }
            ],
            "meta": {"total": 1, "page": 1, "per_page": 20},
        }
        (item,) = body["data"]
        assert set(item) == _ITEM_FIELDS

    @pytest.mark.parametrize("state", ["merged", "closed"])
    async def test_finished_codestream_pull_request(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        seed: _Seed,
        state: str,
    ) -> None:
        """A merged or closed pull request carries its closing time in UTC;
        the local row timestamps are never exposed."""
        ticket: Ticket = await ticket_factory()
        track = await seed.track(ticket)
        row = await seed.pull_request(
            track,
            pull_request_type="codestream",
            repository="products/EXAMPLE",
            number=27,
            state=state,
            upstream_created_at=datetime(2026, 12, 11, 8, 0, tzinfo=UTC),
            upstream_closed_at=datetime(2026, 12, 12, 1, 30, 15, tzinfo=_CEST),
        )

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        (item,) = response.json()["data"]
        assert set(item) == _ITEM_FIELDS
        assert item == {
            "id": str(row.id),
            "pull_request_type": "codestream",
            "package_name": _PACKAGE,
            "codestream_name": _CODESTREAM,
            "repository": "products/EXAMPLE",
            "number": 27,
            "state": state,
            "url": "https://src.suse.de/products/EXAMPLE/pulls/27",
            "upstream_created_at": "2026-12-11T08:00:00Z",
            "upstream_closed_at": "2026-12-11T23:30:15Z",
        }
        for local in ("created_at", "updated_at", "ticket_package_track_id"):
            assert local not in item

    async def test_accessible_ticket_without_pull_requests_is_empty(
        self, authenticated_client: AsyncClient, ticket_factory: Factory, seed: _Seed
    ) -> None:
        """The Ticket has a Git track without rows; another Ticket's row is
        never listed."""
        ticket: Ticket = await ticket_factory()
        await seed.track(ticket)
        other: Ticket = await ticket_factory()
        await seed.pull_request(await seed.track(other))

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        assert response.json() == _EMPTY_PAGE


# ---------------------------------------------------------------------------
# Filters, sorting, and pagination reach the service (wiring only)
# ---------------------------------------------------------------------------

_T0 = datetime(2026, 12, 12, 8, 0, tzinfo=UTC)


@pytest.mark.e2e
class TestQueryWiring:
    async def test_filters_sorting_and_pagination_through_http(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        seed: _Seed,
    ) -> None:
        """Two rows match every filter; each other row differs in exactly
        one filtered field. `first` was opened earlier but closed later
        than `second`, so the two sort fields order them oppositely. An
        open row that matches every filter but `state` sorts last for
        `upstream_closed_at` in both directions. One pull request has rows
        on both tracks and appears once for each."""
        ticket: Ticket = await ticket_factory()
        package = await ticket_package_factory(
            ticket_id=ticket.id, package_name=_PACKAGE
        )
        track = await seed.track(ticket, package=package)
        other_track = await seed.track(ticket, _OTHER_CODESTREAM, package=package)
        other_name = await seed.track(ticket, package_name="other-example-pkg")
        merged: dict[str, Any] = {"pull_request_type": "codestream", "state": "merged"}
        first = await seed.pull_request(
            track,
            **merged,
            repository="products/EXAMPLE",
            number=1,
            upstream_created_at=_T0,
            upstream_closed_at=_T0 + timedelta(hours=5),
        )
        second = await seed.pull_request(
            track,
            **merged,
            repository="products/EXAMPLE",
            number=2,
            upstream_created_at=_T0 + timedelta(hours=1),
            upstream_closed_at=_T0 + timedelta(hours=4),
        )
        twin = await seed.pull_request(
            other_track,
            **merged,
            repository="products/EXAMPLE",
            number=1,
            upstream_created_at=_T0,
            upstream_closed_at=_T0 + timedelta(hours=5),
        )
        non_matching = [
            twin,
            await seed.pull_request(other_name, **merged),
            await seed.pull_request(track, pull_request_type="package", state="merged"),
            await seed.pull_request(
                track, pull_request_type="codestream", state="open"
            ),
        ]
        filters = {
            "package_name": _PACKAGE,
            "codestream_name": _CODESTREAM,
            "pull_request_type": "codestream",
            "state": "merged",
        }

        async def _get(**params: str) -> httpx.Response:
            response = await authenticated_client.get(_url(ticket), params=params)
            assert response.status_code == 200
            return response

        unfiltered = await _get()
        assert set(_ids(unfiltered)) == {
            str(r.id) for r in (first, second, *non_matching)
        }
        assert unfiltered.json()["meta"] == {
            "total": 2 + len(non_matching),
            "page": 1,
            "per_page": 20,
        }
        same_pull_request = [
            (item["codestream_name"], item["repository"], item["number"])
            for item in unfiltered.json()["data"]
            if item["id"] in {str(first.id), str(twin.id)}
        ]
        assert sorted(same_pull_request) == [
            (_CODESTREAM, "products/EXAMPLE", 1),
            (_OTHER_CODESTREAM, "products/EXAMPLE", 1),
        ]

        expected = {
            (): [second, first],
            (("sort_order", "asc"),): [first, second],
            (("sort_by", "upstream_closed_at"),): [first, second],
            (("sort_by", "upstream_closed_at"), ("sort_order", "asc")): [
                second,
                first,
            ],
        }
        for ordering, rows in expected.items():
            response = await _get(**filters, **dict(ordering))
            assert _ids(response) == [str(r.id) for r in rows], ordering
            assert response.json()["meta"] == {"total": 2, "page": 1, "per_page": 20}

        open_row = non_matching[-1]
        without_state = {k: v for k, v in filters.items() if k != "state"}
        for sort_order in ("asc", "desc"):
            response = await _get(
                **without_state, sort_by="upstream_closed_at", sort_order=sort_order
            )
            assert _ids(response)[-1] == str(open_row.id), sort_order
            assert response.json()["meta"]["total"] == 3

        second_page = await _get(**filters, page="2", per_page="1")
        assert _ids(second_page) == [str(first.id)]
        assert second_page.json()["meta"] == {"total": 2, "page": 2, "per_page": 1}

        beyond = await _get(**filters, page="3", per_page="1")
        assert beyond.json() == {
            "data": [],
            "meta": {"total": 2, "page": 3, "per_page": 1},
        }


# ---------------------------------------------------------------------------
# OpenAPI contract
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestOpenApiContract:
    @staticmethod
    def _spec() -> dict[str, Any]:
        spec: dict[str, Any] = app.openapi()
        return spec

    def _operation(self) -> dict[str, Any]:
        operation: dict[str, Any] = self._spec()["paths"][_PATH]["get"]
        return operation

    def _schema(self, name: str) -> dict[str, Any]:
        schema: dict[str, Any] = self._spec()["components"]["schemas"][name]
        return schema

    def _resolve(self, schema: dict[str, Any]) -> dict[str, Any]:
        if "$ref" in schema:
            return self._schema(schema["$ref"].rsplit("/", 1)[-1])
        return schema

    @staticmethod
    def _ref_name(content: dict[str, Any]) -> str:
        ref: str = content["application/json"]["schema"]["$ref"]
        return ref.rsplit("/", 1)[-1]

    def _parameters(self) -> dict[str, dict[str, Any]]:
        return {p["name"]: p for p in self._operation()["parameters"]}

    def test_get_operation_with_summary_description_and_tag(self) -> None:
        assert set(self._spec()["paths"][_PATH]) == {"get"}
        operation = self._operation()
        assert operation["tags"] == ["Git Track Release Detection"]
        assert operation["summary"] == "List pull requests"
        assert operation["description"]
        assert "requestBody" not in operation

    def test_declared_parameters(self) -> None:
        parameters = self._parameters()
        query = {
            "package_name",
            "codestream_name",
            "pull_request_type",
            "state",
            "sort_by",
            "sort_order",
            "page",
            "per_page",
        }

        assert {n for n, p in parameters.items() if p["in"] == "query"} == query
        assert {n for n, p in parameters.items() if p["in"] == "path"} == {"ticket_id"}
        ticket_id = parameters["ticket_id"]
        assert ticket_id["required"] is True
        assert ticket_id["schema"]["type"] == "string"
        for constraint in ("format", "pattern"):
            assert constraint not in ticket_id["schema"]
        for name in query:
            assert parameters[name]["required"] is False

        sort_by = parameters["sort_by"]["schema"]
        assert self._resolve(sort_by)["enum"] == [
            "upstream_created_at",
            "upstream_closed_at",
        ]
        assert sort_by["default"] == "upstream_created_at"
        sort_order = parameters["sort_order"]["schema"]
        assert self._resolve(sort_order)["enum"] == ["asc", "desc"]
        assert sort_order["default"] == "desc"
        page = parameters["page"]["schema"]
        assert (page["minimum"], page["maximum"], page["default"]) == (
            1,
            2147483647,
            1,
        )
        per_page = parameters["per_page"]["schema"]
        assert (per_page["minimum"], per_page["maximum"], per_page["default"]) == (
            1,
            100,
            20,
        )

    @pytest.mark.parametrize(
        ("name", "values"),
        [("pull_request_type", _TYPES), ("state", _STATES)],
    )
    def test_enum_filters_publish_their_values_on_a_string(
        self, name: str, values: list[str]
    ) -> None:
        """Published, not enforced (api-spec.md, Enum Filter Validation >
        Published values): single-valued, so no array."""
        schema = self._parameters()[name]["schema"]

        assert schema["type"] == "string"
        assert schema["enum"] == values
        assert "anyOf" not in schema

    @pytest.mark.parametrize("name", _LENGTH_LIMITED)
    def test_string_filters_publish_the_length_limit(self, name: str) -> None:
        """api-spec.md, Query Parameter Length Limit; Published Input
        Constraints."""
        schema = self._parameters()[name]["schema"]

        assert schema["type"] == "string"
        assert schema["maxLength"] == 500

    def test_documented_responses(self) -> None:
        """200, the scoped `TICKET_NOT_FOUND`, and the global 401, 422, and
        500; no endpoint-specific error (List Pull Requests)."""
        responses = self._operation()["responses"]

        assert set(responses) == {"200", "401", "404", "422", "500"}
        assert self._ref_name(responses["200"]["content"]) == (
            "GitPullRequestListResponse"
        )
        assert self._ref_name(responses["404"]["content"]) == "ErrorResponse"
        assert "TICKET_NOT_FOUND" in responses["404"]["description"]

    def test_list_envelope(self) -> None:
        envelope = self._schema("GitPullRequestListResponse")

        assert set(envelope["properties"]) == {"data", "meta"}
        assert set(envelope["required"]) == {"data", "meta"}
        data = envelope["properties"]["data"]
        assert data["type"] == "array"
        assert data["items"]["$ref"].endswith("/GitPullRequestItem")
        meta = self._resolve(envelope["properties"]["meta"])
        assert set(meta["properties"]) == {"total", "page", "per_page"}
        assert set(meta["required"]) == {"total", "page", "per_page"}

    def test_item_schema_has_exactly_the_documented_fields(self) -> None:
        """Testing Requirement 17: no author, reviewer, title, body,
        branch, commit, or local row timestamp is published."""
        schema = self._schema("GitPullRequestItem")
        properties = schema["properties"]

        assert set(properties) == _ITEM_FIELDS
        assert set(schema["required"]) == _ITEM_FIELDS
        assert properties["id"]["format"] == "uuid"
        assert self._resolve(properties["pull_request_type"])["enum"] == _TYPES
        assert self._resolve(properties["state"])["enum"] == _STATES
        assert properties["number"]["type"] == "integer"
        for name in ("package_name", "codestream_name", "repository", "url"):
            assert properties[name]["type"] == "string"
            assert "anyOf" not in properties[name]
        assert properties["upstream_created_at"]["format"] == "date-time"
        assert "anyOf" not in properties["upstream_created_at"]
        assert properties["upstream_closed_at"]["anyOf"] == [
            {"type": "string", "format": "date-time"},
            {"type": "null"},
        ]
