"""End-to-end tests for the Ticket package-tree endpoint
(`backend/app/api/v1/ticket_packages.py`).

See docs/features/packages/package-model.md (API Endpoints > List Ticket
Packages) for the endpoint contract, docs/features/tickets/tickets.md
(Response Schemas > ProductDetail, TrackDetail, TrackMilestones,
PackageDetail), docs/features/tickets/ticket-deadlines.md (Evaluation
Instant, API Surface), and docs/api-spec.md (Authentication and
Authorization, Ticket Accessibility Check, Ticket Identifier Resolution,
Response Format). Tree projection, milestone, ordering, N+1, and
independent-session race coverage lives in
tests/test_services/test_package_service.py; these tests cover the HTTP
contract.
"""

from __future__ import annotations

import typing
from collections.abc import Awaitable, Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1 import ticket_packages as route
from app.core.enums import (
    CurrentPhase,
    DeliveryStatus,
    LifecyclePhase,
    MilestoneStatus,
    NonActionableReason,
    PackageStatus,
    ProductReleaseEvidence,
    Role,
    Severity,
    WorkflowType,
)
from app.core.identifiers import format_ticket_id
from app.main import app
from app.models.ticket import Ticket
from app.models.ticket_access_grant import TicketAccessGrant
from app.models.user import User
from app.models.user_role import UserRole
from app.schemas import package as schemas
from app.services import package_service

Factory = Callable[..., Awaitable[Any]]

_NOT_FOUND = {"code": "TICKET_NOT_FOUND", "detail": "Ticket not found."}
_UNAUTHENTICATED = {
    "code": "AUTH_NOT_AUTHENTICATED",
    "detail": "Authentication required",
}
_PATH = "/api/v1/tickets/{ticket_id}/packages"
_CREATED_AT = datetime(2026, 3, 10, 14, 37, 21, tzinfo=UTC)
_NOW = datetime(2026, 3, 11, 12, 0, tzinfo=UTC)
_EXCLUDED_AT = datetime(2026, 3, 10, 18, 0, tzinfo=UTC)
_OVERRIDE_SET_AT = datetime(2026, 3, 10, 16, 5, tzinfo=UTC)


def _url(ticket: Ticket | str) -> str:
    locator = (
        ticket if isinstance(ticket, str) else format_ticket_id(ticket.sequence_id)
    )
    return _PATH.format(ticket_id=locator)


@pytest.fixture
def authenticated_user(
    _authenticated_user_and_client: tuple[User, AsyncClient],
) -> User:
    """The role-less `User` behind `authenticated_client`."""
    return _authenticated_user_and_client[0]


class Clock:
    """Controlled evaluation-instant source: each capture pops the next
    queued instant (or reuses `_NOW`) and is recorded in `calls`."""

    def __init__(self) -> None:
        self.queue: list[datetime] = []
        self.calls: list[datetime] = []

    def now(self) -> datetime:
        instant = self.queue.pop(0) if self.queue else _NOW
        self.calls.append(instant)
        return instant


@pytest.fixture
def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """Replaces the endpoint's single evaluation-instant capture."""
    clock = Clock()
    monkeypatch.setattr(route, "_utc_now", clock.now)
    return clock


@pytest.mark.e2e
class TestAuthentication:
    async def test_request_without_credential_returns_401_before_lookup(
        self,
        client: AsyncClient,
        ticket_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        spy = AsyncMock()
        monkeypatch.setattr(package_service, "get_ticket_packages", spy)

        for locator in (format_ticket_id(ticket.sequence_id), "not-a-ticket"):
            response = await client.get(_url(locator))
            assert response.status_code == 401
            assert response.json() == _UNAUTHENTICATED

        spy.assert_not_awaited()

    async def test_roleless_caller_reads_a_non_confidential_tree(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        package = await ticket_package_factory(ticket_id=ticket.id)

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        assert [p["id"] for p in response.json()["data"]] == [str(package.id)]

    async def test_invalid_credential_returns_401_before_lookup(
        self, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spy = AsyncMock()
        monkeypatch.setattr(package_service, "get_ticket_packages", spy)

        for locator in ("SNTL-1", "not-a-ticket"):
            response = await client.get(
                _url(locator), headers={"Authorization": "Bearer invalid-token"}
            )
            assert response.status_code == 401
            assert response.json() == _UNAUTHENTICATED

        spy.assert_not_awaited()


@pytest.mark.e2e
class TestListTicketPackagesEndpoint:
    async def test_returns_the_complete_tree_in_the_wire_format(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: Clock,
        ticket_factory: Factory,
        cve_factory: Factory,
        product_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_track_factory: Factory,
        ticket_package_product_factory: Factory,
        user_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        cve = await cve_factory(severity=Severity.CRITICAL.value)
        ticket: Ticket = await ticket_factory(cve_id=cve.id, created_at=_CREATED_AT)
        package = await ticket_package_factory(
            ticket_id=ticket.id, package_name="example-lib"
        )
        excluded = await ticket_package_factory(
            ticket_id=ticket.id, package_name="example-tool", deleted_at=_EXCLUDED_AT
        )
        # Inserted out of username order; one is inactive, one a bot.
        zoe = await user_factory(
            username="zoe.maint", full_name="Zoe Maint", active=False
        )
        ann = await user_factory(username="ann.maint", full_name=None)
        bot = await user_factory(username="maint-bot", full_name="Bot", bot=True)
        for user in (zoe, ann):
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=user.id
            )
        await ticket_package_maintainer_factory(
            ticket_package_id=excluded.id, user_id=bot.id
        )
        track = await ticket_package_track_factory(
            ticket_package_id=package.id,
            reference="Example:Codestream:1:Update",
            status=PackageStatus.NOT_AFFECTED.value,
        )
        eol_product = await product_factory(
            cpe="cpe:/o:example:beta:1",
            display_name="Example Beta 1",
            general_support_end_date=date(2020, 1, 1),
        )
        supported = await product_factory(
            cpe="cpe:/o:example:alpha:1",
            display_name="Example Alpha 1",
            general_support_end_date=date(2030, 1, 1),
        )
        occurrence = await ticket_package_product_factory(
            ticket_package_track_id=track.id, product_id=supported.id
        )
        # The role-less caller sees who set the override, a deactivated
        # setter included (package-model.md, Security; rbac.md, Actor
        # Identities).
        setter = await user_factory(
            username="eve.setter", full_name="Eve Setter", active=False
        )
        eol_occurrence = await ticket_package_product_factory(
            ticket_package_track_id=track.id,
            product_id=eol_product.id,
            eligible=False,
            is_eligible_override=True,
            eligibility_override_by_id=setter.id,
            eligibility_override_at=_OVERRIDE_SET_AT,
            release_evidence=ProductReleaseEvidence.CODESTREAM_GA,
        )

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"data"}
        assert body["data"] == [
            {
                "id": str(package.id),
                "package_name": "example-lib",
                "deleted_at": None,
                "actionable": True,
                "non_actionable_reason": None,
                "tracks": [
                    {
                        "id": str(track.id),
                        "workflow_type": "ibs",
                        "reference": "Example:Codestream:1:Update",
                        "status": "not_affected",
                        "delivery_status": "pending",
                        "delivery_relevant": False,
                        "deleted_at": None,
                        "actionable": True,
                        "non_actionable_reason": None,
                        "triage_due_at": "2026-03-13T14:37:21Z",
                        "submission_due_at": "2026-03-28T14:37:21Z",
                        "um_due_at": "2026-03-31T14:37:21Z",
                        "qa_due_at": "2026-04-09T14:37:21Z",
                        "release_due_at": "2026-04-09T14:37:21Z",
                        "milestones": {
                            "triage": "done",
                            "submission": "not_applicable",
                            "um": "not_applicable",
                            "qa": "not_applicable",
                        },
                        "current_phase": "done",
                        "products": [
                            {
                                "id": str(occurrence.id),
                                "product_cpe": "cpe:/o:example:alpha:1",
                                "product_name": "Example Alpha 1",
                                "eligible": True,
                                "is_eligible_override": False,
                                "eligibility_override_by": None,
                                "eligibility_override_at": None,
                                "release_evidence": None,
                                "released_at": None,
                                "lifecycle_phase": "general_support",
                                "deleted_at": None,
                                "actionable": True,
                                "non_actionable_reason": None,
                            },
                            {
                                "id": str(eol_occurrence.id),
                                "product_cpe": "cpe:/o:example:beta:1",
                                "product_name": "Example Beta 1",
                                "eligible": False,
                                "is_eligible_override": True,
                                "eligibility_override_by": {
                                    "id": str(setter.id),
                                    "username": "eve.setter",
                                    "full_name": "Eve Setter",
                                    "active": False,
                                    "bot": False,
                                    "avatar_url": None,
                                },
                                "eligibility_override_at": "2026-03-10T16:05:00Z",
                                # `codestream_ga` evidence has no time.
                                "release_evidence": "codestream_ga",
                                "released_at": None,
                                "lifecycle_phase": "eol",
                                "deleted_at": None,
                                "actionable": False,
                                "non_actionable_reason": "eol",
                            },
                        ],
                    }
                ],
                "maintainers": [
                    {
                        "id": str(ann.id),
                        "username": "ann.maint",
                        "full_name": None,
                        "active": True,
                        "bot": False,
                        "avatar_url": None,
                    },
                    {
                        "id": str(zoe.id),
                        "username": "zoe.maint",
                        "full_name": "Zoe Maint",
                        "active": False,
                        "bot": False,
                        "avatar_url": None,
                    },
                ],
            },
            {
                "id": str(excluded.id),
                "package_name": "example-tool",
                "deleted_at": "2026-03-10T18:00:00Z",
                "actionable": False,
                "non_actionable_reason": "package_excluded",
                "tracks": [],
                "maintainers": [
                    {
                        "id": str(bot.id),
                        "username": "maint-bot",
                        "full_name": "Bot",
                        "active": True,
                        "bot": True,
                        "avatar_url": None,
                    },
                ],
            },
        ]
        for secret in ("example.com", "email"):
            assert secret not in response.text

    async def test_null_sla_and_unobservable_phases_serialize_as_null(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: Clock,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_track_factory: Factory,
        ticket_package_product_factory: Factory,
    ) -> None:
        ignored: Ticket = await ticket_factory(status="Ignored")
        cve_less: Ticket = await ticket_factory(severity_manual=Severity.LOW.value)
        for ticket in (ignored, cve_less):
            package = await ticket_package_factory(ticket_id=ticket.id)
            track = await ticket_package_track_factory(
                ticket_package_id=package.id,
                workflow_type=WorkflowType.GIT.value,
                delivery_status=DeliveryStatus.IN_PROGRESS.value,
            )
            await ticket_package_product_factory(ticket_package_track_id=track.id)

        ignored_track = (await authenticated_client.get(_url(ignored))).json()["data"][
            0
        ]["tracks"][0]
        cve_less_track = (await authenticated_client.get(_url(cve_less))).json()[
            "data"
        ][0]["tracks"][0]

        assert {
            key: ignored_track[key]
            for key in (
                "triage_due_at",
                "submission_due_at",
                "um_due_at",
                "qa_due_at",
                "release_due_at",
                "current_phase",
            )
        } == dict.fromkeys(
            (
                "triage_due_at",
                "submission_due_at",
                "um_due_at",
                "qa_due_at",
                "release_due_at",
                "current_phase",
            )
        )
        assert ignored_track["milestones"] == dict.fromkeys(
            ("triage", "submission", "um", "qa")
        )
        assert cve_less_track["workflow_type"] == "git"
        assert cve_less_track["delivery_status"] == "in_progress"
        assert cve_less_track["delivery_relevant"] is True
        assert cve_less_track["milestones"] == {
            "triage": "pending",
            "submission": None,
            "um": None,
            "qa": None,
        }
        assert cve_less_track["current_phase"] == "triage"

    async def test_ticket_without_packages_returns_an_empty_list(
        self, authenticated_client: AsyncClient, ticket_factory: Factory
    ) -> None:
        ticket: Ticket = await ticket_factory()

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        assert response.json() == {"data": []}

    async def test_undeclared_query_parameters_are_ignored(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        ticket: Ticket = await ticket_factory()
        for name in ("b", "a"):
            await ticket_package_factory(ticket_id=ticket.id, package_name=name)

        response = await authenticated_client.get(
            _url(ticket),
            params={"sort_by": "package_name", "sort_order": "desc", "page": 2},
        )

        assert response.status_code == 200
        assert [p["package_name"] for p in response.json()["data"]] == ["a", "b"]


@pytest.mark.e2e
class TestEvaluationInstant:
    async def test_one_instant_and_its_utc_date_across_midnight(
        self,
        authenticated_client: AsyncClient,
        fixed_clock: Clock,
        ticket_factory: Factory,
        product_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_track_factory: Factory,
        ticket_package_product_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Two requests either side of UTC midnight: each captures exactly
        one instant and passes that instant's UTC date as the evaluation
        date, so a Product whose General Support ends on the first day is
        `general_support` before midnight and `eol` after it."""
        gs_end = date(2026, 3, 11)
        ticket: Ticket = await ticket_factory(
            severity_manual=Severity.HIGH.value, created_at=_CREATED_AT
        )
        package = await ticket_package_factory(ticket_id=ticket.id)
        track = await ticket_package_track_factory(ticket_package_id=package.id)
        product = await product_factory(general_support_end_date=gs_end)
        await ticket_package_product_factory(
            ticket_package_track_id=track.id, product_id=product.id
        )
        before_midnight = datetime(2026, 3, 11, 23, 59, 59, 999999, tzinfo=UTC)
        after_midnight = before_midnight + timedelta(microseconds=1)
        fixed_clock.queue.extend([before_midnight, after_midnight])
        original = package_service.get_ticket_packages
        received: list[tuple[date, datetime]] = []

        async def _spy(db: AsyncSession, **kwargs: Any) -> Any:
            received.append((kwargs["evaluation_date"], kwargs["evaluation_instant"]))
            return await original(db, **kwargs)

        monkeypatch.setattr(package_service, "get_ticket_packages", _spy)

        first = (await authenticated_client.get(_url(ticket))).json()["data"][0][
            "tracks"
        ][0]
        second = (await authenticated_client.get(_url(ticket))).json()["data"][0][
            "tracks"
        ][0]

        assert fixed_clock.calls == [before_midnight, after_midnight]
        assert received == [
            (date(2026, 3, 11), before_midnight),
            (date(2026, 3, 12), after_midnight),
        ]
        assert first["products"][0]["lifecycle_phase"] == "general_support"
        assert (first["actionable"], first["milestones"]["triage"]) == (True, "pending")
        assert second["products"][0]["lifecycle_phase"] == "eol"
        assert (second["actionable"], second["non_actionable_reason"]) == (
            False,
            "no_actionable_products",
        )
        assert second["milestones"]["triage"] == "not_applicable"


@pytest.mark.e2e
class TestTicketAccessibility:
    async def test_every_not_found_cause_returns_the_identical_response(
        self,
        authenticated_client: AsyncClient,
        ticket_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        visible: Ticket = await ticket_factory()
        confidential: Ticket = await ticket_factory(is_confidential=True)
        await ticket_package_factory(ticket_id=confidential.id)
        visible_id = format_ticket_id(visible.sequence_id)
        locators = [
            visible_id.lower(),
            "Sntl-" + visible_id.removeprefix("SNTL-"),
            f"%20{visible_id}",
            f"{visible_id}%20",
            f"SNTL-0{visible.sequence_id}",
            "SNTL-0",
            "SNTL-2147483648",
            "SNTL-99999999999999999999",
            "SNTL-",
            str(visible.id),
            "SNTL-2147483647",
            format_ticket_id(confidential.sequence_id),
        ]

        responses = [await authenticated_client.get(_url(loc)) for loc in locators]

        for locator, response in zip(locators, responses, strict=True):
            assert response.status_code == 404, locator
            assert response.json() == _NOT_FOUND, locator
            assert response.headers["content-type"] == "application/json"
        assert len({response.content for response in responses}) == 1

    @pytest.mark.parametrize(
        "branch", ["va_scope", "admin_scope", "grant", "maintainer"]
    )
    async def test_each_visibility_branch_allows_the_read(
        self,
        branch: str,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        user_role_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
        ticket_package_maintainer_factory: Factory,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        package = await ticket_package_factory(ticket_id=ticket.id)
        if branch == "va_scope":
            await user_role_factory(
                user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
            )
        elif branch == "admin_scope":
            await user_role_factory(
                user_id=authenticated_user.id, role=Role.ADMIN.value
            )
        elif branch == "grant":
            await ticket_access_grant_factory(
                ticket_id=ticket.id, user_id=authenticated_user.id
            )
        else:
            await ticket_package_maintainer_factory(
                ticket_package_id=package.id, user_id=authenticated_user.id
            )

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 200
        assert [p["id"] for p in response.json()["data"]] == [str(package.id)]

    async def test_authenticated_caller_without_a_path_gets_404(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        user_role_factory: Factory,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.RESTRICTED_ANALYST.value
        )

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 404
        assert response.json() == _NOT_FOUND

    async def test_mixed_visibility_exposes_only_visible_trees(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
    ) -> None:
        public: Ticket = await ticket_factory()
        granted: Ticket = await ticket_factory(is_confidential=True)
        hidden: Ticket = await ticket_factory(is_confidential=True)
        for ticket in (public, granted, hidden):
            await ticket_package_factory(ticket_id=ticket.id)
        await ticket_access_grant_factory(
            ticket_id=granted.id, user_id=authenticated_user.id
        )

        statuses = [
            (await authenticated_client.get(_url(t))).status_code
            for t in (public, granted, hidden)
        ]

        assert statuses == [200, 200, 404]

    async def test_access_lost_before_the_protected_selection_is_404(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        ticket_access_grant_factory: Factory,
        ticket_package_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Caller resolution happened before the grant is revoked; the
        protected selection alone decides the response."""
        ticket: Ticket = await ticket_factory(is_confidential=True)
        await ticket_package_factory(ticket_id=ticket.id)
        await ticket_access_grant_factory(
            ticket_id=ticket.id, user_id=authenticated_user.id
        )
        original = package_service.get_ticket_packages

        async def _revoke_then_read(db: AsyncSession, **kwargs: Any) -> Any:
            await db.execute(
                delete(TicketAccessGrant).where(
                    TicketAccessGrant.ticket_id == ticket.id
                )
            )
            return await original(db, **kwargs)

        monkeypatch.setattr(package_service, "get_ticket_packages", _revoke_then_read)

        response = await authenticated_client.get(_url(ticket))

        assert response.status_code == 404
        assert response.json() == _NOT_FOUND

    async def test_role_removed_during_the_request_applies_to_the_next_request(
        self,
        authenticated_client: AsyncClient,
        authenticated_user: User,
        ticket_factory: Factory,
        user_role_factory: Factory,
        ticket_package_factory: Factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ticket: Ticket = await ticket_factory(is_confidential=True)
        await ticket_package_factory(ticket_id=ticket.id)
        await user_role_factory(
            user_id=authenticated_user.id, role=Role.VULNERABILITY_ANALYST.value
        )
        original = package_service.get_ticket_packages

        async def _remove_role_then_read(db: AsyncSession, **kwargs: Any) -> Any:
            await db.execute(
                delete(UserRole).where(UserRole.user_id == authenticated_user.id)
            )
            return await original(db, **kwargs)

        monkeypatch.setattr(
            package_service, "get_ticket_packages", _remove_role_then_read
        )
        in_flight = await authenticated_client.get(_url(ticket))
        monkeypatch.setattr(package_service, "get_ticket_packages", original)
        next_request = await authenticated_client.get(_url(ticket))

        assert in_flight.status_code == 200
        assert len(in_flight.json()["data"]) == 1
        assert next_request.status_code == 404


# ---------------------------------------------------------------------------
# OpenAPI and schema contract
# ---------------------------------------------------------------------------


def _literal_values(alias: Any) -> set[str]:
    """The values of a `type X = Literal[...]` alias."""
    return set(typing.get_args(alias.__value__))


@pytest.mark.unit
class TestSchemaEnumerations:
    @pytest.mark.parametrize(
        ("alias", "expected"),
        [
            (schemas.PackageStatusValue, {s.value.lower() for s in PackageStatus}),
            (schemas.DeliveryStatusValue, {s.value.lower() for s in DeliveryStatus}),
            (schemas.WorkflowTypeValue, {w.value for w in WorkflowType}),
            (schemas.LifecyclePhaseValue, {p.value for p in LifecyclePhase}),
            (schemas.MilestoneStatusValue, {s.value for s in MilestoneStatus}),
            (schemas.CurrentPhaseValue, {p.value for p in CurrentPhase}),
            (
                schemas.ProductReasonValue,
                {"package_excluded", "track_excluded", "product_excluded", "eol"},
            ),
            (
                schemas.TrackReasonValue,
                {"package_excluded", "track_excluded", "no_actionable_products"},
            ),
            (
                schemas.PackageReasonValue,
                {"package_excluded", "no_actionable_tracks"},
            ),
        ],
    )
    def test_wire_values_are_the_lowercase_domain_values(
        self, alias: Any, expected: set[str]
    ) -> None:
        assert _literal_values(alias) == expected

    def test_level_reasons_partition_the_reason_enum(self) -> None:
        assert _literal_values(schemas.ProductReasonValue) | _literal_values(
            schemas.TrackReasonValue
        ) | _literal_values(schemas.PackageReasonValue) == {
            r.value for r in NonActionableReason
        }


@pytest.mark.unit
class TestOpenApiContract:
    def _operation(self) -> dict[str, Any]:
        operation: dict[str, Any] = app.openapi()["paths"][_PATH]["get"]
        return operation

    def test_ticket_id_is_a_string_sntl_identity_and_no_query_is_declared(
        self,
    ) -> None:
        parameters = self._operation()["parameters"]
        (path_param,) = [p for p in parameters if p["in"] == "path"]

        assert path_param["name"] == "ticket_id"
        assert path_param["schema"]["type"] == "string"
        assert "pattern" not in path_param["schema"]
        assert "format" not in path_param["schema"]
        assert [p for p in parameters if p["in"] == "query"] == []

    def test_declares_the_unpaginated_envelope_and_404(self) -> None:
        operation = self._operation()
        schemas_ = app.openapi()["components"]["schemas"]

        assert "404" in operation["responses"]
        assert set(schemas_["TicketPackageListResponse"]["properties"]) == {"data"}

    def test_tree_schemas_expose_occurrence_uuids_and_no_ticket_uuid(self) -> None:
        schemas_ = app.openapi()["components"]["schemas"]

        for name in ("PackageDetail", "TrackDetail", "ProductDetail"):
            properties = schemas_[name]["properties"]
            assert properties["id"]["format"] == "uuid", name
            assert not {
                "ticket_id",
                "ticket_uuid",
                "product_id",
                "identifier",
                "ticket_sequence_id",
            } & set(properties), name

    def test_package_detail_lists_maintainers_as_user_references(self) -> None:
        """tickets.md, Shared Sub-Schemas (PackageDetail): a required array
        of the standard user reference, with no email, group, or count."""
        schemas_ = app.openapi()["components"]["schemas"]
        package = schemas_["PackageDetail"]
        maintainers = package["properties"]["maintainers"]

        assert "maintainers" in package["required"]
        assert maintainers["type"] == "array"
        assert maintainers["items"] == {"$ref": "#/components/schemas/UserReference"}
        assert set(schemas_["UserReference"]["properties"]) == {
            "id",
            "username",
            "full_name",
            "active",
            "bot",
            "avatar_url",
        }
        assert not {"maintainer_count", "maintainer_emails", "groups"} & set(
            package["properties"]
        )

    @pytest.mark.parametrize(
        "schema",
        ["ProductDetail", "TrackStatusProduct", "ProductEligibilityProduct"],
    )
    def test_override_provenance_is_published_as_nullable_fields(
        self, schema: str
    ) -> None:
        """package-model.md, Override Model: every response that carries
        `is_eligible_override` carries who set the current override, as a
        user reference, and when, both `null` without one."""
        component = app.openapi()["components"]["schemas"][schema]
        properties = component["properties"]

        assert {"eligibility_override_by", "eligibility_override_at"} <= set(
            component["required"]
        )
        assert properties["eligibility_override_by"]["anyOf"] == [
            {"$ref": "#/components/schemas/UserReference"},
            {"type": "null"},
        ]
        assert properties["eligibility_override_at"]["anyOf"] == [
            {"type": "string", "format": "date-time"},
            {"type": "null"},
        ]
        assert "deactivated" in properties["eligibility_override_by"]["description"]
        assert (
            "`product_eligibility_changed`"
            in (properties["eligibility_override_at"]["description"])
        )

    def test_release_evidence_is_a_required_nullable_enum(self) -> None:
        """tickets.md, ProductDetail: `release_evidence` is `advisory`,
        `track_release`, `product_ga`, `codestream_ga`, `shipped_build`,
        `shipped_changelog`, or `null`, published as an enum (api-spec.md,
        Response Enums); `released_at` is `null` for `product_ga`,
        `codestream_ga`, `shipped_build`, and `shipped_changelog` and tells
        consumers to test it instead."""
        schemas_ = app.openapi()["components"]["schemas"]
        product = schemas_["ProductDetail"]
        properties = product["properties"]

        assert {"release_evidence", "released_at"} <= set(product["required"])
        (reference, null) = properties["release_evidence"]["anyOf"]
        assert null == {"type": "null"}
        name = reference["$ref"].rsplit("/", 1)[1]
        assert schemas_[name]["enum"] == [
            "advisory",
            "track_release",
            "product_ga",
            "codestream_ga",
            "shipped_build",
            "shipped_changelog",
        ]
        evidence_description = properties["release_evidence"]["description"]
        assert "`product_ga` (the Product's own GA, its pool" in evidence_description
        assert "`shipped_build` (for a Git track:" in evidence_description
        assert "`shipped_changelog` (for a Git track:" in evidence_description
        released_at_description = properties["released_at"]["description"]
        assert (
            "`null` for `product_ga`, `codestream_ga`, `shipped_build`, and "
            "`shipped_changelog`"
        ) in released_at_description
        assert "Test `release_evidence`" in released_at_description

    def test_required_consumer_guidance_is_documented(self) -> None:
        schemas_ = app.openapi()["components"]["schemas"]
        track = schemas_["TrackDetail"]["properties"]
        milestones = schemas_["TrackMilestones"]["properties"]

        assert "delivery_relevant" in track["delivery_status"]["description"]
        relevant = track["delivery_relevant"]["description"]
        assert "carries no delivery signal" in relevant
        assert "should not make decisions" in relevant
        assert "qa_due_at" in track["release_due_at"]["description"]
        assert "release_due_at" in track["qa_due_at"]["description"]
        for phase, actor in (
            ("triage", "VA (Vulnerability Analyst)"),
            ("submission", "maintainer"),
            ("um", "UM (SUSE maintenance update team)"),
            ("qa", "QA (quality assurance)"),
        ):
            description = milestones[phase]["description"]
            assert actor in description, phase
            assert "unrelated to `delivery_status = pending`" in description, phase
            # The only unobservable phases are the later phases of a Ticket
            # without a CVE; a Git track observes every phase
            # (ticket-deadlines.md, Observability of Later Phases).
            assert (
                "cannot observe the phase for this track: every later phase "
                "of a Ticket without a CVE)" in description
            ), phase
            assert "Git track)" not in description, phase
        assert "never phases" in track["current_phase"]["description"]
