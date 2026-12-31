"""Tests for the RabbitMQ pull request events of `src.suse.de`
(backend/app/services/packages/ibs_event_handlers.py:
`parse_pull_request_event()`, `handle_pull_request_event()`, and the pull
request dispatch of `handle_delivery()`; backend/app/services/packages/
git_track_release.py: `select_pull_request_event_tracks()`).

Owning specifications:

- docs/features/integrations/ibs-rabbitmq-integration.md (Message
  Encoding; Consumed Events > Pull Request Events; Per-Delivery Processing
  > Correlation Scope, Settlement Policy outcomes; Fatal and Transient
  Failures; Structured Logs; Security; Testing Requirements: pull request
  parsing and the pull request handler).
- docs/features/packages/git-track-release-detection.md (Scope; Sources of
  a Track: Codestream Location, Package Location, Tracks That Serve the
  Same Products; Triggers > RabbitMQ Pull Request Acceleration; Shared
  Reconciliation; Error Handling; Structured Logs; Security and Privacy;
  Testing Requirements 17 (Privacy) and 18 (Event acceleration)).
- docs/features/platform/testing-strategy.md (External String
  Admissibility; External JSON Decoding).

Unit classes decode synthetic deliveries built from the sanitized
fixtures of `tests/fixtures/ibs_rabbitmq/pull_request_deliveries.json`
(`pool/example-package!27` and `products/ExampleProducts!64`, base branch
`slfo-1.2`); raw JSON is written by hand where a member must repeat or a
token cannot come from a Python value. Integration classes share the Git
test world of `tests/support/git_track_release.py`: a committed `GitWorld`
deleted at teardown, `UnitSessions` over `real_session_factory` as the
module-level session factory of the selection and the reconciliation, and
`FakeGit` serving SMELT and `src.suse.de` by exact URL (no unexpected
request at teardown). Because a routing key fixes the owner of its event
repository, the integration world uses the bound owners `pool` and
`products`, and each test uses its own fictional package name, so no
other committed row can match its event. All data is fictional.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from typing import Any, Final, cast

import httpx
import pytest
from pydantic import MISSING
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from app.core.enums import (
    DeliveryStatus,
    GitPullRequestState,
    IBSConsumerErrorCategory,
    PackageStatus,
    TicketStatus,
    WorkflowType,
)
from app.services import package_service, task_publication
from app.services.ibs_client import IBSClient
from app.services.ibs_event_decoding import (
    PULL_REQUEST_CONTENT_TYPE,
    PULL_REQUEST_ROUTING_KEYS,
    DeliveryOutcome,
    DeliveryResult,
    EventObject,
    MalformedDeliveryError,
    MalformedReason,
    bound_routing_keys,
    decode_delivery,
)
from app.services.packages import git_track_release, ibs_event_handlers
from app.services.packages.git_track_release import (
    GitTrackReleaseOutcome,
    select_pull_request_event_tracks,
)
from app.services.packages.ibs_event_handlers import (
    PullRequestEvent,
    PullRequestEventClient,
    handle_delivery,
    parse_pull_request_event,
)
from app.services.packages.smelt_codestream_location import CodestreamLookupError
from app.services.packages.suse_git_client import GitRepository
from tests.support.git_track_release import (
    BRANCH,
    CHANGELOG_MARKER,
    GIT_HOST,
    MAINTAINER_EMAIL,
    OTHER_BRANCH,
    OTHER_REFERENCE,
    PR_BODY,
    PR_TITLE,
    REFERENCE,
    SMELT_HOST,
    TRACK_FAILED,
    FakeGit,
    GitSeed,
    GitTrack,
    GitWorld,
    TrackState,
    branch_url,
    commit,
    entry,
    entry_url,
    fixes,
    http_status,
    install_settings,
    install_units,
    logged,
    record_sleeps,
    row,
    rows_of,
    track_failed,
    track_state,
)
from tests.support.ibs_product_release import Publish, UnitSessions
from tests.support.ibs_rabbitmq import (
    PULL_REQUEST_FIXTURES,
    pull_request_body,
    pull_request_fixture,
    pull_request_payload,
)
from tests.support.json_decoding import (
    NESTED_ARRAY,
    OVERSIZED_INTEGER,
    limit_parser_nesting,
)
from tests.support.suse_git import TEST_TOKEN, smelt
from tests.support.ticket_mutations import EVAL

Factory = Callable[[], Awaitable[AsyncSession]]

_BOUND: Final = bound_routing_keys(pull_request_events=True)
_POOL_KEYS: Final = tuple(k for k in PULL_REQUEST_ROUTING_KEYS if ".pool." in k)
_POOL_KEY: Final = "suse.src.pool.pull_request.opened"
_PRODUCTS_KEY: Final = "suse.src.products.pull_request.opened"
_GIT_FAILED: Final = IBSConsumerErrorCategory.GIT_RECONCILIATION_FAILED

_FIXTURE_REPOSITORY: Final = GitRepository("pool", "example-package")
_FIXTURE_CODESTREAM: Final = GitRepository("products", "ExampleProducts")
_FIXTURE_BRANCH: Final = "slfo-1.2"

_BEYOND_PARAMETER_LIMIT: Final = 32_768
"""One more than the 32,767 bind parameters that asyncpg accepts in one
statement."""

# ---------------------------------------------------------------------------
# Builders (unit)
# ---------------------------------------------------------------------------


def _pool() -> dict[str, Any]:
    """The sanitized `pool` payload of `pull_request.opened`."""
    return pull_request_payload("pool_opened")


def _products() -> dict[str, Any]:
    """The sanitized `products` payload of `pull_request.opened`."""
    return pull_request_payload("products_opened")


def _token(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _object(*members: tuple[str, str]) -> str:
    """A JSON object of raw member tokens in order; names may repeat."""
    return (
        "{" + ", ".join(f"{json.dumps(name)}: {token}" for name, token in members) + "}"
    )


def _pairs(value: dict[str, Any]) -> list[tuple[str, str]]:
    return [(name, _token(item)) for name, item in value.items()]


def _raw(
    payload: dict[str, Any],
    *,
    root: Sequence[tuple[str, str]] = (),
    repository: Sequence[tuple[str, str]] = (),
    pull_request: Sequence[tuple[str, str]] = (),
    base: Sequence[tuple[str, str]] = (),
) -> bytes:
    """`payload` serialized by hand with the raw members of each level
    appended to its object (a name already present is repeated)."""
    members: list[tuple[str, str]] = []
    for name, value in payload.items():
        if name == "repository" and isinstance(value, dict):
            token = _object(*_pairs(value), *repository)
        elif name == "pull_request" and isinstance(value, dict):
            nested: list[tuple[str, str]] = []
            for key, item in value.items():
                if key == "base" and isinstance(item, dict):
                    nested.append((key, _object(*_pairs(item), *base)))
                else:
                    nested.append((key, _token(item)))
            token = _object(*nested, *pull_request)
        else:
            token = _token(value)
        members.append((name, token))
    return _object(*members, *root).encode("utf-8")


def _event(body: bytes, key: str = _POOL_KEY) -> EventObject:
    return decode_delivery(key, PULL_REQUEST_CONTENT_TYPE, body, bound=_BOUND)


def _parse(payload: dict[str, Any], key: str = _POOL_KEY) -> PullRequestEvent:
    return parse_pull_request_event(_event(pull_request_body(payload), key))


def _reason(body: bytes, key: str = _POOL_KEY) -> MalformedReason:
    with pytest.raises(MalformedDeliveryError) as raised:
        parse_pull_request_event(_event(body, key))
    return raised.value.reason


def _with(payload: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    """`payload` with the member at the dotted `path` set to `value`, or
    removed for `MISSING`."""
    *parents, name = path.split(".")
    target = payload
    for parent in parents:
        target = target[parent]
    if value is MISSING:
        target.pop(name, None)
    else:
        target[name] = value
    return payload


def _named(*full_names: str) -> tuple[GitRepository, ...]:
    return tuple(GitRepository.from_full_name(name) for name in full_names)


# ---------------------------------------------------------------------------
# Parsing: the consumed members (unit)
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestParseNumber:
    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(True, id="true"),
            pytest.param(False, id="false"),
            pytest.param("27", id="string"),
            pytest.param(None, id="null"),
            pytest.param(27.5, id="float"),
            pytest.param([27], id="array"),
            pytest.param({"number": 27}, id="object"),
            pytest.param(0, id="zero"),
            pytest.param(-27, id="negative"),
            pytest.param(2_147_483_648, id="above-integer-max"),
            pytest.param(MISSING, id="missing"),
        ],
    )
    def test_invalid_number_is_invalid_number(self, value: Any) -> None:
        payload = _with(_pool(), "number", value)

        assert _reason(pull_request_body(payload)) is MalformedReason.INVALID_NUMBER

    @pytest.mark.parametrize("token", ["1.0", "27.0", "1e1", "2.7E1", "27e0"])
    def test_fraction_or_exponent_token_is_invalid_number(self, token: str) -> None:
        body = _raw(_with(_pool(), "number", MISSING), root=[("number", token)])

        assert _reason(body) is MalformedReason.INVALID_NUMBER

    @pytest.mark.parametrize("value", [1, 2_147_483_647])
    def test_number_at_each_bound_is_valid(self, value: int) -> None:
        assert _parse(_with(_pool(), "number", value)).number == value

    def test_nested_pull_request_number_is_not_consumed(self) -> None:
        payload = _with(_pool(), "pull_request.number", "not-a-number")

        assert _parse(payload).number == 27


@pytest.mark.unit
class TestParseRepository:
    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(MISSING, id="missing"),
            pytest.param(None, id="null"),
            pytest.param("pool/example-package", id="string"),
            pytest.param(["pool/example-package"], id="array"),
        ],
    )
    def test_repository_that_is_not_an_object_is_invalid(self, value: Any) -> None:
        payload = _with(_pool(), "repository", value)

        assert _reason(pull_request_body(payload)) is MalformedReason.INVALID_REPOSITORY

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(MISSING, id="missing"),
            pytest.param(None, id="null"),
            pytest.param(27, id="integer"),
            pytest.param(["pool", "example-package"], id="array"),
            pytest.param({"owner": "pool"}, id="object"),
            pytest.param("pool", id="one-segment"),
            pytest.param("pool/example/package", id="three-segments"),
            pytest.param("pool/", id="empty-name"),
            pytest.param("/example-package", id="empty-owner"),
            pytest.param("pool/.", id="dot"),
            pytest.param("pool/..", id="dot-dot"),
            pytest.param("pool/example package", id="space"),
            pytest.param("pool/example-package\n", id="trailing-line-feed"),
            pytest.param(" pool/example-package", id="leading-space"),
            pytest.param("pool/exämple-package", id="non-ascii"),
            pytest.param("pool/example+package", id="plus"),
            pytest.param("pool/" + "a" * 251, id="256-characters"),
        ],
    )
    def test_full_name_violating_the_segment_rule_is_invalid(self, value: Any) -> None:
        payload = _with(_pool(), "repository.full_name", value)

        assert _reason(pull_request_body(payload)) is MalformedReason.INVALID_REPOSITORY

    def test_full_name_of_255_characters_is_valid(self) -> None:
        full_name = "pool/" + "a" * 250
        payload = _with(_pool(), "repository.full_name", full_name)

        assert _parse(payload).repository.full_name == full_name

    @pytest.mark.parametrize(
        ("key", "full_name"),
        [
            pytest.param(_POOL_KEY, "products/example-package", id="other-owner"),
            pytest.param(_POOL_KEY, "Pool/example-package", id="owner-in-other-case"),
            pytest.param(_POOL_KEY, "POOL/example-package", id="owner-upper-case"),
            pytest.param(_PRODUCTS_KEY, "pool/ExampleProducts", id="pool-on-products"),
            pytest.param(_POOL_KEY, "fictional-user/example-package", id="fork-owner"),
        ],
    )
    def test_owner_other_than_the_routing_key_owner_is_invalid(
        self, key: str, full_name: str
    ) -> None:
        payload = _with(_pool(), "repository.full_name", full_name)

        assert _reason(pull_request_body(payload), key) is (
            MalformedReason.INVALID_REPOSITORY
        )

    def test_name_keeps_its_letter_case(self) -> None:
        payload = _with(_pool(), "repository.full_name", "pool/Example_Package.v2")

        assert _parse(payload).repository == GitRepository("pool", "Example_Package.v2")

    @pytest.mark.parametrize(
        "token",
        [
            pytest.param('"pool/example-package\\u0000"', id="nul"),
            pytest.param('"pool/example-package\\ud800"', id="lone-surrogate"),
            pytest.param('"pool/\\udfff"', id="lone-low-surrogate"),
        ],
    )
    def test_inadmissible_character_in_full_name_is_invalid(self, token: str) -> None:
        payload = _with(_pool(), "repository.full_name", MISSING)
        body = _raw(payload, repository=[("full_name", token)])

        assert _reason(body) is MalformedReason.INVALID_REPOSITORY


@pytest.mark.unit
class TestParsePullRequestAndBase:
    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(MISSING, id="missing"),
            pytest.param(None, id="null"),
            pytest.param("pull request", id="string"),
            pytest.param([], id="array"),
        ],
    )
    def test_pull_request_that_is_not_an_object_is_invalid(self, value: Any) -> None:
        payload = _with(_pool(), "pull_request", value)

        assert _reason(pull_request_body(payload)) is (
            MalformedReason.INVALID_PULL_REQUEST
        )

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(MISSING, id="missing"),
            pytest.param(None, id="null"),
            pytest.param("slfo-1.2", id="string"),
            pytest.param([], id="array"),
        ],
    )
    def test_base_that_is_not_an_object_is_invalid_base_branch(
        self, value: Any
    ) -> None:
        payload = _with(_pool(), "pull_request.base", value)

        assert _reason(pull_request_body(payload)) is (
            MalformedReason.INVALID_BASE_BRANCH
        )

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(MISSING, id="missing"),
            pytest.param(None, id="null"),
            pytest.param("", id="empty"),
            pytest.param(12, id="integer"),
            pytest.param(True, id="boolean"),
            pytest.param(["slfo-1.2"], id="array"),
            pytest.param({"name": "slfo-1.2"}, id="object"),
        ],
    )
    def test_invalid_ref_is_invalid_base_branch(self, value: Any) -> None:
        payload = _with(_pool(), "pull_request.base.ref", value)

        assert _reason(pull_request_body(payload)) is (
            MalformedReason.INVALID_BASE_BRANCH
        )

    @pytest.mark.parametrize("ref", [" slfo-1.2", "slfo-1.2 ", "\tslfo-1.2\n", "   "])
    def test_ref_with_surrounding_whitespace_is_valid_and_not_trimmed(
        self, ref: str
    ) -> None:
        payload = _with(_pool(), "pull_request.base.ref", ref)

        assert _parse(payload).base_branch == ref

    @pytest.mark.parametrize(
        ("token", "expected"),
        [
            pytest.param('"slfo-1.2\\u0000"', "slfo-1.2\x00", id="nul"),
            pytest.param('"slfo-1.2\\ud800"', "slfo-1.2\ud800", id="lone-surrogate"),
        ],
    )
    def test_ref_is_compared_in_memory_without_an_admissibility_check(
        self, token: str, expected: str
    ) -> None:
        """`base.ref` is never a query value: an inadmissible character is
        valid and matches no branch."""
        payload = _with(_pool(), "pull_request.base.ref", MISSING)

        event = parse_pull_request_event(_event(_raw(payload, base=[("ref", token)])))

        assert event.base_branch == expected

    @pytest.mark.parametrize(
        "body", [pytest.param(MISSING, id="absent"), pytest.param(None, id="null")]
    )
    def test_absent_or_null_body_names_no_repository(self, body: Any) -> None:
        payload = _with(_products(), "pull_request.body", body)

        assert _parse(payload, _PRODUCTS_KEY).named == ()

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(27, id="integer"),
            pytest.param(False, id="boolean"),
            pytest.param(["PR: pool/example-package!27"], id="array"),
            pytest.param({"text": "PR: pool/example-package!27"}, id="object"),
        ],
    )
    def test_body_of_another_type_is_invalid_pull_request(self, value: Any) -> None:
        payload = _with(_products(), "pull_request.body", value)

        assert _reason(pull_request_body(payload), _PRODUCTS_KEY) is (
            MalformedReason.INVALID_PULL_REQUEST
        )

    def test_observed_payload_yields_its_event_identity(self) -> None:
        assert _parse(_pool()) == PullRequestEvent(
            repository=_FIXTURE_REPOSITORY,
            number=27,
            base_branch=_FIXTURE_BRANCH,
            named=(),
        )
        assert _parse(_products(), _PRODUCTS_KEY) == PullRequestEvent(
            repository=_FIXTURE_CODESTREAM,
            number=64,
            base_branch=_FIXTURE_BRANCH,
            named=(_FIXTURE_REPOSITORY,),
        )

    @pytest.mark.parametrize("key", _POOL_KEYS)
    def test_action_of_the_routing_key_is_not_consumed(self, key: str) -> None:
        assert _parse(_pool(), key) == _parse(_pool())


@pytest.mark.unit
class TestParseBodyLines:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            pytest.param("", (), id="empty"),
            pytest.param(
                "PR: pool/example-package!27", ("pool/example-package",), id="exact"
            ),
            pytest.param(
                "  PR: pool/example-package!27\t ",
                ("pool/example-package",),
                id="surrounding-whitespace",
            ),
            pytest.param(
                "Fictional text.\r\n\r\nPR: pool/example-package!27\r\n",
                ("pool/example-package",),
                id="crlf",
            ),
            pytest.param(
                "PR: fictional-owner/other!1",
                ("fictional-owner/other",),
                id="any-owner",
            ),
            pytest.param(
                "PR: pool/b!1\nPR: pool/a!2\nPR: Pool/B!3\nPR: pool/a!4",
                ("pool/b", "pool/a"),
                id="first-occurrence-once-without-case",
            ),
            pytest.param("XPR: pool/example-package!27", (), id="other-prefix"),
            pytest.param("- PR: pool/example-package!27", (), id="list-item"),
            pytest.param("pr: pool/example-package!27", (), id="lower-case-prefix"),
            pytest.param("PR:pool/example-package!27", (), id="no-space"),
            pytest.param("PR:  pool/example-package!27", (), id="two-spaces"),
            pytest.param("PR: pool/example-package!27 more", (), id="trailing-text"),
            pytest.param("PR: pool/example-package!027", (), id="leading-zero"),
            pytest.param("PR: pool/example-package!0", (), id="zero-number"),
            pytest.param("PR: pool/example-package", (), id="no-number"),
            pytest.param("PR: pool!27", (), id="one-segment"),
            pytest.param("PR: pool/a/b!27", (), id="three-segments"),
            pytest.param("PR: pool/..!27", (), id="dot-dot"),
            pytest.param("PR: pool/exämple!27", (), id="non-ascii"),
            pytest.param("PR: pool/a+b!27", (), id="plus"),
            pytest.param("PR: pool/example\x00!27", (), id="nul"),
            pytest.param("PR: pool/example\ud800!27", (), id="lone-surrogate"),
            pytest.param("PR: pool/" + "a" * 251 + "!27", (), id="256-characters"),
            pytest.param(
                "PR: pool/..!1\nPR: pool/valid!2\nPR: x!3",
                ("pool/valid",),
                id="invalid-lines-skipped",
            ),
        ],
    )
    def test_only_exact_pr_lines_with_valid_segments_are_named(
        self, text: str, expected: tuple[str, ...]
    ) -> None:
        """Every other line is free text: it is ignored and never makes the
        delivery malformed. The body is written with JSON escapes, so a
        lone surrogate reaches the parser."""
        payload = _with(_products(), "pull_request.body", MISSING)
        body = _raw(payload, pull_request=[("body", json.dumps(text))])

        event = parse_pull_request_event(_event(body, _PRODUCTS_KEY))

        assert event.named == _named(*expected)

    def test_named_repositories_are_read_from_a_package_event_too(self) -> None:
        payload = _with(_pool(), "pull_request.body", "PR: products/ExampleProducts!64")

        assert _parse(payload).named == (_FIXTURE_CODESTREAM,)


# ---------------------------------------------------------------------------
# Parsing: repeated members, check order, and ignored state (unit)
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestParseRepeatedMembers:
    @pytest.mark.parametrize(
        ("level", "name", "reason"),
        [
            ("root", "number", MalformedReason.INVALID_NUMBER),
            ("root", "repository", MalformedReason.INVALID_REPOSITORY),
            ("root", "pull_request", MalformedReason.INVALID_PULL_REQUEST),
            ("repository", "full_name", MalformedReason.INVALID_REPOSITORY),
            ("pull_request", "base", MalformedReason.INVALID_BASE_BRANCH),
            ("pull_request", "body", MalformedReason.INVALID_PULL_REQUEST),
            ("base", "ref", MalformedReason.INVALID_BASE_BRANCH),
        ],
    )
    def test_repeated_consumed_member_is_invalid_at_each_level(
        self, level: str, name: str, reason: MalformedReason
    ) -> None:
        """The repetition carries the same valid value: only the repetition
        makes the delivery malformed."""
        payload = _products()
        objects = {
            "root": payload,
            "repository": payload["repository"],
            "pull_request": payload["pull_request"],
            "base": payload["pull_request"]["base"],
        }
        repeated = [(name, _token(objects[level][name]))]

        body = _raw(payload, **{level: repeated})

        assert _reason(body, _PRODUCTS_KEY) is reason

    def test_repeated_unconsumed_members_are_accepted_at_every_level(self) -> None:
        payload = _products()
        body = _raw(
            payload,
            root=[("action", '"edited"'), ("sender", '{"id": 1, "id": 2}')],
            repository=[("id", "1"), ("owner", "null")],
            pull_request=[
                ("title", '"Fictional title"'),
                ("merged", "true"),
                ("head", '{"sha": "a", "sha": "b"}'),
            ],
            base=[
                ("label", '"fictional"'),
                ("repo", '{"full_name": "x/y", "full_name": "x/z"}'),
            ],
        )

        assert parse_pull_request_event(_event(body, _PRODUCTS_KEY)) == _parse(
            _products(), _PRODUCTS_KEY
        )


@pytest.mark.unit
class TestParseCheckOrder:
    @pytest.mark.parametrize(
        ("changes", "reason"),
        [
            pytest.param(
                {"number": "27", "repository": None, "pull_request": None},
                MalformedReason.INVALID_NUMBER,
                id="number-first",
            ),
            pytest.param(
                {"repository.full_name": "pool", "pull_request": None},
                MalformedReason.INVALID_REPOSITORY,
                id="repository-before-pull-request",
            ),
            pytest.param(
                {"repository.full_name": "products/x", "pull_request.base": None},
                MalformedReason.INVALID_REPOSITORY,
                id="owner-before-base",
            ),
            pytest.param(
                {"pull_request.base.ref": "", "pull_request.body": 1},
                MalformedReason.INVALID_BASE_BRANCH,
                id="base-before-body",
            ),
        ],
    )
    def test_first_invalid_member_decides_the_reason(
        self, changes: dict[str, Any], reason: MalformedReason
    ) -> None:
        payload = _pool()
        for path, value in changes.items():
            _with(payload, path, value)

        assert _reason(pull_request_body(payload)) is reason


_GARBAGE: Final = {
    "action": ["garbage"],
    "commit_id": None,
    "before": {"not": "a commit"},
    "after": 7,
    "sender": "fictional-garbage",
    "review": [1, 2],
    "requested_reviewer": True,
    "repository.id": "not-an-id",
    "repository.owner": None,
    "repository.name": 12,
    "repository.private": "yes",
    "pull_request.state": 42,
    "pull_request.merged": "yes",
    "pull_request.merged_at": [],
    "pull_request.merge_commit_sha": {"sha": 1},
    "pull_request.merge_base": False,
    "pull_request.head": None,
    "pull_request.closed_at": True,
    "pull_request.draft": "maybe",
    "pull_request.title": {"text": 1},
    "pull_request.user": "fictional-garbage",
    "pull_request.labels": "none",
    "pull_request.number": -1,
    "pull_request.base.sha": 5,
    "pull_request.base.label": None,
    "pull_request.base.repo": "garbage",
}


@pytest.mark.unit
class TestParseIgnoresPayloadState:
    @pytest.mark.parametrize("name", PULL_REQUEST_FIXTURES)
    def test_unconsumed_members_of_any_type_never_change_the_identity(
        self, name: str
    ) -> None:
        key = pull_request_fixture(name)["routing_key"]
        payload = pull_request_payload(name)
        for path, value in _GARBAGE.items():
            _with(payload, path, value)

        assert _parse(payload, key) == _parse(pull_request_payload(name), key)

    @pytest.mark.parametrize(
        ("state", "merged"), [("open", True), ("closed", False), ("merged", None)]
    )
    def test_pull_request_state_and_merge_fields_are_not_consumed(
        self, state: str, merged: bool | None
    ) -> None:
        payload = _with(_pool(), "pull_request.state", state)
        _with(payload, "pull_request.merged", merged)

        assert _parse(payload) == _parse(_pool())


# ---------------------------------------------------------------------------
# Dispatch of `handle_delivery()` (unit)
# ---------------------------------------------------------------------------


class _Forbidden:
    """Tripwires: every database session or HTTP request is recorded and
    fails."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def session(self) -> AsyncSession:
        self.calls.append("session")
        raise AssertionError("no database work")

    def respond(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(f"request:{request.url}")
        raise AssertionError("no HTTP request")

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.respond))


@pytest.fixture
def forbidden(monkeypatch: pytest.MonkeyPatch) -> _Forbidden:
    created = _Forbidden()
    monkeypatch.setattr(git_track_release, "async_session_factory", created.session)
    monkeypatch.setattr(ibs_event_handlers, "async_session_factory", created.session)
    return created


async def _dispatch(
    forbidden: _Forbidden, key: str | None, body: bytes, *, bound: bool = True
) -> DeliveryResult:
    async with forbidden.client() as http:
        return await handle_delivery(
            key,
            PULL_REQUEST_CONTENT_TYPE,
            body,
            client=cast(IBSClient, object()),
            pull_requests=PullRequestEventClient(http, TEST_TOKEN) if bound else None,
        )


def _malformed_cases() -> list[Any]:
    def raw_full_name(token: str) -> bytes:
        return _raw(
            _with(_pool(), "repository.full_name", MISSING),
            repository=[("full_name", token)],
        )

    return [
        pytest.param(
            pull_request_body(_with(_pool(), "number", 0)),
            MalformedReason.INVALID_NUMBER,
            id="invalid-number",
        ),
        pytest.param(
            pull_request_body(_with(_pool(), "repository.full_name", "products/x")),
            MalformedReason.INVALID_REPOSITORY,
            id="other-owner",
        ),
        pytest.param(
            raw_full_name('"pool/example-package\\u0000"'),
            MalformedReason.INVALID_REPOSITORY,
            id="nul-full-name",
        ),
        pytest.param(
            raw_full_name('"pool/example-package\\ud800"'),
            MalformedReason.INVALID_REPOSITORY,
            id="surrogate-full-name",
        ),
        pytest.param(
            pull_request_body(_with(_pool(), "pull_request", None)),
            MalformedReason.INVALID_PULL_REQUEST,
            id="invalid-pull-request",
        ),
        pytest.param(
            pull_request_body(_with(_pool(), "pull_request.base.ref", "")),
            MalformedReason.INVALID_BASE_BRANCH,
            id="invalid-base-branch",
        ),
        pytest.param(
            _raw(_pool(), root=[("number", "27")]),
            MalformedReason.INVALID_NUMBER,
            id="repeated-number",
        ),
        pytest.param(
            _raw(
                _with(_pool(), "commit_id", MISSING),
                root=[("commit_id", OVERSIZED_INTEGER)],
            ),
            MalformedReason.INVALID_JSON,
            id="oversized-integer",
        ),
        pytest.param(b"[]", MalformedReason.NON_OBJECT_ROOT, id="array-root"),
        pytest.param(b"\xff", MalformedReason.INVALID_UTF8, id="invalid-utf8"),
    ]


@pytest.mark.unit
class TestDispatch:
    @pytest.mark.parametrize("key", PULL_REQUEST_ROUTING_KEYS)
    async def test_pull_request_key_without_the_client_is_unsupported_before_decoding(
        self,
        key: str,
        forbidden: _Forbidden,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def no_decoding(*_: Any, **__: Any) -> None:
            forbidden.calls.append("decode")
            raise AssertionError("an unbound routing key is never decoded")

        monkeypatch.setattr(ibs_event_handlers, "decode_delivery", no_decoding)

        result = await _dispatch(
            forbidden, key, pull_request_body(_pool()), bound=False
        )

        assert result == DeliveryResult(
            DeliveryOutcome.MALFORMED, "unsupported_routing_key"
        )
        assert forbidden.calls == []

    @pytest.mark.parametrize(("body", "reason"), _malformed_cases())
    async def test_malformed_delivery_does_no_database_smelt_or_git_work(
        self, body: bytes, reason: MalformedReason, forbidden: _Forbidden
    ) -> None:
        result = await _dispatch(forbidden, _POOL_KEY, body)

        assert result == DeliveryResult(DeliveryOutcome.MALFORMED, reason.value)
        assert forbidden.calls == []

    async def test_nesting_beyond_the_parser_limit_is_invalid_json_without_work(
        self, forbidden: _Forbidden, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        limit_parser_nesting(monkeypatch)
        body = _raw(_with(_pool(), "review", MISSING), root=[("review", NESTED_ARRAY)])

        result = await _dispatch(forbidden, _POOL_KEY, body)

        assert result == DeliveryResult(DeliveryOutcome.MALFORMED, "invalid_json")
        assert forbidden.calls == []

    async def test_partial_failure_counts_only_the_failed_tracks(
        self, forbidden: _Forbidden, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One committed sibling and one failed track: the delivery fails
        with `track_failed`, and `failed_track_count` counts the failed
        outcome only."""
        first, second = uuid.uuid4(), uuid.uuid4()

        async def select(*_: Any, **__: Any) -> list[uuid.UUID]:
            return [first, second]

        async def reconcile(
            track_ids: Sequence[uuid.UUID], **_: Any
        ) -> list[GitTrackReleaseOutcome]:
            assert list(track_ids) == [first, second]
            return [
                GitTrackReleaseOutcome(first, "no_op"),
                GitTrackReleaseOutcome(second, "failed"),
            ]

        monkeypatch.setattr(
            ibs_event_handlers, "select_pull_request_event_tracks", select
        )
        monkeypatch.setattr(
            ibs_event_handlers, "reconcile_git_track_releases", reconcile
        )

        result = await _dispatch(forbidden, _POOL_KEY, pull_request_body(_pool()))

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED,
            "track_failed",
            {
                "repository": _FIXTURE_REPOSITORY.full_name,
                "pull_request_number": 27,
                "track_count": 2,
                "failed_track_count": 1,
            },
            _GIT_FAILED,
        )
        assert forbidden.calls == []

    @pytest.mark.parametrize("key", PULL_REQUEST_ROUTING_KEYS)
    async def test_failed_result_carries_git_reconciliation_failed(
        self,
        key: str,
        forbidden: _Forbidden,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        category = "track_failed"
        received: list[tuple[EventObject, PullRequestEventClient]] = []

        async def failing(
            event: EventObject, client: PullRequestEventClient
        ) -> DeliveryResult:
            received.append((event, client))
            return DeliveryResult(DeliveryOutcome.FAILED, category, {"track_count": 1})

        monkeypatch.setattr(ibs_event_handlers, "handle_pull_request_event", failing)
        payload = _pool() if ".pool." in key else _products()

        result = await _dispatch(forbidden, key, pull_request_body(payload))

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED, category, {"track_count": 1}, _GIT_FAILED
        )
        ((event, client),) = received
        assert event.routing_key == key
        assert client.token == TEST_TOKEN

    async def test_unclassified_handler_exception_is_an_unexpected_git_failure(
        self, forbidden: _Forbidden, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def broken(*_: Any) -> DeliveryResult:
            raise RuntimeError("fictional bug")

        monkeypatch.setattr(ibs_event_handlers, "handle_pull_request_event", broken)

        result = await _dispatch(forbidden, _POOL_KEY, pull_request_body(_pool()))

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED, "unexpected_error", error_category=_GIT_FAILED
        )

    async def test_memory_error_of_the_handler_propagates(
        self, forbidden: _Forbidden, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def exhausted(*_: Any) -> DeliveryResult:
            raise MemoryError

        monkeypatch.setattr(ibs_event_handlers, "handle_pull_request_event", exhausted)

        with pytest.raises(MemoryError):
            await _dispatch(forbidden, _POOL_KEY, pull_request_body(_pool()))


@pytest.mark.unit
class TestClientAndIdentityRepresentation:
    def test_empty_token_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="SUSE_GIT_TOKEN is empty"):
            PullRequestEventClient(cast(httpx.AsyncClient, object()), "")

    def test_client_representation_omits_the_token(self) -> None:
        client = PullRequestEventClient(cast(httpx.AsyncClient, object()), TEST_TOKEN)

        assert TEST_TOKEN not in repr(client)
        assert TEST_TOKEN not in str(client)

    def test_event_representation_omits_the_base_branch(self) -> None:
        event = _parse(_with(_pool(), "pull_request.base.ref", "fictional-branch-x"))

        assert "fictional-branch-x" not in repr(event)
        assert "example-package" in repr(event)


# ---------------------------------------------------------------------------
# Integration world
# ---------------------------------------------------------------------------

NUMBER: Final = 27
CS_REPO: Final = "products/ExampleSLFO"
OTHER_CS_REPO: Final = "products/ExampleSLFO-Legacy"
IBS_REFERENCE: Final = "SUSE:SLE-15-SP6:Update"
EVENT_TITLE: Final = "Fictional event title marker"
EVENT_BODY_TEXT: Final = "Fictional event body marker."

MERGED: Final = GitPullRequestState.MERGED


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(package_service, "_utc_today", lambda: EVAL)


@pytest.fixture
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    install_settings(monkeypatch)


@pytest.fixture
def publication(monkeypatch: pytest.MonkeyPatch) -> Publish:
    recorder = Publish()
    monkeypatch.setattr(task_publication, "publish_task", recorder)
    return recorder


@pytest.fixture
def units(
    real_session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    clock: None,
    configured: None,
) -> UnitSessions:
    return install_units(monkeypatch, real_session_factory)


@pytest.fixture
def fake() -> Iterator[FakeGit]:
    created = FakeGit()
    yield created
    assert created.unexpected == []


@pytest.fixture
async def world(
    db_session_factory: Factory, units: UnitSessions, publication: Publish
) -> AsyncIterator[GitWorld]:
    created = GitWorld(db_session_factory, await db_session_factory())
    try:
        yield created
    finally:
        await created.cleanup()


@pytest.fixture
def pkg() -> str:
    """A fictional package name of this test only."""
    return f"fictional-event-{uuid.uuid4().hex[:10]}"


def _pool_repo(package: str) -> str:
    return f"pool/{package.replace('+', '_')}"


def _lookup(
    fake: FakeGit,
    reference: str = REFERENCE,
    *,
    repository: str = CS_REPO,
    branch: str = BRANCH,
) -> None:
    fake.lookup(reference, repository=repository, branch=branch)


def _observed(fake: FakeGit, package: str, *entries: str) -> Any:
    """The observed source of `package` in `CS_REPO` (a `pool` submodule)."""
    return fake.observed(
        *entries,
        package=package,
        repository=_pool_repo(package),
        codestream_repository=CS_REPO,
    )


async def _select(
    fake: FakeGit,
    repository: str,
    *,
    number: int = NUMBER,
    base: str = BRANCH,
    named: Sequence[str] = (),
) -> list[uuid.UUID]:
    async with fake.client() as http:
        return await select_pull_request_event_tracks(
            http,
            repository=GitRepository.from_full_name(repository),
            number=number,
            base_branch=base,
            named=_named(*named),
        )


def _delivery(
    name: str,
    repository: str,
    *,
    number: int = NUMBER,
    base: str = BRANCH,
    body: str | None = EVENT_BODY_TEXT,
) -> tuple[str, bytes]:
    """The routing key and body of fixture `name` for the event identity."""
    key: str = pull_request_fixture(name)["routing_key"]
    assert key.split(".")[2] == repository.split("/")[0]
    payload = pull_request_payload(name)
    payload["number"] = number
    payload["repository"]["full_name"] = repository
    payload["pull_request"]["base"]["ref"] = base
    payload["pull_request"]["body"] = body
    payload["pull_request"]["title"] = EVENT_TITLE
    return key, pull_request_body(payload)


async def _deliver(fake: FakeGit, key: str, body: bytes) -> DeliveryResult:
    async with fake.client() as http:
        return await handle_delivery(
            key,
            PULL_REQUEST_CONTENT_TYPE,
            body,
            client=cast(IBSClient, object()),
            pull_requests=PullRequestEventClient(http, TEST_TOKEN),
        )


def _fields(repository: str, **extra: int) -> dict[str, str | int]:
    return {"repository": repository, "pull_request_number": NUMBER, **extra}


def _mark_reconciliation(
    monkeypatch: pytest.MonkeyPatch, fake: FakeGit
) -> list[list[uuid.UUID]]:
    """Wrap the reconciliation of the handler: append `reconcile` to
    `fake.events` when it starts and record its track IDs."""
    calls: list[list[uuid.UUID]] = []
    real = git_track_release.reconcile_git_track_releases

    async def marked(
        track_ids: Sequence[uuid.UUID], **kwargs: Any
    ) -> list[GitTrackReleaseOutcome]:
        fake.events.append("reconcile")
        calls.append(list(track_ids))
        return await real(track_ids, **kwargs)

    monkeypatch.setattr(ibs_event_handlers, "reconcile_git_track_releases", marked)
    return calls


def _hosts(fake: FakeGit) -> list[str | None]:
    return [request.url.host for request in fake.requests]


def _assert_private(logs: Sequence[Any], *extra: str) -> None:
    """No branch name, token, title, body, changelog text, or e-mail in
    any captured log record."""
    text = repr(logs)
    for value in (
        BRANCH,
        TEST_TOKEN,
        EVENT_TITLE,
        EVENT_BODY_TEXT,
        PR_TITLE,
        PR_BODY,
        CHANGELOG_MARKER,
        MAINTAINER_EMAIL,
        *extra,
    ):
        assert value not in text


def _state(
    status: PackageStatus, delivery: DeliveryStatus, evidence: int | None = None
) -> TrackState:
    return TrackState(status.value, delivery.value, evidence)


# ---------------------------------------------------------------------------
# Selection (Testing Requirement 18)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestSelectionConditions:
    @pytest.mark.parametrize(
        "stored",
        [
            pytest.param("pool/{name}", id="same-case"),
            pytest.param("Pool/{upper}", id="other-case"),
        ],
    )
    async def test_stored_row_alone_selects_with_another_base_branch_and_no_lookup(
        self, world: GitWorld, fake: FakeGit, pkg: str, stored: str
    ) -> None:
        """The event repository matches no package; the base branch is
        none of the codestream: condition 1 keeps the track whatever the
        base branch, and without a candidate nothing is looked up."""
        renamed = f"renamed-{pkg}"
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.row(
            track,
            NUMBER,
            repository=stored.format(name=renamed, upper=renamed.upper()),
        )
        await seed.commit()

        selected = await _select(fake, f"pool/{renamed}", base="fictional-retargeted")

        assert selected == [track.id]
        assert fake.requests == []

    @pytest.mark.parametrize(
        ("repository", "number"),
        [
            pytest.param("pool/other-{pkg}", NUMBER, id="other-repository-same-number"),
            pytest.param(
                "pool/renamed-{pkg}", NUMBER + 1, id="same-repository-other-number"
            ),
        ],
    )
    async def test_stored_row_of_another_pull_request_is_not_selected(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        repository: str,
        number: int,
    ) -> None:
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.row(track, NUMBER, repository=f"pool/renamed-{pkg}")
        await seed.commit()

        assert await _select(fake, repository.format(pkg=pkg), number=number) == []
        assert fake.requests == []

    async def test_package_pull_request_alone_selects_a_candidate_on_the_branch(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        """The location repository is the codestream, not the event
        repository: a package match needs only the branch."""
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _lookup(fake)

        assert await _select(fake, f"pool/{pkg}") == [track.id]
        assert fake.urls == [smelt(REFERENCE)]

    async def test_codestream_pull_request_alone_selects_a_candidate_of_its_repository(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _lookup(fake)

        selected = await _select(
            fake, CS_REPO, named=["pool/unrelated-fictional", f"pool/{pkg}"]
        )

        assert selected == [track.id]
        assert fake.urls == [smelt(REFERENCE)]

    async def test_more_named_repositories_than_one_statement_binds_still_select(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        """Regression (#1585): the number of `PR:` lines is not limited, so
        the named repositories are bound as one parameter; a body that
        names more of them than one statement may bind still selects by
        condition 3."""
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _lookup(fake)
        unrelated = [
            f"pool/unrelated-fictional-{index}"
            for index in range(_BEYOND_PARAMETER_LIMIT)
        ]

        selected = await _select(fake, CS_REPO, named=[*unrelated, f"pool/{pkg}"])

        assert selected == [track.id]
        assert fake.urls == [smelt(REFERENCE)]

    @pytest.mark.parametrize(
        ("package", "repository"),
        [
            pytest.param("{pkg}", "pool/{pkg}", id="exact"),
            pytest.param("{pkg}", "pool/{upper}", id="other-case"),
            pytest.param(
                "libxml++-{pkg}", "pool/libxml__-{pkg}", id="plus-as-underscore"
            ),
            pytest.param("libxml++-{pkg}", "pool/LibXML__-{upper}", id="plus-and-case"),
            pytest.param("Fictional_{pkg}", "pool/fictional_{pkg}", id="package-case"),
            pytest.param("{pkg}", "fictional-owner/{pkg}", id="owner-not-compared"),
        ],
    )
    @pytest.mark.parametrize("condition", ["package", "codestream"])
    async def test_repository_matches_without_case_and_with_plus_as_underscore(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        package: str,
        repository: str,
        condition: str,
    ) -> None:
        name = package.format(pkg=pkg)
        repo = repository.format(pkg=pkg, upper=pkg.upper())
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=name)
        await seed.commit()
        _lookup(fake)

        if condition == "package":
            selected = await _select(fake, repo)
        else:
            selected = await _select(fake, CS_REPO, named=[repo])

        assert selected == [track.id]

    @pytest.mark.parametrize(
        ("package", "repository"),
        [
            pytest.param("libxml++-{pkg}", "pool/libxml-{pkg}", id="plus-not-dropped"),
            pytest.param("libxml++-{pkg}", "pool/libxml--{pkg}", id="plus-not-hyphen"),
            pytest.param("{pkg}-devel", "pool/{pkg}", id="package-longer"),
            pytest.param("{pkg}", "pool/{pkg}-devel", id="repository-longer"),
        ],
    )
    async def test_repository_that_differs_otherwise_does_not_match(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        package: str,
        repository: str,
    ) -> None:
        repo = repository.format(pkg=pkg)
        seed = GitSeed(world.session, world)
        await seed.track(await seed.ticket(), package_name=package.format(pkg=pkg))
        await seed.commit()

        assert await _select(fake, repo) == []
        assert await _select(fake, CS_REPO, named=[repo]) == []
        assert fake.requests == []


@pytest.mark.integration
class TestSelectionCandidates:
    async def test_candidate_is_kept_by_a_covering_codestream(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        """The own codestream has another branch; the covering track's
        codestream (settled, so not selected itself) has the event branch.
        A track of another Ticket without a covering track is dropped."""
        seed = GitSeed(world.session, world)
        ticket = await seed.ticket()
        product = await seed.product()
        track = await seed.track(
            ticket, REFERENCE, package_name=pkg, products=[product]
        )
        await seed.track(
            ticket,
            OTHER_REFERENCE,
            package_name=pkg,
            products=[product, await seed.product()],
            status=PackageStatus.FIXED,
            delivery_status=DeliveryStatus.RELEASED,
        )
        uncovered = await seed.track(await seed.ticket(), REFERENCE, package_name=pkg)
        await seed.commit()
        _lookup(fake, branch=OTHER_BRANCH)
        _lookup(fake, OTHER_REFERENCE, repository=OTHER_CS_REPO)

        selected = await _select(fake, f"pool/{pkg}")

        assert selected == [track.id]
        assert uncovered.id not in selected
        assert sorted(fake.urls) == sorted([smelt(REFERENCE), smelt(OTHER_REFERENCE)])

    @pytest.mark.parametrize(
        "base",
        [
            pytest.param(OTHER_BRANCH, id="other-branch"),
            pytest.param(f" {BRANCH}", id="untrimmed"),
            pytest.param(BRANCH.upper(), id="other-case"),
        ],
    )
    @pytest.mark.parametrize("condition", ["package", "codestream"])
    async def test_candidate_of_another_base_branch_is_dropped(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        base: str,
        condition: str,
    ) -> None:
        seed = GitSeed(world.session, world)
        await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _lookup(fake)

        if condition == "package":
            selected = await _select(fake, f"pool/{pkg}", base=base)
        else:
            selected = await _select(fake, CS_REPO, base=base, named=[f"pool/{pkg}"])

        assert selected == []
        assert fake.urls == [smelt(REFERENCE)]

    @pytest.mark.parametrize(
        ("event_repository", "kept"),
        [
            pytest.param(OTHER_CS_REPO, False, id="other-codestream-repository"),
            pytest.param(CS_REPO, True, id="same-repository"),
            pytest.param(CS_REPO.lower(), True, id="same-repository-other-case"),
        ],
    )
    async def test_codestream_candidate_needs_the_event_repository(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        event_repository: str,
        kept: bool,
    ) -> None:
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _lookup(fake)

        selected = await _select(fake, event_repository, named=[f"pool/{pkg}"])

        assert selected == ([track.id] if kept else [])

    @pytest.mark.parametrize(
        "location",
        [
            pytest.param("unknown", id="codestream-unknown"),
            pytest.param(None, id="url-missing"),
            pytest.param("", id="url-empty"),
            pytest.param(
                f"https://other.example.test/{CS_REPO}#{BRANCH}", id="url-unsupported"
            ),
        ],
    )
    @pytest.mark.parametrize("condition", ["package", "codestream"])
    async def test_source_without_a_location_keeps_no_candidate(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        location: str | None,
        condition: str,
    ) -> None:
        seed = GitSeed(world.session, world)
        await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        if location == "unknown":
            fake.unknown(REFERENCE)
        else:
            fake.lookup(REFERENCE, url=location)

        if condition == "package":
            selected = await _select(fake, f"pool/{pkg}")
        else:
            selected = await _select(fake, CS_REPO, named=[f"pool/{pkg}"])

        assert selected == []
        assert fake.urls == [smelt(REFERENCE)]

    async def test_one_lookup_per_codestream_for_several_candidates(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        seed = GitSeed(world.session, world)
        tracks = [
            await seed.track(await seed.ticket(), REFERENCE, package_name=pkg)
            for _ in range(3)
        ]
        tracks.append(
            await seed.track(await seed.ticket(), OTHER_REFERENCE, package_name=pkg)
        )
        await seed.commit()
        _lookup(fake)
        _lookup(fake, OTHER_REFERENCE, repository=OTHER_CS_REPO)

        selected = await _select(fake, f"pool/{pkg}")

        assert selected == sorted(track.id for track in tracks)
        assert fake.count(smelt(REFERENCE)) == 1
        assert fake.count(smelt(OTHER_REFERENCE)) == 1
        assert len(fake.requests) == 2

    async def test_selection_session_closes_before_the_first_lookup(
        self, world: GitWorld, fake: FakeGit, pkg: str, units: UnitSessions
    ) -> None:
        """One read-only transaction (no commit), closed before the first
        SMELT request (RabbitMQ Pull Request Acceleration, Selection)."""
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _lookup(fake)
        units.events = fake.events

        selected = await _select(fake, f"pool/{pkg}")

        assert selected == [track.id]
        assert fake.events == ["unit", "close", f"request:{smelt(REFERENCE)}"]

    async def test_failed_lookup_fails_the_selection_also_for_condition_one(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        seed = GitSeed(world.session, world)
        await seed.track(await seed.ticket(), package_name=pkg)
        stored = await seed.track(await seed.ticket(), package_name=f"{pkg}-sibling")
        await seed.row(stored, NUMBER, repository=f"pool/{pkg}")
        await seed.commit()
        fake.add(smelt(REFERENCE), http_status(500))

        with pytest.raises(CodestreamLookupError):
            await _select(fake, f"pool/{pkg}")

        assert fake.urls == [smelt(REFERENCE)]


_OUT_OF_SCOPE: Final = [
    pytest.param({"status": TicketStatus.RESOLVED}, {}, id="resolved"),
    pytest.param({"status": TicketStatus.IGNORED}, {}, id="ignored"),
    pytest.param({"status": TicketStatus.DUPLICATED}, {}, id="duplicated"),
    pytest.param({"with_cve": False}, {}, id="cve-less"),
    pytest.param(
        {},
        {"status": PackageStatus.FIXED, "delivery_status": DeliveryStatus.RELEASED},
        id="settled",
    ),
    pytest.param(
        {},
        {"workflow": WorkflowType.IBS, "reference": IBS_REFERENCE},
        id="ibs",
    ),
]


@pytest.mark.integration
class TestSelectionScope:
    @pytest.mark.parametrize(("ticket_kwargs", "track_kwargs"), _OUT_OF_SCOPE)
    async def test_track_outside_scope_is_selected_by_no_condition(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        ticket_kwargs: dict[str, Any],
        track_kwargs: dict[str, Any],
    ) -> None:
        """The track satisfies all three conditions: a stored (merged) row
        of the event pull request, a package that the event repository
        and a named repository match."""
        seed = GitSeed(world.session, world)
        track = await seed.track(
            await seed.ticket(**ticket_kwargs), package_name=pkg, **track_kwargs
        )
        await seed.row(track, NUMBER, repository=f"pool/{pkg}", state=MERGED)
        await seed.commit()

        selected = await _select(fake, f"pool/{pkg}", named=[f"pool/{pkg}"])

        assert selected == []
        assert fake.requests == []


# ---------------------------------------------------------------------------
# Handler (Testing Requirement 18; Pull Request Events)
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestHandlerSelection:
    async def test_empty_selection_is_irrelevant_without_any_request(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = _mark_reconciliation(monkeypatch, fake)
        key, body = _delivery("pool_opened", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.IRRELEVANT, fields=_fields(f"pool/{pkg}")
        )
        assert fake.requests == []
        assert calls == []

    async def test_failed_lookup_fails_the_delivery_without_reconciliation(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A condition-1 track is not reconciled either, and the failure
        carries no `http_status`."""
        seed = GitSeed(world.session, world)
        candidate = await seed.track(await seed.ticket(), package_name=pkg)
        stored = await seed.track(await seed.ticket(), package_name=f"{pkg}-sibling")
        await seed.row(stored, NUMBER, repository=f"pool/{pkg}")
        await seed.commit()
        before = {t.id: await track_state(world, t) for t in (candidate, stored)}
        fake.add(smelt(REFERENCE), http_status(503))
        calls = _mark_reconciliation(monkeypatch, fake)
        key, body = _delivery("pool_sync", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED,
            "selection_failed",
            _fields(f"pool/{pkg}"),
            _GIT_FAILED,
        )
        assert calls == []
        assert _hosts(fake) == [SMELT_HOST]
        assert {
            t.id: await track_state(world, t) for t in (candidate, stored)
        } == before
        assert await rows_of(world, stored) == [row(NUMBER, repository=f"pool/{pkg}")]

    async def test_selection_error_of_the_database_fails_the_delivery(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def unavailable() -> AsyncSession:
            raise ConnectionRefusedError("fictional database outage")

        monkeypatch.setattr(git_track_release, "async_session_factory", unavailable)
        key, body = _delivery("pool_opened", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED,
            "selection_failed",
            _fields(f"pool/{pkg}"),
            _GIT_FAILED,
        )
        assert fake.requests == []


@pytest.mark.integration
class TestHandlerReconciliation:
    @pytest.mark.parametrize(
        ("name", "condition"),
        [("pool_opened", "package"), ("products_opened", "codestream")],
    )
    async def test_selected_tracks_are_reconciled_after_the_selection_lookups(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        name: str,
        condition: str,
        monkeypatch: pytest.MonkeyPatch,
        publication: Publish,
    ) -> None:
        """Every request of the selection is a SMELT lookup and precedes
        the reconciliation, which reads the location again; no delay is
        waited, no task is published, and nothing private is logged."""
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        _observed(fake, pkg, *fixes(track.cve, 1))
        sleeps = record_sleeps(monkeypatch, fake.events)
        calls = _mark_reconciliation(monkeypatch, fake)
        if condition == "package":
            repository = f"pool/{pkg}"
            key, body = _delivery(name, repository)
        else:
            repository = CS_REPO
            key, body = _delivery(
                name, repository, body=f"{EVENT_BODY_TEXT}\n\nPR: pool/{pkg}!{NUMBER}"
            )

        with capture_logs() as logs:
            result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.PROCESSED, fields=_fields(repository, track_count=1)
        )
        assert calls == [[track.id]]
        start = fake.events.index("reconcile")
        assert fake.events[:start] == [f"request:{smelt(REFERENCE)}"]
        assert fake.count(smelt(REFERENCE)) == 2
        assert GIT_HOST in _hosts(fake)
        assert sleeps == []
        assert not any(event.startswith("sleep:") for event in fake.events)
        assert publication.calls == []
        assert await track_state(world, track) == _state(
            PackageStatus.FIXED, DeliveryStatus.RELEASED, 1
        )
        _assert_private(logs, f"PR: pool/{pkg}")

    async def test_reconciliation_receives_the_event_path_arguments(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The process-wide client and token, the catch-up HTTP 401 policy,
        and no fetcher name, request delay, or metric hook."""
        seed = GitSeed(world.session, world)
        stored = await seed.track(await seed.ticket(), package_name=f"{pkg}-sibling")
        await seed.row(stored, NUMBER, repository=f"pool/renamed-{pkg}")
        await seed.commit()
        received: list[tuple[list[uuid.UUID], dict[str, Any]]] = []

        async def recording(
            track_ids: Sequence[uuid.UUID], **kwargs: Any
        ) -> list[GitTrackReleaseOutcome]:
            received.append((list(track_ids), kwargs))
            return []

        monkeypatch.setattr(
            ibs_event_handlers, "reconcile_git_track_releases", recording
        )
        key, body = _delivery("pool_edited", f"pool/renamed-{pkg}")

        async with fake.client() as http:
            result = await handle_delivery(
                key,
                PULL_REQUEST_CONTENT_TYPE,
                body,
                client=cast(IBSClient, object()),
                pull_requests=PullRequestEventClient(http, TEST_TOKEN),
            )

        assert result == DeliveryResult(
            DeliveryOutcome.PROCESSED,
            fields=_fields(f"pool/renamed-{pkg}", track_count=1),
        )
        assert received == [
            (
                [stored.id],
                {
                    "http_client": http,
                    "token": TEST_TOKEN,
                    "unauthorized": "fail_remaining",
                },
            )
        ]

    @pytest.mark.parametrize("position", ["branch", "package-entry"])
    async def test_unauthorized_fails_every_selected_track_without_further_requests(
        self,
        world: GitWorld,
        fake: FakeGit,
        pkg: str,
        position: str,
    ) -> None:
        """Track A is a candidate, track B a condition-1 track of another
        package; both need their own package entry. After the first HTTP
        401 no request reaches `src.suse.de`, and the failure logs carry no
        fetcher name."""
        sibling = f"{pkg}-sibling"
        seed = GitSeed(world.session, world)
        first = await seed.track(await seed.ticket(), package_name=pkg)
        second = await seed.track(await seed.ticket(), package_name=sibling)
        await seed.row(second, NUMBER, repository=f"pool/{pkg}")
        await seed.commit()
        before = {t.id: await track_state(world, t) for t in (first, second)}
        _lookup(fake)
        cs = commit("fictional-codestream-commit")
        if position == "branch":
            unauthorized = {branch_url(CS_REPO, BRANCH)}
        else:
            fake.branch(CS_REPO, BRANCH, cs)
            unauthorized = {
                entry_url(CS_REPO, pkg, cs),
                entry_url(CS_REPO, sibling, cs),
            }
        for url in unauthorized:
            fake.add(url, http_status(401))
        key, body = _delivery("pool_closed_merged", f"pool/{pkg}")

        with capture_logs() as logs:
            result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED,
            "track_failed",
            _fields(f"pool/{pkg}", track_count=2, failed_track_count=2),
            _GIT_FAILED,
        )
        git_urls = [url for url in fake.urls if url.startswith(f"https://{GIT_HOST}/")]
        rejected = [url for url in git_urls if url in unauthorized]
        assert len(rejected) == 1
        assert git_urls[-1] == rejected[0]
        expected = []
        for track in (first, second):
            failure = track_failed(track, "unauthorized")
            del failure["fetcher_name"]
            expected.append(failure)
        failures = logged(logs, TRACK_FAILED)
        assert sorted(failures, key=lambda log: log["track_id"]) == sorted(
            expected, key=lambda log: log["track_id"]
        )
        assert all("fetcher_name" not in log for log in logs)
        assert {t.id: await track_state(world, t) for t in (first, second)} == before
        _assert_private(logs)

    async def test_propagated_reconciliation_exception_fails_the_delivery(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seed = GitSeed(world.session, world)
        stored = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.row(stored, NUMBER, repository=f"pool/{pkg}")
        await seed.commit()
        _lookup(fake)

        async def broken(*_: Any, **__: Any) -> list[GitTrackReleaseOutcome]:
            raise RuntimeError("fictional upstream text that must not be logged")

        monkeypatch.setattr(ibs_event_handlers, "reconcile_git_track_releases", broken)
        key, body = _delivery("pool_opened", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.FAILED,
            "reconciliation_failed",
            _fields(f"pool/{pkg}", track_count=1),
            _GIT_FAILED,
        )

    async def test_memory_error_of_the_reconciliation_propagates(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seed = GitSeed(world.session, world)
        stored = await seed.track(await seed.ticket(), package_name=f"{pkg}-sibling")
        await seed.row(stored, NUMBER, repository=f"pool/renamed-{pkg}")
        await seed.commit()

        async def exhausted(*_: Any, **__: Any) -> list[GitTrackReleaseOutcome]:
            raise MemoryError

        monkeypatch.setattr(
            ibs_event_handlers, "reconcile_git_track_releases", exhausted
        )
        key, body = _delivery("pool_opened", f"pool/renamed-{pkg}")

        with pytest.raises(MemoryError):
            await _deliver(fake, key, body)

    async def test_track_that_left_scope_receives_no_outcome_and_the_event_succeeds(
        self, world: GitWorld, fake: FakeGit, pkg: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Ticket of a selected track is resolved before the
        reconciliation reads its snapshot: neither success nor failure."""
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        resolved = await seed.track(
            await seed.ticket(TicketStatus.RESOLVED), package_name=pkg
        )
        await seed.commit()
        _observed(fake, pkg, entry("unrelated"))
        real = git_track_release.select_pull_request_event_tracks

        async def stale(*args: Any, **kwargs: Any) -> list[uuid.UUID]:
            return sorted([*await real(*args, **kwargs), resolved.id])

        monkeypatch.setattr(
            ibs_event_handlers, "select_pull_request_event_tracks", stale
        )
        outcomes: list[list[GitTrackReleaseOutcome]] = []
        reconcile = git_track_release.reconcile_git_track_releases

        async def recording(
            track_ids: Sequence[uuid.UUID], **kwargs: Any
        ) -> list[GitTrackReleaseOutcome]:
            result = await reconcile(track_ids, **kwargs)
            outcomes.append(result)
            return result

        monkeypatch.setattr(
            ibs_event_handlers, "reconcile_git_track_releases", recording
        )
        before = await track_state(world, resolved)
        key, body = _delivery("pool_opened", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result == DeliveryResult(
            DeliveryOutcome.PROCESSED, fields=_fields(f"pool/{pkg}", track_count=2)
        )
        assert [[(o.track_id, o.kind) for o in run] for run in outcomes] == [
            [(track.id, "no_op")]
        ]
        assert await track_state(world, resolved) == before
        assert await rows_of(world, resolved) == []


@pytest.mark.integration
class TestHandlerCurrentState:
    """The event is a wake-up only: its state never decides the result."""

    async def _merged_upstream(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> GitTrack:
        """A track with a stored open row of `pool/{pkg}!27`, which Gitea
        now reports merged; the codestream does not contain the fix yet."""
        seed = GitSeed(world.session, world)
        track = await seed.track(
            await seed.ticket(),
            package_name=pkg,
            delivery_status=DeliveryStatus.IN_PROGRESS,
        )
        await seed.row(track, NUMBER, repository=f"pool/{pkg}")
        await seed.commit()
        source = _observed(fake, pkg, entry("unrelated"))
        fake.pr(source, NUMBER, state="merged", serve=True)
        return track

    async def _open_upstream(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> GitTrack:
        """A track without rows; Gitea lists `pool/{pkg}!27` open, adding a
        changelog entry for the CVE; the codestream lacks the fix."""
        seed = GitSeed(world.session, world)
        track = await seed.track(await seed.ticket(), package_name=pkg)
        await seed.commit()
        source = _observed(fake, pkg, entry("unrelated"))
        fake.open_pulls(
            source, fake.pr(source, NUMBER, head=fixes(track.cve, 1), base=())
        )
        return track

    async def test_opened_event_for_a_merged_pull_request_records_the_merge(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        track = await self._merged_upstream(world, fake, pkg)
        key, body = _delivery("pool_opened", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result.outcome is DeliveryOutcome.PROCESSED
        assert await rows_of(world, track) == [
            row(NUMBER, repository=f"pool/{pkg}", state=MERGED)
        ]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )

    async def test_merged_event_for_an_open_pull_request_records_it_open(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        track = await self._open_upstream(world, fake, pkg)
        key, body = _delivery("pool_closed_merged", f"pool/{pkg}")

        result = await _deliver(fake, key, body)

        assert result.outcome is DeliveryOutcome.PROCESSED
        assert await rows_of(world, track) == [row(NUMBER, repository=f"pool/{pkg}")]
        assert await track_state(world, track) == _state(
            PackageStatus.ANALYSIS, DeliveryStatus.IN_PROGRESS
        )

    async def test_duplicate_event_is_an_idempotent_observation(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        track = await self._open_upstream(world, fake, pkg)
        key, body = _delivery("pool_opened", f"pool/{pkg}")
        first = await _deliver(fake, key, body)
        rows, state = await rows_of(world, track), await track_state(world, track)

        second = await _deliver(fake, key, body)

        assert first.outcome is second.outcome is DeliveryOutcome.PROCESSED
        assert second.fields == _fields(f"pool/{pkg}", track_count=1)
        assert rows == [row(NUMBER, repository=f"pool/{pkg}")]
        assert await rows_of(world, track) == rows
        assert await track_state(world, track) == state

    async def test_out_of_order_event_is_an_idempotent_observation(
        self, world: GitWorld, fake: FakeGit, pkg: str
    ) -> None:
        """The merge is processed first; the late `opened` event of the
        same pull request changes nothing."""
        track = await self._merged_upstream(world, fake, pkg)
        merged = await _deliver(fake, *_delivery("pool_closed_merged", f"pool/{pkg}"))
        rows, state = await rows_of(world, track), await track_state(world, track)

        late = await _deliver(fake, *_delivery("pool_opened", f"pool/{pkg}"))

        assert merged.outcome is late.outcome is DeliveryOutcome.PROCESSED
        assert rows == [row(NUMBER, repository=f"pool/{pkg}", state=MERGED)]
        assert await rows_of(world, track) == rows
        assert await track_state(world, track) == state
