"""Tests for the generic IBS RabbitMQ delivery decoding
(backend/app/services/ibs_event_decoding.py).

Owning specification: docs/features/integrations/ibs-rabbitmq-integration.md
(AMQP Contract > Connection and Topology: the fixed bindings of both
families; Message Encoding: the routing key against the bindings of the
connection, the exact content type of each family, strict UTF-8, exactly
one RFC 8259 JSON text, an object root, ignored content encoding,
duplicated members at every level, no size limit). The synthetic cases
come from `tests/fixtures/ibs_rabbitmq/hostile_deliveries.json`; schema
reasons (`invalid_project`, `invalid_package`, `invalid_number`) belong to
the package-commit and request parsers and are covered in
`test_packages/test_ibs_event_handlers.py`, those of pull request events in
`test_packages/test_git_pull_request_events.py`. The pull request
deliveries come from `tests/fixtures/ibs_rabbitmq/pull_request_deliveries.json`.
"""

from __future__ import annotations

import pytest

from app.services.ibs_event_decoding import (
    IBS_CONTENT_TYPE,
    IBS_ROUTING_KEYS,
    PACKAGE_COMMIT_ROUTING_KEY,
    PULL_REQUEST_CONTENT_TYPE,
    PULL_REQUEST_OWNERS,
    PULL_REQUEST_ROUTING_KEYS,
    REQUEST_CREATE_ROUTING_KEY,
    REQUEST_STATE_CHANGE_ROUTING_KEY,
    JSONObject,
    MalformedDeliveryError,
    MalformedReason,
    bound_routing_keys,
    decode_delivery,
    routing_key_owner,
)
from tests.support.ibs_rabbitmq import (
    HOME_PROJECT_FIXTURE,
    METRICS_FIXTURE,
    PACKAGE_COMMIT_FIXTURES,
    REQUEST_FIXTURES,
    REVIEWS_DONE_FIXTURE,
    HostileCase,
    hostile_cases,
    load_delivery,
    load_pull_request_delivery,
)
from tests.support.json_decoding import (
    NESTED_ARRAY,
    OVERSIZED_INTEGER,
    limit_parser_nesting,
)

pytestmark = pytest.mark.unit

_DECODING_REASONS = {
    "unsupported_routing_key",
    "unsupported_content_type",
    "invalid_utf8",
    "invalid_json",
    "non_object_root",
}

_VALID = (
    b'{"project":"SUSE:SLE-15-SP6:Update","package":"example-pkg",'
    b'"user":"example-user","rev":"46"}'
)


def _decoding_cases() -> list[HostileCase]:
    return [case for case in hostile_cases() if case.reason in _DECODING_REASONS]


def _decodable_cases() -> list[HostileCase]:
    return [case for case in hostile_cases() if case.reason not in _DECODING_REASONS]


def _decode(case: HostileCase) -> object:
    delivery = case.delivery
    return decode_delivery(delivery.routing_key, delivery.content_type, delivery.body)


class TestBindings:
    def test_exactly_the_three_fixed_keys_are_bound_in_binding_order(self) -> None:
        assert IBS_ROUTING_KEYS == (
            PACKAGE_COMMIT_ROUTING_KEY,
            REQUEST_CREATE_ROUTING_KEY,
            REQUEST_STATE_CHANGE_ROUTING_KEY,
        )
        assert IBS_ROUTING_KEYS == (
            "suse.obs.package.commit",
            "suse.obs.request.create",
            "suse.obs.request.state_change",
        )
        assert IBS_CONTENT_TYPE == "application/octet-stream"


class TestObservedDeliveries:
    @pytest.mark.parametrize("name", [*PACKAGE_COMMIT_FIXTURES, HOME_PROJECT_FIXTURE])
    def test_every_observed_package_commit_decodes_to_its_object(
        self, name: str
    ) -> None:
        delivery = load_delivery(name)

        event = decode_delivery(
            delivery.routing_key, delivery.content_type, delivery.body
        )

        assert event.routing_key == PACKAGE_COMMIT_ROUTING_KEY
        assert set(event.members) >= {"project", "package"}
        assert event.duplicated == frozenset()

    @pytest.mark.parametrize("name", REQUEST_FIXTURES)
    def test_every_observed_request_event_decodes_to_its_object(
        self, name: str
    ) -> None:
        delivery = load_delivery(name)

        event = decode_delivery(
            delivery.routing_key, delivery.content_type, delivery.body
        )

        assert event.routing_key == delivery.routing_key
        assert event.routing_key in IBS_ROUTING_KEYS
        assert "number" in event.members
        assert event.duplicated == frozenset()

    @pytest.mark.parametrize("name", [METRICS_FIXTURE, REVIEWS_DONE_FIXTURE])
    def test_unbound_family_is_an_unsupported_routing_key(self, name: str) -> None:
        delivery = load_delivery(name)

        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(delivery.routing_key, delivery.content_type, delivery.body)

        assert raised.value.reason is MalformedReason.UNSUPPORTED_ROUTING_KEY


class TestHostileDeliveries:
    @pytest.mark.parametrize("case", _decoding_cases(), ids=lambda case: case.id)
    def test_malformed_encoding_raises_its_bounded_reason(
        self, case: HostileCase
    ) -> None:
        with pytest.raises(MalformedDeliveryError) as raised:
            _decode(case)

        assert raised.value.reason.value == case.reason
        assert str(raised.value) == case.reason

    @pytest.mark.parametrize("case", _decodable_cases(), ids=lambda case: case.id)
    def test_schema_cases_decode_to_an_object(self, case: HostileCase) -> None:
        event = _decode(case)

        assert event is not None

    def test_routing_key_none_is_unsupported(self) -> None:
        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(None, IBS_CONTENT_TYPE, _VALID)

        assert raised.value.reason is MalformedReason.UNSUPPORTED_ROUTING_KEY

    def test_routing_key_is_checked_before_the_content_type_and_body(self) -> None:
        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery("suse.obs.metrics", "text/plain", b"\xff")

        assert raised.value.reason is MalformedReason.UNSUPPORTED_ROUTING_KEY

    def test_content_type_is_checked_before_the_body(self) -> None:
        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, "application/json", b"\xff")

        assert raised.value.reason is MalformedReason.UNSUPPORTED_CONTENT_TYPE

    def test_nesting_beyond_the_parser_limit_is_invalid_json(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Nesting in an unconsumed member: accepted within the parser's
        limit, invalid JSON beyond it (External JSON Decoding)."""
        body = _VALID[:-1] + b',"x":' + NESTED_ARRAY.encode() + b"}"
        assert decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, IBS_CONTENT_TYPE, body)

        limit_parser_nesting(monkeypatch)

        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, IBS_CONTENT_TYPE, body)

        assert raised.value.reason is MalformedReason.INVALID_JSON

    def test_integer_beyond_the_conversion_limit_is_invalid_json(self) -> None:
        body = _VALID[:-1] + b',"count":' + OVERSIZED_INTEGER.encode() + b"}"

        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, IBS_CONTENT_TYPE, body)

        assert raised.value.reason is MalformedReason.INVALID_JSON

    def test_oversized_unconsumed_member_is_accepted(self) -> None:
        """About 1 MiB in an ignored member: no size limit applies."""
        body = _VALID[:-1] + b',"comment":"' + b"x" * (1024 * 1024) + b'"}'

        event = decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, IBS_CONTENT_TYPE, body)

        assert event.members["package"] == "example-pkg"
        assert len(event.members["comment"]) == 1024 * 1024


class TestDuplicatedMembers:
    def test_duplicated_root_members_are_reported_with_the_last_value(self) -> None:
        body = (
            b'{"project":"SUSE:A","package":"example-pkg","user":"a",'
            b'"user":"b","project":"SUSE:B"}'
        )

        event = decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, IBS_CONTENT_TYPE, body)

        assert event.duplicated == frozenset({"project", "user"})
        assert event.members["project"] == "SUSE:B"

    def test_duplicates_inside_nested_objects_are_not_root_duplicates(self) -> None:
        body = _VALID[:-1] + b',"meta":{"a":1,"a":2}}'

        event = decode_delivery(PACKAGE_COMMIT_ROUTING_KEY, IBS_CONTENT_TYPE, body)

        assert event.duplicated == frozenset()


_ALL_KEYS = IBS_ROUTING_KEYS + PULL_REQUEST_ROUTING_KEYS
_PR_KEY = "suse.src.products.pull_request.opened"
_PR_BODY = b'{"number":1,"repository":{"full_name":"products/Example"}}'


class TestPullRequestBindings:
    def test_exactly_the_ten_pull_request_keys_in_binding_order(self) -> None:
        assert PULL_REQUEST_OWNERS == ("pool", "products")
        assert PULL_REQUEST_ROUTING_KEYS == (
            "suse.src.pool.pull_request.opened",
            "suse.src.pool.pull_request.edited",
            "suse.src.pool.pull_request.reopened",
            "suse.src.pool.pull_request.closed",
            "suse.src.pool.pull_request_sync",
            "suse.src.products.pull_request.opened",
            "suse.src.products.pull_request.edited",
            "suse.src.products.pull_request.reopened",
            "suse.src.products.pull_request.closed",
            "suse.src.products.pull_request_sync",
        )
        assert PULL_REQUEST_CONTENT_TYPE == "application/json"

    def test_bindings_of_a_connection_with_and_without_pull_request_events(
        self,
    ) -> None:
        assert bound_routing_keys(pull_request_events=False) == IBS_ROUTING_KEYS
        assert bound_routing_keys(pull_request_events=True) == _ALL_KEYS
        assert len(set(_ALL_KEYS)) == 13

    @pytest.mark.parametrize("key", PULL_REQUEST_ROUTING_KEYS)
    def test_owner_is_the_third_segment_of_the_routing_key(self, key: str) -> None:
        assert routing_key_owner(key) == key.split(".")[2]
        assert routing_key_owner(key) in PULL_REQUEST_OWNERS


class TestPullRequestEncoding:
    @pytest.mark.parametrize("key", PULL_REQUEST_ROUTING_KEYS)
    def test_pull_request_key_is_unsupported_unless_the_connection_binds_it(
        self, key: str
    ) -> None:
        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(key, PULL_REQUEST_CONTENT_TYPE, _PR_BODY)

        assert raised.value.reason is MalformedReason.UNSUPPORTED_ROUTING_KEY

        event = decode_delivery(
            key, PULL_REQUEST_CONTENT_TYPE, _PR_BODY, bound=_ALL_KEYS
        )
        assert event.routing_key == key

    @pytest.mark.parametrize(
        "name",
        [
            "pool_opened",
            "pool_closed_unmerged",
            "products_opened",
            "products_opened_empty_body",
            "products_sync",
        ],
    )
    def test_observed_pull_request_delivery_decodes_to_its_object(
        self, name: str
    ) -> None:
        delivery = load_pull_request_delivery(name)

        event = decode_delivery(
            delivery.routing_key, delivery.content_type, delivery.body, bound=_ALL_KEYS
        )

        assert event.routing_key == delivery.routing_key
        assert {"number", "repository", "pull_request"} <= set(event.members)
        assert event.duplicated == frozenset()

    @pytest.mark.parametrize(
        ("key", "content_type"),
        [
            (PACKAGE_COMMIT_ROUTING_KEY, PULL_REQUEST_CONTENT_TYPE),
            (_PR_KEY, IBS_CONTENT_TYPE),
            (PACKAGE_COMMIT_ROUTING_KEY, "application/octet-stream; charset=utf-8"),
            (_PR_KEY, "application/json; charset=utf-8"),
            (PACKAGE_COMMIT_ROUTING_KEY, "Application/Octet-Stream"),
            (_PR_KEY, "Application/JSON"),
            (_PR_KEY, None),
            (_PR_KEY, ""),
        ],
    )
    def test_content_type_must_be_exactly_that_of_the_family(
        self, key: str, content_type: str | None
    ) -> None:
        with pytest.raises(MalformedDeliveryError) as raised:
            decode_delivery(key, content_type, b"\xff", bound=_ALL_KEYS)

        assert raised.value.reason is MalformedReason.UNSUPPORTED_CONTENT_TYPE

    def test_content_encoding_is_not_an_input(self) -> None:
        """The forwarder sets the content encoding to `application/json`;
        `decode_delivery()` has no parameter for it, so it cannot matter."""
        delivery = load_pull_request_delivery("pool_opened")
        assert delivery.content_encoding == "application/json"

        event = decode_delivery(
            delivery.routing_key, delivery.content_type, delivery.body, bound=_ALL_KEYS
        )

        assert event.members["number"] == 27


class TestNestedDuplicatedMembers:
    def test_every_object_is_a_json_object_with_its_own_duplicates(self) -> None:
        body = (
            b'{"number":1,"pull_request":{"base":{"ref":"a","ref":"b"},'
            b'"body":null,"body":""},"repository":{"full_name":"x"}}'
        )

        event = decode_delivery(
            _PR_KEY, PULL_REQUEST_CONTENT_TYPE, body, bound=_ALL_KEYS
        )

        pull_request = event.members["pull_request"]
        assert isinstance(pull_request, JSONObject)
        assert pull_request.duplicated == frozenset({"body"})
        assert pull_request["base"].duplicated == frozenset({"ref"})
        assert pull_request["base"]["ref"] == "b"
        assert event.members["repository"].duplicated == frozenset()
        assert event.duplicated == frozenset()
