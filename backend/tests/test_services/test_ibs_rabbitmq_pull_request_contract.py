"""Contract tests for the `src.suse.de` pull request deliveries the IBS
RabbitMQ consumer reads.

Contract under test: docs/features/integrations/ibs-rabbitmq-integration.md
(Connection and Topology: the pull request family; Message Encoding;
Consumed Events > Pull Request Events) and docs/data-sources.md (IBS/OBS
RabbitMQ Event Bus, `src.suse.de` events), verified read-only and
structure-only against `rabbit.suse.de`, exchange `pubsub`, through the
default shared account (docs/conventions.md, External Integration Contract
Verification):

- the wildcard inventories of September 2026 (two sessions of 6.1 and 7.0
  days, at most 5 payloads per routing key): 67 deliveries of 8 of the 10
  bound keys; and
- a 51-minute capture of the bound keys on 2026-12-30: three
  `suse.src.products.pull_request.opened` deliveries with the same AMQP
  properties, whose state matched the Gitea API.

`tests/fixtures/ibs_rabbitmq/pull_request_deliveries.json` keeps one
delivery per observed key and variant with every value replaced by a
fictional one, except `action`, `state`, booleans, nulls, empty strings,
the public organization names `pool` and `products`, which the routing keys
fix, and the public codestream branch `slfo-1.2`. Every consumed field is
asserted through a strict test-local typed model, independent of the
production parser, and again through the production decoder and parser.

Live observations, in all 67 deliveries:

- content type and content encoding `application/json`, `app_id`
  `rabbitmq-forwarder`, persistent delivery, priority 0, empty headers,
  `redelivered = false`;
- strict UTF-8 JSON object bodies serialized with a two-space indentation
  (the serialization reproduced every recorded body size);
- a JSON integer `number` equal to `pull_request.number`; a
  `repository.full_name` equal to `pull_request.base.repo.full_name` whose
  owner is the owner segment of the routing key; a non-empty string
  `pull_request.base.ref`; a string `pull_request.body`, empty in 6, with
  CRLF line ends in 3, and with exactly one `PR:` line naming a `pool`
  repository in 25 of the 33 `products` bodies;
- a merge as `pull_request.closed` with `merged = true` and `state`
  `closed`; a close without merge with `merged = false`; and
  `pull_request_sync` with `action = synchronized` and `before` and
  `after`.

Not observed live, and therefore documentation-only (docs/data-sources.md):
the `pull_request.reopened` keys, the `pubsub-private` exchange, and the
completeness of the action list. Every invalid shape is synthetic and
covered by `test_packages/test_git_pull_request_events.py`.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, Field

from app.services.ibs_event_decoding import (
    PULL_REQUEST_CONTENT_TYPE,
    PULL_REQUEST_ROUTING_KEYS,
    bound_routing_keys,
    decode_delivery,
)
from app.services.packages.ibs_event_handlers import parse_pull_request_event
from app.services.packages.suse_git_client import GitRepository
from tests.support.ibs_rabbitmq import (
    PULL_REQUEST_FIXTURES,
    load_pull_request_delivery,
    pull_request_fixture,
    pull_request_properties,
)

pytestmark = pytest.mark.unit

_ALL_KEYS = bound_routing_keys(pull_request_events=True)
_NEVER_OBSERVED = {
    "suse.src.pool.pull_request.reopened",
    "suse.src.products.pull_request.reopened",
}
_OBSERVED_MEMBER_ORDERS = {
    (
        "action",
        "number",
        "pull_request",
        "requested_reviewer",
        "repository",
        "sender",
        "commit_id",
        "review",
    ),
    (
        "action",
        "number",
        "changes",
        "pull_request",
        "requested_reviewer",
        "repository",
        "sender",
        "commit_id",
        "review",
    ),
    (
        "action",
        "before",
        "after",
        "number",
        "pull_request",
        "requested_reviewer",
        "repository",
        "sender",
        "commit_id",
        "review",
    ),
}
_EXPECTED_ACTIONS = {
    "pull_request.opened": "opened",
    "pull_request.edited": "edited",
    "pull_request.closed": "closed",
    "pull_request_sync": "synchronized",
}


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")


class _Repository(_Strict):
    full_name: str = Field(max_length=255, pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class _Base(_Strict):
    ref: str = Field(min_length=1)
    repo: _Repository


class _PullRequest(_Strict):
    number: int
    state: str
    merged: bool
    base: _Base
    body: str


class _Payload(_Strict):
    action: str
    number: int = Field(ge=1, le=2_147_483_647)
    repository: _Repository
    pull_request: _PullRequest


def _payload(name: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        load_pull_request_delivery(name).body.decode("utf-8")
    )
    return payload


class TestProperties:
    def test_observed_amqp_properties(self) -> None:
        properties = pull_request_properties()

        assert properties["content_type"] == PULL_REQUEST_CONTENT_TYPE
        assert properties["content_encoding"] == "application/json"
        assert properties["app_id"] == "rabbitmq-forwarder"
        assert properties["delivery_mode"] == 2
        assert properties["headers"] == {}
        assert properties["redelivered"] is False
        assert properties["message_id"] is None

    def test_every_observed_key_has_a_fixture_and_reopened_is_unobserved(
        self,
    ) -> None:
        keys = {
            pull_request_fixture(name)["routing_key"] for name in PULL_REQUEST_FIXTURES
        }

        assert keys == set(PULL_REQUEST_ROUTING_KEYS) - _NEVER_OBSERVED

    def test_every_observed_body_class_is_kept(self) -> None:
        classes = {
            pull_request_fixture(name)["body_class"] for name in PULL_REQUEST_FIXTURES
        }

        assert classes == {"empty_body", "text_body", "crlf_body", "pr_line"}


@pytest.mark.parametrize("name", PULL_REQUEST_FIXTURES)
class TestObservedDeliveries:
    def test_body_is_a_strict_utf8_json_object_in_an_observed_member_order(
        self, name: str
    ) -> None:
        body = load_pull_request_delivery(name).body

        payload = json.loads(body.decode("utf-8", errors="strict"))

        assert isinstance(payload, dict)
        assert tuple(payload) in _OBSERVED_MEMBER_ORDERS
        assert body.startswith(b'{\n  "action": ')

    def test_consumed_fields_have_their_contract_types_and_relations(
        self, name: str
    ) -> None:
        routing_key = pull_request_fixture(name)["routing_key"]

        payload = _Payload.model_validate(_payload(name))

        assert payload.number == payload.pull_request.number
        assert payload.repository.full_name == payload.pull_request.base.repo.full_name
        assert payload.repository.full_name.split("/")[0] == routing_key.split(".")[2]
        assert payload.action == _EXPECTED_ACTIONS[routing_key.split(".", 3)[3]]

    def test_production_parser_reads_the_event_identity(self, name: str) -> None:
        delivery = load_pull_request_delivery(name)
        payload = _Payload.model_validate(_payload(name))

        event = parse_pull_request_event(
            decode_delivery(
                delivery.routing_key,
                delivery.content_type,
                delivery.body,
                bound=_ALL_KEYS,
            )
        )

        assert event.repository.full_name == payload.repository.full_name
        assert event.number == payload.number
        assert event.base_branch == payload.pull_request.base.ref
        if pull_request_fixture(name)["body_class"] == "pr_line":
            assert event.named == (GitRepository("pool", "example-package"),)
        else:
            assert event.named == ()


class TestObservedVariants:
    def test_merge_is_a_closed_event_with_merged_true(self) -> None:
        for name in ("pool_closed_merged", "products_closed_merged"):
            payload = _Payload.model_validate(_payload(name))
            assert payload.pull_request.state == "closed"
            assert payload.pull_request.merged is True

    def test_close_without_merge_has_merged_false(self) -> None:
        for name in ("pool_closed_unmerged", "products_closed_unmerged"):
            payload = _Payload.model_validate(_payload(name))
            assert payload.pull_request.state == "closed"
            assert payload.pull_request.merged is False

    def test_sync_carries_before_and_after(self) -> None:
        for name in ("pool_sync", "products_sync"):
            payload = _payload(name)
            assert {"before", "after"} <= set(payload)

    def test_codestream_body_names_its_package_pull_request(self) -> None:
        body = _Payload.model_validate(_payload("products_opened")).pull_request.body

        assert "PR: pool/example-package!27" in body.split("\n")

    def test_crlf_body_is_kept(self) -> None:
        body = _Payload.model_validate(
            _payload("pool_closed_unmerged")
        ).pull_request.body

        assert "\r\n" in body


class TestSanitization:
    @pytest.mark.parametrize("name", PULL_REQUEST_FIXTURES)
    def test_no_value_is_a_personal_identifier(self, name: str) -> None:
        strings: list[str] = []

        def walk(value: Any) -> None:
            if isinstance(value, dict):
                for item in value.values():
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)
            elif isinstance(value, str):
                strings.append(value)

        walk(_payload(name))

        for value in strings:
            if "@" in value:
                assert value == "fictional.user@example.test"
            if value.startswith(("http://", "https://")):
                assert value.startswith("https://src.example.test/fictional/")
