"""Shared IBS RabbitMQ delivery fixtures.

The files under `backend/tests/fixtures/ibs_rabbitmq/` hold sanitized
deliveries of the IBS event bus (docs/data-sources.md, IBS/OBS RabbitMQ
Event Bus):

- `deliveries.json`: the observed AMQP properties and one delivery per
  observed `suse.obs.package.commit` member set, a personal `home:` project,
  the unbound non-JSON `suse.obs.metrics` family, and the observed shapes of
  `suse.obs.request.create`, `suse.obs.request.state_change`, and the
  unbound `suse.obs.request.reviews_done`. Every value is fictional; routing
  keys, properties, member sets and order, value types, and the compact JSON
  serialization are the observed ones.
- `hostile_deliveries.json`: synthetic malformed and edge-case deliveries,
  each with its expected outcome: a package-commit identity or a request
  `number` when valid.
- `pull_request_deliveries.json`: one sanitized `src.suse.de` pull request
  delivery per observed routing key and variant (merged and unmerged
  close, an empty body, a CRLF body, a codestream body with a `PR:` line),
  with the observed AMQP properties. A delivery body is the payload
  serialized as `pull_request_body()` does, the serialization the captures
  recorded. Synthetic pull request cases are built in the tests from
  `pull_request_payload()`.

`Delivery` carries the parts of one delivery the consumer reads: routing
key, content type, content encoding, and the exact body bytes.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, Final

FIXTURE_DIR: Final = Path(__file__).resolve().parents[1] / "fixtures" / "ibs_rabbitmq"

PACKAGE_COMMIT: Final = "suse.obs.package.commit"

PACKAGE_COMMIT_FIXTURES: Final = (
    "package_commit_files",
    "package_commit_comment_files",
    "package_commit_comment_files_requestid",
    "package_commit_comment",
    "package_commit_bare",
    "package_commit_comment_requestid",
)
"""The observed `SUSE:` package-commit member sets, most frequent first."""

HOME_PROJECT_FIXTURE: Final = "package_commit_home_project"
METRICS_FIXTURE: Final = "metrics_line_protocol"

REQUEST_CREATE: Final = "suse.obs.request.create"
REQUEST_STATE_CHANGE: Final = "suse.obs.request.state_change"
REQUEST_REVIEWS_DONE: Final = "suse.obs.request.reviews_done"

REQUEST_FIXTURES: Final = (
    "request_create_multi_action",
    "request_create_without_description",
    "request_create_delete_only",
    "request_state_change_accepted",
    "request_state_change_superseded",
)
"""The observed shapes of the two bound request families."""

DUPLICATE_CREATE_FIXTURE: Final = "request_create_delete_only"
"""A create shape that IBS published twice with byte-identical bodies."""

REVIEWS_DONE_FIXTURE: Final = "request_reviews_done"


@dataclass(frozen=True, slots=True)
class Delivery:
    """The consumer-visible parts of one AMQP delivery."""

    routing_key: str
    content_type: str | None
    content_encoding: str | None
    body: bytes


@dataclass(frozen=True, slots=True)
class HostileCase:
    """One synthetic delivery and its expected outcome."""

    id: str
    delivery: Delivery
    outcome: str
    reason: str | None
    project: str | None
    package: str | None
    number: int | None


@cache
def _document(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURE_DIR / name).read_text("utf-8"))
    return data


def observed_properties() -> dict[str, Any]:
    """The AMQP properties observed on every delivery."""
    properties: dict[str, Any] = _document("deliveries.json")["properties"]
    return properties


def delivery_names() -> tuple[str, ...]:
    return tuple(_document("deliveries.json")["deliveries"])


def load_delivery(name: str) -> Delivery:
    """One sanitized delivery with the observed properties."""
    entry = _document("deliveries.json")["deliveries"][name]
    properties = observed_properties()
    return Delivery(
        routing_key=entry["routing_key"],
        content_type=properties["content_type"],
        content_encoding=properties["content_encoding"],
        body=entry["body"].encode("utf-8"),
    )


def hostile_cases() -> tuple[HostileCase, ...]:
    """Every synthetic case of `hostile_deliveries.json`, in file order."""
    cases = []
    for entry in _document("hostile_deliveries.json")["cases"]:
        body = (
            entry["body"].encode("utf-8")
            if "body" in entry
            else bytes.fromhex(entry["body_hex"])
        )
        expected = entry["expected"]
        cases.append(
            HostileCase(
                id=entry["id"],
                delivery=Delivery(
                    routing_key=entry["routing_key"],
                    content_type=entry["content_type"],
                    content_encoding=entry.get("content_encoding"),
                    body=body,
                ),
                outcome=expected["outcome"],
                reason=expected.get("reason"),
                project=expected.get("project"),
                package=expected.get("package"),
                number=expected.get("number"),
            )
        )
    return tuple(cases)


PULL_REQUEST_FIXTURE_FILE: Final = "pull_request_deliveries.json"

PULL_REQUEST_FIXTURES: Final = (
    "pool_opened",
    "pool_edited",
    "pool_closed_merged",
    "pool_closed_unmerged",
    "pool_sync",
    "products_opened",
    "products_opened_empty_body",
    "products_edited",
    "products_closed_merged",
    "products_closed_unmerged",
    "products_sync",
)
"""Every sanitized pull request delivery, by name."""


def pull_request_properties() -> dict[str, Any]:
    """The AMQP properties observed on every pull request delivery."""
    properties: dict[str, Any] = _document(PULL_REQUEST_FIXTURE_FILE)["properties"]
    return properties


def pull_request_fixture(name: str) -> dict[str, Any]:
    """The fixture entry `name`: `routing_key`, `body_class`, `payload`."""
    entry: dict[str, Any] = _document(PULL_REQUEST_FIXTURE_FILE)["deliveries"][name]
    return entry


def pull_request_payload(name: str) -> dict[str, Any]:
    """A deep copy of the sanitized payload `name`, free to modify."""
    payload: dict[str, Any] = copy.deepcopy(pull_request_fixture(name)["payload"])
    return payload


def pull_request_body(payload: Any) -> bytes:
    """The observed serialization of a pull request delivery body."""
    return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")


def load_pull_request_delivery(name: str) -> Delivery:
    """One sanitized pull request delivery with the observed properties."""
    entry = pull_request_fixture(name)
    properties = pull_request_properties()
    return Delivery(
        routing_key=entry["routing_key"],
        content_type=properties["content_type"],
        content_encoding=properties["content_encoding"],
        body=pull_request_body(entry["payload"]),
    )
