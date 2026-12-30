"""Generic decoding of IBS RabbitMQ deliveries and the delivery outcome.

Implements docs/features/integrations/ibs-rabbitmq-integration.md (AMQP
Contract > Message Encoding; Per-Delivery Processing > Settlement Policy
outcomes; Structured Logs reason categories):

- The routing keys of the two families: the IBS family, always bound, and
  the pull request family of `src.suse.de`, bound only when
  `SUSE_GIT_TOKEN` is non-empty (`bound_routing_keys()`).
- `decode_delivery()` checks, in order, that the routing key is one of the
  bindings that the current connection created, that the content type is
  exactly the content type of the key's family (`application/octet-stream`
  for IBS, `application/json` for pull requests; case-sensitive, no
  parameters), that the body is strict UTF-8, that it is exactly one RFC
  8259 JSON text, and that its root is an object. The content encoding and
  every other AMQP property are ignored. A failure raises
  `MalformedDeliveryError` with a bounded reason; raw bytes and parsed
  values never reach a log or an exception message.
- Every decoded JSON object is a `JSONObject`, which remembers the member
  names it repeats, so each routing key's parser can reject a duplicated
  member it consumes, or an object containing one, at every level, while
  accepting duplicated unconsumed members. `EventObject` is the decoded
  root object with its repeated names.
- `DeliveryOutcome` and `DeliveryResult` are the bounded per-delivery
  classification that drives settlement, the delivery log events, and the
  heartbeat counters and `last_error`.

Pure functions without I/O; `MemoryError` propagates.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

from app.core.enums import IBSConsumerErrorCategory
from app.services.json_decoding import decode_json

PACKAGE_COMMIT_ROUTING_KEY: Final = "suse.obs.package.commit"
REQUEST_CREATE_ROUTING_KEY: Final = "suse.obs.request.create"
REQUEST_STATE_CHANGE_ROUTING_KEY: Final = "suse.obs.request.state_change"

IBS_ROUTING_KEYS: Final = (
    PACKAGE_COMMIT_ROUTING_KEY,
    REQUEST_CREATE_ROUTING_KEY,
    REQUEST_STATE_CHANGE_ROUTING_KEY,
)
"""The fixed exact bindings of the IBS family, in binding order; always
bound."""

PULL_REQUEST_OWNERS: Final = ("pool", "products")
"""The `src.suse.de` organizations whose pull request events are bound."""

PULL_REQUEST_ROUTING_KEYS: Final = tuple(
    key
    for owner in PULL_REQUEST_OWNERS
    for key in (
        f"suse.src.{owner}.pull_request.opened",
        f"suse.src.{owner}.pull_request.edited",
        f"suse.src.{owner}.pull_request.reopened",
        f"suse.src.{owner}.pull_request.closed",
        f"suse.src.{owner}.pull_request_sync",
    )
)
"""The fixed exact bindings of the pull request family, in binding order;
bound only when `SUSE_GIT_TOKEN` is non-empty."""

IBS_CONTENT_TYPE: Final = "application/octet-stream"
"""The AMQP content type of the IBS family, compared exactly."""

PULL_REQUEST_CONTENT_TYPE: Final = "application/json"
"""The AMQP content type of the pull request family, compared exactly."""


def bound_routing_keys(*, pull_request_events: bool) -> tuple[str, ...]:
    """The bindings of one connection, in binding order: the IBS family,
    followed by the pull request family when `pull_request_events`."""
    if pull_request_events:
        return IBS_ROUTING_KEYS + PULL_REQUEST_ROUTING_KEYS
    return IBS_ROUTING_KEYS


def routing_key_owner(routing_key: str) -> str:
    """The `src.suse.de` owner segment of a pull request routing key."""
    return routing_key.split(".")[2]


def _content_type(routing_key: str) -> str:
    if routing_key in PULL_REQUEST_ROUTING_KEYS:
        return PULL_REQUEST_CONTENT_TYPE
    return IBS_CONTENT_TYPE


class MalformedReason(StrEnum):
    """Bounded reason categories of a malformed delivery."""

    UNSUPPORTED_ROUTING_KEY = "unsupported_routing_key"
    UNSUPPORTED_CONTENT_TYPE = "unsupported_content_type"
    INVALID_UTF8 = "invalid_utf8"
    INVALID_JSON = "invalid_json"
    NON_OBJECT_ROOT = "non_object_root"
    INVALID_PROJECT = "invalid_project"
    INVALID_PACKAGE = "invalid_package"
    INVALID_NUMBER = "invalid_number"
    INVALID_REPOSITORY = "invalid_repository"
    INVALID_PULL_REQUEST = "invalid_pull_request"
    INVALID_BASE_BRANCH = "invalid_base_branch"


class MalformedDeliveryError(Exception):
    """A delivery that violates the message encoding or its event schema.

    Carries only the bounded `reason`; never the payload.
    """

    def __init__(self, reason: MalformedReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class EventObject:
    """The decoded root object of one delivery.

    `members` maps each member name to its last value; `duplicated` holds
    the root member names that occur more than once.
    """

    routing_key: str
    members: Mapping[str, Any]
    duplicated: frozenset[str]


class DeliveryOutcome(StrEnum):
    """The terminal application outcome of one delivery (Settlement Policy)."""

    MALFORMED = "malformed"
    IRRELEVANT = "irrelevant"
    PROCESSED = "processed"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    """One delivery's outcome, its bounded reason, and its log fields.

    `fields` holds only bounded values allowed in the delivery log events
    (a sanitized identity and counts). `error_category` is the heartbeat
    `last_error` category of a `failed` delivery, set by `handle_delivery()`
    for every `failed` result and `None` otherwise.
    """

    outcome: DeliveryOutcome
    reason_category: str | None = None
    fields: Mapping[str, str | int] = field(default_factory=dict)
    error_category: IBSConsumerErrorCategory | None = None


class JSONObject(dict[str, Any]):
    """A decoded JSON object that remembers its repeated member names.

    Every object of a decoded delivery, the root and each nested one, is a
    `JSONObject`; `duplicated` holds the names that occur more than once in
    that object, and the mapping holds the last value of each.
    """

    __slots__ = ("duplicated",)

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        super().__init__(pairs)
        counts = Counter(name for name, _ in pairs) if len(self) < len(pairs) else {}
        self.duplicated: frozenset[str] = frozenset(
            name for name, count in counts.items() if count > 1
        )


def _reject_constant(_: str) -> Any:
    """Reject the non-standard `NaN`, `Infinity`, and `-Infinity`."""
    raise ValueError("non-standard JSON constant")


def decode_delivery(
    routing_key: str | None,
    content_type: str | None,
    body: bytes,
    *,
    bound: Collection[str] = IBS_ROUTING_KEYS,
) -> EventObject:
    """Decode one delivery into its root JSON object.

    Category: pure validation. `bound` is the set of bindings that the
    current connection created. Raises `MalformedDeliveryError` for a
    routing key outside `bound`, a content type other than exactly that of
    the key's family, invalid UTF-8, anything but exactly one RFC 8259 JSON
    text (including a byte order mark, non-standard constants, trailing
    content, and values the parser cannot represent), or a non-object root.
    `MemoryError` propagates.
    """
    if routing_key is None or routing_key not in bound:
        raise MalformedDeliveryError(MalformedReason.UNSUPPORTED_ROUTING_KEY)
    if content_type != _content_type(routing_key):
        raise MalformedDeliveryError(MalformedReason.UNSUPPORTED_CONTENT_TYPE)
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise MalformedDeliveryError(MalformedReason.INVALID_UTF8) from None
    try:
        value = decode_json(
            text, object_pairs_hook=JSONObject, parse_constant=_reject_constant
        )
    except ValueError:
        # JSONDecodeError, a rejected constant, the integer digit limit, or
        # nesting beyond the parser's limit (External JSON Decoding).
        raise MalformedDeliveryError(MalformedReason.INVALID_JSON) from None
    if not isinstance(value, JSONObject):
        raise MalformedDeliveryError(MalformedReason.NON_OBJECT_ROOT)
    return EventObject(
        routing_key=routing_key, members=value, duplicated=value.duplicated
    )
