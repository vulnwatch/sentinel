"""The Username Format rule (`docs/conventions.md`, Username Format).

Pure Core-layer module with no application imports. `user_service` (the
validation point every caller crosses), the admin request schemas, and the
`manage-user` CLI each apply the rule at their own boundary with their own
error outcome; this module is the single source of the pattern and the
reserved names they check.
"""

from __future__ import annotations

import re
from typing import Final

from app.core.identifiers import USER_ID_PATTERN

USERNAME_PATTERN: Final = re.compile(r"^[a-z][a-z0-9._-]{0,63}$")
"""1-64 characters, starting with a letter, from `[a-z0-9._-]`; matched with
`fullmatch()` against the normalized (trimmed, lowercased) value."""

RESERVED_USERNAMES: Final = frozenset({"me", "none", "system"})
"""Literal normalized usernames never assigned to a user (`docs/api-spec.md`,
User Identifier Resolution):

- `me`: `GET /api/v1/users/me` takes precedence over `GET
  /api/v1/users/{user}`; every literal path segment at a `{user}` position
  belongs here;
- `none` and `system`: the `assignee` filter of List Tickets and the `actor`
  filter of the audit logs read them as keywords before resolution
  (`ticket_service.ASSIGNEE_NONE`, `BaseAuditLog.ACTOR_SYSTEM`); every literal
  keyword of a user filter belongs here.

`is_reserved_username()` adds the values that resolution reads as a UUID."""


def is_reserved_username(normalized: str) -> bool:
    """Whether a normalized (trimmed, lowercased) username is reserved.

    True for a literal in `RESERVED_USERNAMES` and for every value that User
    Identifier Resolution reads as a UUID (`USER_ID_PATTERN`), which it looks
    up by `User.id` instead of by username. User creation and renaming reject
    a reserved value; lookups do not, since a reserved value matches no
    username. Pure and infallible.
    """
    return (
        normalized in RESERVED_USERNAMES
        or USER_ID_PATTERN.fullmatch(normalized) is not None
    )
