"""Response schemas shared across multiple feature areas.

See `docs/api-spec.md` (Response Format, User References in Responses)
for the authoritative contracts these schemas implement.
"""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

type SeverityValue = Literal["critical", "high", "medium", "low", "none"]
"""Lowercase wire values of the unified five-label `Severity` scale.

A nullable severity field serializes JSON `null` when unresolved; the
`"none"` label (score exactly 0.0) is a distinct value
(`docs/features/tickets/tickets.md`, Response Schemas).
"""

type TicketStatusValue = Literal[
    "new", "analysis", "analyzed", "resolved", "ignored", "duplicated"
]
"""Lowercase wire values of `TicketStatus`, shared by every schema that
exposes a Ticket status (`docs/features/tickets/tickets.md`, Response
Schemas: enum serialization).
"""

type RoleValue = Literal["admin", "vulnerability_analyst", "restricted_analyst"]
"""Wire values of `Role` (`app.core.permissions.role_to_wire`), shared by
every schema that accepts or returns a role value
(`docs/features/identity/rbac.md`, Role Wire Format).
"""


AVATAR_URL_DESCRIPTION = (
    "URL of the user's picture, a URI reference that a client resolves "
    "against the URL of the response and may load as an image, or `null` "
    "when Sentinel has none, as for every inactive user and bot account. A "
    "client treats a picture that fails to load like `null`."
)
"""The description of `avatar_url` in every user representation
(`docs/features/identity/user-avatars.md`, Avatar URL)."""


def reject_whitespace_only(value: str | None) -> str | None:
    """Reject a request text that is whitespace-only, as Python
    `str.strip()` removes it; the value is returned unchanged, never
    trimmed, and `None` passes. An omitted member keeps its default, which
    the field validator does not see. Shared by the request members
    whose contract forbids whitespace-only text, such as the title and
    description of a Ticket reference and of a Ticket. The message never
    contains the submitted value."""
    if value is not None and not value.strip():
        raise ValueError("Value must not be whitespace-only.")
    return value


class PaginationMeta(BaseModel):
    """The `meta` object of a paginated list response.

    See `docs/api-spec.md` (Response Format, Pagination).
    """

    total: int
    page: int
    per_page: int


class UserReference(BaseModel):
    """The standard User Reference Object embedded in response payloads
    that reference a user (e.g. `owner`, `revoked_by`).

    See `docs/api-spec.md` (User References in Responses): populated
    from the *current* `User` row via a JOIN — never a historical
    snapshot of the user's profile data at the time of the referenced
    event or action. `bot` is the user's bot marker
    (`docs/features/identity/user-management.md`, Bot Accounts), and
    `avatar_url` the URL of the user's picture, returned exactly as stored
    (`docs/features/identity/user-avatars.md`, Avatar URL).
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    full_name: str | None
    active: bool
    bot: bool
    avatar_url: str | None = Field(description=AVATAR_URL_DESCRIPTION)
