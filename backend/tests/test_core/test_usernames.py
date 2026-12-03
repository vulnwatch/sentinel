"""Unit tests for the Username Format reservation
(backend/app/core/usernames.py).

`docs/conventions.md` (Username Format) reserves `me`, the user filter
keywords `none` and `system`, and every value that `docs/api-spec.md` (User
Identifier Resolution) reads as a UUID. The
function receives the normalized (trimmed, lowercased) value; the writers
that normalize first are covered in the service, schema, API, and CLI
suites.
"""

from __future__ import annotations

import pytest

from app.core.usernames import USERNAME_PATTERN, is_reserved_username


@pytest.mark.unit
class TestIsReservedUsername:
    @pytest.mark.parametrize(
        "value",
        [
            "me",
            "none",
            "system",
            "deadbeef-0000-4000-8000-000000000000",
            "abcdef01-2345-6789-abcd-ef0123456789",
        ],
        ids=[
            "me",
            "assignee-keyword",
            "actor-keyword",
            "hyphenated-uuid",
            "hyphenated-uuid-any-version",
        ],
    )
    def test_reserved_values(self, value: str) -> None:
        assert USERNAME_PATTERN.fullmatch(value) is not None
        assert is_reserved_username(value) is True

    @pytest.mark.parametrize(
        "value",
        [
            "jdoe",
            "meta",
            "me2",
            "deadbeef00004000800000000000000a",
            "d-e-a-d-beef00004000800000000000000a",
            "deadbeef_0000_4000_8000_00000000",
            "deadbeef-0000-4000-8000-00000000000",
            "deadbeef-0000-4000-8000-0000000000000",
            "deadbeef-0000-4000-8000-00000000000g",
            "deadbeef-0000-4000-8000-000000000000.x",
            "systems",
            "system-bot",
            "none1",
            "nonexistent",
        ],
        ids=[
            "plain",
            "me-prefix",
            "me-suffix",
            "unhyphenated-uuid",
            "misplaced-hyphens",
            "underscores",
            "one-digit-short",
            "one-digit-long",
            "non-hex",
            "uuid-prefix",
            "actor-keyword-suffix",
            "actor-keyword-prefix",
            "assignee-keyword-suffix",
            "assignee-keyword-prefix",
        ],
    )
    def test_format_valid_unreserved_values(self, value: str) -> None:
        """Valid usernames close to a reserved value stay assignable,
        including the forms that `uuid.UUID` also parses."""
        assert USERNAME_PATTERN.fullmatch(value) is not None
        assert is_reserved_username(value) is False
