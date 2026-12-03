"""Unit tests for public identifier syntax (backend/app/core/identifiers.py).

Covers `docs/api-spec.md` (Ticket Identifier Resolution — pure grammar and
range parser; CVE Identifier Resolution; CNA Identifier Resolution; User
Identifier Resolution — the UUID form), `docs/features/tickets/tickets.md`
(SNTL-{n} Format), and `docs/features/tickets/cve-service.md` (Caller
Validation Responsibility). Database resolution and visibility are owned
by later service work and are not exercised here.
"""

from __future__ import annotations

import uuid

import pytest

from app.core.identifiers import (
    CNA_ORG_ID_PATTERN,
    CVE_ID_MAX_LENGTH,
    CVE_ID_PATTERN,
    TICKET_SEQUENCE_ID_MAX,
    USER_ID_PATTERN,
    format_ticket_id,
    is_valid_cve_id,
    parse_cna_org_id,
    parse_ticket_id,
    parse_user_id,
)
from tests.support.module_imports import APP_ROOT, imported_modules


@pytest.mark.unit
class TestCveIdConstants:
    def test_pattern_is_the_specified_anchored_regex(self) -> None:
        assert CVE_ID_PATTERN.pattern == r"^CVE-[0-9]{4}-[0-9]{4,}$"

    def test_max_length_is_twenty(self) -> None:
        assert CVE_ID_MAX_LENGTH == 20


@pytest.mark.unit
class TestIsValidCveId:
    @pytest.mark.parametrize(
        "value",
        [
            "CVE-2024-1234",
            "CVE-1999-0001",
            "CVE-2024-12345678901",  # exactly 20 characters
        ],
    )
    def test_canonical_ids_are_valid(self, value: str) -> None:
        assert len(value) <= CVE_ID_MAX_LENGTH
        assert is_valid_cve_id(value) is True

    def test_twenty_character_boundary_is_valid(self) -> None:
        value = "CVE-2024-" + "1" * 11

        assert len(value) == 20
        assert is_valid_cve_id(value) is True

    def test_twenty_one_characters_is_invalid(self) -> None:
        value = "CVE-2024-" + "1" * 12

        assert len(value) == 21
        assert CVE_ID_PATTERN.fullmatch(value) is not None  # length alone rejects
        assert is_valid_cve_id(value) is False

    @pytest.mark.parametrize(
        "value",
        [
            "CVE-2024-123",  # 3-digit sequence
            "cve-2024-1234",  # lowercase
            "Cve-2024-1234",
            " CVE-2024-1234",  # leading whitespace
            "CVE-2024-1234 ",  # trailing whitespace
            "CVE-2024-1234\n",  # trailing newline
            "\nCVE-2024-1234",
            "CVE-2024-\u0661\u0662\u0663\u0664",  # non-ASCII (Arabic-Indic) digits
            "CVE-\uff12\uff10\uff12\uff14-1234",  # fullwidth digits
            "CVE-24-1234",
            "CVE-2024_1234",
            "CVE-2024-",
            "",
            "CVE-2024-1234x",
            "GHSA-xxxx-yyyy-zzzz",
        ],
    )
    def test_non_canonical_strings_are_invalid(self, value: str) -> None:
        assert is_valid_cve_id(value) is False

    @pytest.mark.parametrize(
        "value",
        [None, 20241234, 2024.1234, b"CVE-2024-1234", ["CVE-2024-1234"], object()],
    )
    def test_non_strings_are_invalid_without_raising(self, value: object) -> None:
        assert is_valid_cve_id(value) is False


@pytest.mark.unit
class TestParseTicketId:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("SNTL-1", 1),
            ("SNTL-42", 42),
            ("SNTL-1337", 1337),
            ("SNTL-2147483647", 2_147_483_647),
        ],
    )
    def test_canonical_values_parse_to_sequence_id(
        self, value: str, expected: int
    ) -> None:
        assert parse_ticket_id(value) == expected

    @pytest.mark.parametrize(
        "value",
        [
            "SNTL-0",
            "SNTL-0042",
            "SNTL-01",
            "SNTL-2147483648",  # INTEGER overflow by one
            "SNTL-9999999999",  # ten digits, above the range
            "SNTL-99999999999",  # eleven digits
            "sntl-1",
            "Sntl-1",
            "SNTL-+1",
            "SNTL--1",
            "SNTL-1.0",
            " SNTL-1",
            "SNTL-1 ",
            "SNTL- 1",
            "SNTL-1\n",
            "SNTL-\u0661",  # non-ASCII digit
            "SNTL-\uff11",  # fullwidth digit
            "SNTL-",
            "SNTL",
            "1",
            "42",
            "",
            "0190c7a4-5b1e-7c3d-8e9f-0a1b2c3d4e5f",  # UUID
            "SNTL-0190c7a4-5b1e-7c3d-8e9f-0a1b2c3d4e5f",
        ],
    )
    def test_malformed_values_return_none(self, value: str) -> None:
        assert parse_ticket_id(value) is None

    def test_very_long_digit_string_returns_none_without_raising(self) -> None:
        # Longer than Python's default int() digit limit (4300): rejected by
        # the length pre-check before any integer conversion.
        assert parse_ticket_id("SNTL-" + "9" * 5000) is None

    def test_max_bound_is_positive_postgres_integer(self) -> None:
        assert TICKET_SEQUENCE_ID_MAX == 2**31 - 1


@pytest.mark.unit
class TestFormatTicketId:
    @pytest.mark.parametrize(
        ("sequence_id", "expected"),
        [
            (1, "SNTL-1"),
            (42, "SNTL-42"),
            (1337, "SNTL-1337"),
            (2_147_483_647, "SNTL-2147483647"),
        ],
    )
    def test_formats_without_padding(self, sequence_id: int, expected: str) -> None:
        assert format_ticket_id(sequence_id) == expected

    @pytest.mark.parametrize("sequence_id", [1, 9, 10, 42, 100000, 2_147_483_647])
    def test_round_trips_through_parser(self, sequence_id: int) -> None:
        assert parse_ticket_id(format_ticket_id(sequence_id)) == sequence_id

    @pytest.mark.parametrize("sequence_id", [0, -1, 2_147_483_648])
    def test_out_of_range_raises_value_error(self, sequence_id: int) -> None:
        with pytest.raises(ValueError, match="sequence_id"):
            format_ticket_id(sequence_id)


@pytest.mark.unit
class TestParseCnaOrgId:
    """`docs/api-spec.md` (CNA Identifier Resolution): only the hyphenated
    8-4-4-4-12 form, digits in either case, compared by value."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (
                "00000000-0000-4000-8000-0000000000a1",
                uuid.UUID("00000000-0000-4000-8000-0000000000a1"),
            ),
            (
                "ABCDEF01-2345-6789-ABCD-EF0123456789",
                uuid.UUID("abcdef01-2345-6789-abcd-ef0123456789"),
            ),
            ("00000000-0000-0000-0000-000000000000", uuid.UUID(int=0)),
        ],
        ids=["lowercase", "uppercase", "any-version"],
    )
    def test_hyphenated_uuid_parses_by_value(
        self, value: str, expected: uuid.UUID
    ) -> None:
        assert parse_cna_org_id(value) == expected

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "not-a-uuid",
            "00000000000040008000000000000000a1",
            "000000000000400080000000000000a1",
            "{00000000-0000-4000-8000-0000000000a1}",
            "urn:uuid:00000000-0000-4000-8000-0000000000a1",
            " 00000000-0000-4000-8000-0000000000a1",
            "00000000-0000-4000-8000-0000000000a1\n",
            "00000000-0000-4000-8000-0000000000a1x",
            "0000000g-0000-4000-8000-0000000000a1",
            "00000000-0000-4000-8000-0000000000a",
            "\uff100000000-0000-4000-8000-0000000000a1",
            "00000000-0000-4000-8000-0000000000a1\x00",
        ],
        ids=[
            "empty",
            "text",
            "unhyphenated-long",
            "unhyphenated",
            "braced",
            "urn",
            "leading-space",
            "trailing-newline",
            "trailing-character",
            "non-hex",
            "short",
            "fullwidth-digit",
            "nul",
        ],
    )
    def test_other_forms_are_malformed(self, value: str) -> None:
        assert parse_cna_org_id(value) is None

    @pytest.mark.parametrize("value", [None, 7, b"x", uuid.UUID(int=1)])
    def test_non_strings_are_malformed_without_raising(self, value: object) -> None:
        assert parse_cna_org_id(value) is None

    def test_pattern_is_the_anchored_hyphenated_form(self) -> None:
        assert CNA_ORG_ID_PATTERN.pattern == (
            "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
            "[0-9A-Fa-f]{12}$"
        )


@pytest.mark.unit
class TestParseUserId:
    """`docs/api-spec.md` (User Identifier Resolution): only the hyphenated
    8-4-4-4-12 form, digits in either case, is read as a user UUID; every
    other value, including the other forms `uuid.UUID` accepts, is a
    username."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (
                "deadbeef-0000-4000-8000-000000000000",
                uuid.UUID("deadbeef-0000-4000-8000-000000000000"),
            ),
            (
                "DEADBEEF-0000-4000-8000-00000000000A",
                uuid.UUID("deadbeef-0000-4000-8000-00000000000a"),
            ),
            ("00000000-0000-0000-0000-000000000000", uuid.UUID(int=0)),
        ],
        ids=["lowercase", "uppercase", "any-version"],
    )
    def test_hyphenated_uuid_parses_by_value(
        self, value: str, expected: uuid.UUID
    ) -> None:
        assert parse_user_id(value) == expected

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "jdoe",
            "deadbeef00004000800000000000000a",
            "d-e-a-d-beef00004000800000000000000a",
            "deadbeef_0000_4000_8000_00000000",
            "{deadbeef-0000-4000-8000-000000000000}",
            "urn:uuid:deadbeef-0000-4000-8000-000000000000",
            " deadbeef-0000-4000-8000-000000000000",
            "deadbeef-0000-4000-8000-000000000000\n",
            "deadbeef-0000-4000-8000-00000000000",
            "deadbeef-0000-4000-8000-0000000000000",
            "deadbeeg-0000-4000-8000-000000000000",
            "\uff10eadbeef-0000-4000-8000-000000000000",
        ],
        ids=[
            "empty",
            "username",
            "unhyphenated",
            "misplaced-hyphens",
            "underscores",
            "braced",
            "urn",
            "leading-space",
            "trailing-newline",
            "one-digit-short",
            "one-digit-long",
            "non-hex",
            "fullwidth-digit",
        ],
    )
    def test_other_values_are_not_uuids(self, value: str) -> None:
        assert parse_user_id(value) is None

    def test_pattern_is_the_anchored_hyphenated_form(self) -> None:
        assert USER_ID_PATTERN.pattern == (
            "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
            "[0-9A-Fa-f]{12}$"
        )


@pytest.mark.unit
class TestIdentifiersModuleBoundary:
    def test_imports_no_application_module(self) -> None:
        modules = imported_modules(APP_ROOT / "core" / "identifiers.py", "app.core")

        assert {m for m in modules if m == "app" or m.startswith("app.")} == set()
