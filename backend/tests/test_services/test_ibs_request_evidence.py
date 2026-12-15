"""Tests for the pure records and field contracts of
`app.services.ibs_request_evidence`.

Contract under test: docs/features/integrations/ibs-integration.md (Service
Layer > IBSClient: `RequestEvidenceResult[T]` holds one complete value or
one bounded incomplete reason, never both; Request Point Detail and Package
Source History: revision and checksum forms). The parsers are tested
through `IBSClient` in `test_ibs_client_request_*.py` and
`test_ibs_client_source_history.py`.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.services.ibs_request_evidence import (
    REDACTED_PROJECT,
    IncompleteEvidenceError,
    ProjectMetaHandler,
    ReleaseCollectionHandler,
    RequestEvidenceResult,
    RequestIdSearchResult,
    SearchHandler,
    is_valid_request_revision,
    positive_int,
    stored_project,
)

pytestmark = pytest.mark.unit


class TestRequestEvidenceResult:
    def test_complete_result(self) -> None:
        value = RequestIdSearchResult((), 0)
        result = RequestEvidenceResult(value=value)
        assert result.value is value
        assert result.incomplete_reason is None

    def test_incomplete_result(self) -> None:
        result: RequestEvidenceResult[RequestIdSearchResult] = RequestEvidenceResult(
            incomplete_reason="not_found"
        )
        assert result.value is None
        assert result.incomplete_reason == "not_found"

    @pytest.mark.parametrize(
        "arguments",
        [{}, {"value": RequestIdSearchResult((), 0), "incomplete_reason": "rejected"}],
        ids=["neither", "both"],
    )
    def test_exactly_one_of_value_and_reason(self, arguments: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="exactly one"):
            RequestEvidenceResult(**arguments)


class TestFieldContracts:
    @pytest.mark.parametrize(
        ("value", "valid"),
        [
            ("1", True),
            ("86", True),
            ("0123456789abcdef0123456789abcdef", True),
            ("0", False),
            ("01", False),
            ("-1", False),
            ("+1", False),
            ("1.0", False),
            (" 1", False),
            ("1\n", False),
            ("\u0661", False),
            ("0123456789ABCDEF0123456789ABCDEF", False),
            ("0123456789abcdef0123456789abcde", False),
            ("", False),
            (1, False),
            (None, False),
        ],
    )
    def test_request_revision(self, value: object, valid: bool) -> None:
        assert is_valid_request_revision(value) is valid

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("1", 1),
            ("2147483648", 2147483648),
            (None, None),
            ("0", None),
            ("x", None),
            ("9" * 5000, None),
        ],
        ids=["one", "beyond_integer_column", "absent", "zero", "text", "too_long"],
    )
    def test_positive_int_never_raises(
        self, value: str | None, expected: int | None
    ) -> None:
        assert positive_int(value) == expected


class TestHandlers:
    def test_search_result_without_a_parsed_collection_is_incomplete(self) -> None:
        """`result()` is taken only after a complete parse, which always
        reads the root; without one it still never yields a value."""
        with pytest.raises(IncompleteEvidenceError) as raised:
            SearchHandler().result()
        assert raised.value.reason == "invalid_document"

    @pytest.mark.parametrize(
        "handler",
        [ReleaseCollectionHandler(), ProjectMetaHandler("SUSE:A")],
        ids=["release_collection", "project_meta"],
    )
    def test_result_without_a_parsed_root_is_incomplete(self, handler: Any) -> None:
        """`result()` is taken only after a complete parse, which always
        reads the root; without one it still never yields a value."""
        with pytest.raises(IncompleteEvidenceError) as raised:
            handler.result()
        assert raised.value.reason == "invalid_document"


class TestStoredProject:
    @pytest.mark.parametrize(
        ("value", "stored"),
        [
            ("SUSE:SLE-15-SP6:Update", "SUSE:SLE-15-SP6:Update"),
            ("SUSE:", "SUSE:"),
            ("home:fictional", REDACTED_PROJECT),
            ("openSUSE:Factory", REDACTED_PROJECT),
            ("suse:lower", REDACTED_PROJECT),
            ("SUSE", REDACTED_PROJECT),
        ],
    )
    def test_only_the_suse_namespace_is_kept(self, value: str, stored: str) -> None:
        assert stored_project(value) == stored
