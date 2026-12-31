"""Tests for the package header validation
(backend/app/services/packages/rpm_header.py).

Contract under test: docs/features/integrations/product-repository-downloads.md
(Package Header: Response, the body length; Structure 1-3 and its tag
table, each violation with its failure category: a body length other than
the header range end is `size`, a missing or different SHA-256 digest
`checksum`, every other violation `rpm_header`; tags that the table does
not name are not interpreted; a complete examination yields the changelog
entries, decoded as UTF-8 with replacement characters; Testing
Requirements, the package header items). Hostile shapes are synthetic
(`tests/support/rpm_headers.py`); the two sanitized live headers of
2026-12-31 (`tests/fixtures/ibs_download/package_headers.json`) parse.
No network, database, or Redis is used.
"""

from __future__ import annotations

import json
from typing import Any, Final

import pytest

from app.services.packages.ibs_repodata import RepositoryDataError
from app.services.packages.rpm_header import (
    LEAD_MAJOR_VERSIONS,
    MIN_HEADER_START,
    parse_package_header,
)
from tests.support.ibs_download import FIXTURE_DIR
from tests.support.rpm_headers import (
    BIN,
    HEADER_MAGIC,
    INT32,
    RPMTAG_CHANGELOGTEXT,
    RPMTAG_NAME,
    RPMTAG_SOURCERPM,
    SIGTAG_SHA1,
    SIGTAG_SHA256,
    STRING,
    STRING_ARRAY,
    BuiltHeader,
    Tag,
    header,
    lead,
    main_tags,
    package_header,
    sha256_digest,
    string,
    string_array,
)

pytestmark = pytest.mark.unit

_SOURCE_RPM: Final = "example-1.0-160000.1.1.src.rpm"
_ENTRIES: Final = (
    "- Fix CVE-2099-00000001 (bsc#1).",
    "- Update to 1.0:\n  * CVE-2099-00000002",
)


def _parse(built: BuiltHeader, **overrides: Any) -> tuple[str, ...]:
    arguments: dict[str, Any] = {
        "start": built.start,
        "end": built.end,
        "source_rpm": _SOURCE_RPM,
        **overrides,
    }
    return parse_package_header(built.data, **arguments)


def _category(built: BuiltHeader, **overrides: Any) -> str:
    with pytest.raises(RepositoryDataError) as caught:
        _parse(built, **overrides)
    return caught.value.category


def _with_main(*tags: Tag, **kwargs: Any) -> BuiltHeader:
    """A header whose main header holds exactly `tags` (with its digest)."""
    return package_header(main=tags, **kwargs)


def _sourcerpm() -> Tag:
    return string(RPMTAG_SOURCERPM, _SOURCE_RPM)


def _signature_end() -> int:
    """The unaligned end of the default signature header of
    `package_header(_SOURCE_RPM, _ENTRIES)`: a SHA-1 placeholder and the
    SHA-256 digest, both strings."""
    digest = sha256_digest(header(main_tags(_SOURCE_RPM, _ENTRIES)))
    signature = [string(SIGTAG_SHA1, "0" * 40), string(SIGTAG_SHA256, digest)]
    return 96 + len(header(signature))


# --- Valid headers ---------------------------------------------------------------


class TestValidHeader:
    def test_changelog_entries_are_returned_in_order(self) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES)

        assert _parse(built) == _ENTRIES

    @pytest.mark.parametrize("major", sorted(LEAD_MAJOR_VERSIONS))
    def test_lead_major_versions_3_and_4(self, major: int) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES, lead_bytes=lead(major=major))

        assert _parse(built) == _ENTRIES

    def test_main_header_at_a_later_aligned_start(self) -> None:
        """The live start of 4,504 bytes: the signature store ends there."""
        built = package_header(_SOURCE_RPM, _ENTRIES, start=4504)

        assert built.start == 4504
        assert _parse(built) == _ENTRIES

    def test_signature_padding_is_not_interpreted(self) -> None:
        """The signature ends before an 8-aligned start; the zero padding
        to the start is skipped."""
        built = package_header(_SOURCE_RPM, _ENTRIES)
        signature_end = _signature_end()

        assert signature_end % 8 != 0
        assert built.start == signature_end + (-signature_end % 8)
        assert _parse(built) == _ENTRIES

    def test_header_without_changelogtext_has_no_entry(self) -> None:
        """A complete examination: the changelog names nothing."""
        built = package_header(_SOURCE_RPM, None)

        assert _parse(built) == ()

    def test_entry_that_is_not_utf8_is_decoded_with_replacement(self) -> None:
        built = package_header(
            _SOURCE_RPM, [b"- Fix CVE-2099-00000001 by J\xf6rg Example.", "- Plain."]
        )

        assert _parse(built) == (
            "- Fix CVE-2099-00000001 by J\ufffdrg Example.",
            "- Plain.",
        )

    def test_empty_string_entry_is_kept(self) -> None:
        built = package_header(_SOURCE_RPM, ["", "- Entry."])

        assert _parse(built) == ("", "- Entry.")

    def test_non_consumed_tags_of_any_shape_are_not_interpreted(self) -> None:
        """Tags that the table does not name, with unknown types, counts of
        zero, and offsets beyond the store, change nothing; neither does a
        consumed tag number in the other header."""
        odd = [
            Tag(tag=1000, type=99, data=b"", count=0, offset=10**6),
            Tag(tag=1001, type=BIN, data=b"\x01\x02\x03", count=3),
            Tag(tag=9999, type=STRING, data=b"unterminated", count=7),
            # SOURCERPM and CHANGELOGTEXT are main tags; in the signature
            # header they are not consumed.
            Tag(tag=RPMTAG_SOURCERPM, type=INT32, data=b"", count=0, offset=10**6),
        ]
        main = [
            *odd[:3],
            # The SHA-256 digest is a signature tag; in the main header it
            # is not consumed.
            Tag(tag=SIGTAG_SHA256, type=BIN, data=b"", count=0, offset=10**6),
            *main_tags(_SOURCE_RPM, _ENTRIES),
        ]
        main_bytes = header(main)
        built = package_header(
            main_bytes=main_bytes,
            signature=[
                odd[0],
                odd[3],
                string(SIGTAG_SHA256, sha256_digest(main_bytes)),
                odd[2],
            ],
        )

        assert _parse(built) == _ENTRIES

    def test_index_order_and_offsets_are_free(self) -> None:
        """Consumed tags are found by tag number, wherever their data lies
        in the store."""
        changelog = string_array(RPMTAG_CHANGELOGTEXT, _ENTRIES)
        built = _with_main(changelog, string(RPMTAG_NAME, "example"), _sourcerpm())

        assert _parse(built) == _ENTRIES

    def test_nosrc_source_rpm(self) -> None:
        name = "example-1.0-160000.1.1.nosrc.rpm"
        built = package_header(name, _ENTRIES)

        assert _parse(built, source_rpm=name) == _ENTRIES

    def test_minimum_header_start_constant(self) -> None:
        """The lead and one header introduction (Primary Document)."""
        assert MIN_HEADER_START == 112


# --- Body length (`size`) ----------------------------------------------------------


class TestBodyLength:
    @pytest.mark.parametrize("delta", [-1, 1])
    def test_body_length_other_than_the_range_end_is_size(self, delta: int) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES)

        assert _category(built, end=built.end + delta) == "size"

    def test_empty_body_is_size(self) -> None:
        assert _category(BuiltHeader(b"", 112, 1000)) == "size"


# --- Lead and header structure (`rpm_header`) -----------------------------------------


class TestStructure:
    @pytest.mark.parametrize(
        "magic", [b"\xed\xab\xee\xdc", b"\x00\x00\x00\x00", HEADER_MAGIC]
    )
    def test_wrong_lead_magic(self, magic: bytes) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES, lead_bytes=lead(magic=magic))

        assert _category(built) == "rpm_header"

    @pytest.mark.parametrize("major", [0, 1, 2, 5, 255])
    def test_other_major_version(self, major: int) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES, lead_bytes=lead(major=major))

        assert _category(built) == "rpm_header"

    @pytest.mark.parametrize("length", [4, 95, 96, 100, 111])
    def test_body_shorter_than_lead_and_introduction(self, length: int) -> None:
        data = package_header(_SOURCE_RPM, _ENTRIES).data[:length]

        assert _category(BuiltHeader(data, 112, length)) == "rpm_header"

    def test_wrong_signature_header_magic(self) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES)
        data = built.data[:96] + b"\x8e\xad\xe8\x02" + built.data[100:]

        assert _category(BuiltHeader(data, built.start, built.end)) == "rpm_header"

    def test_wrong_main_header_magic(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES), magic=b"\x8e\xad\xe8\x03")
        built = package_header(main_bytes=main_bytes)

        assert _category(built) == "rpm_header"

    def test_signature_header_beyond_the_received_bytes(self) -> None:
        signature = [string(SIGTAG_SHA256, "0" * 64)]
        oversized = header(signature, store_size=10**6)
        built = package_header(_SOURCE_RPM, _ENTRIES)
        data = built.data[:96] + oversized + built.data[96 + len(oversized) :]

        assert _category(BuiltHeader(data, built.start, len(data))) == "rpm_header"

    def test_signature_index_beyond_the_received_bytes(self) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES)
        # Declare 2**28 index entries in the signature introduction.
        data = built.data[:104] + (2**28).to_bytes(4, "big") + built.data[108:]

        assert _category(BuiltHeader(data, built.start, built.end)) == "rpm_header"

    def test_main_header_beyond_the_received_bytes(self) -> None:
        tags = main_tags(_SOURCE_RPM, _ENTRIES)
        built = package_header(main_bytes=header(tags, store_size=10**5))

        assert _category(built) == "rpm_header"

    def test_main_header_introduction_beyond_the_received_bytes(self) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES)
        data = built.data[: built.start + 8]

        assert _category(BuiltHeader(data, built.start, len(data))) == "rpm_header"

    @pytest.mark.parametrize("shift", [-8, 8, -1, 1])
    def test_main_header_start_other_than_the_aligned_signature_end(
        self, shift: int
    ) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES)

        assert _category(built, start=built.start + shift) == "rpm_header"

    def test_start_at_the_unaligned_signature_end(self) -> None:
        """The main header begins at the end rounded up to a multiple of
        8, never at the unaligned end itself."""
        built = package_header(_SOURCE_RPM, _ENTRIES)
        unaligned = _signature_end()

        assert unaligned % 8 != 0
        assert _category(built, start=unaligned) == "rpm_header"

    def test_main_header_end_before_the_range_end(self) -> None:
        """Trailing bytes after the main data store: its end differs from
        the header range end."""
        built = package_header(_SOURCE_RPM, _ENTRIES)
        data = built.data + b"\x00" * 8

        assert _category(BuiltHeader(data, built.start, len(data))) == "rpm_header"

    def test_main_header_store_declared_shorter_than_the_range(self) -> None:
        tags = main_tags(_SOURCE_RPM, _ENTRIES)
        full = header(tags)
        declared = header(tags, store_size=len(full) - 16 - 16 * len(tags) - 4)
        built = package_header(main_bytes=declared)

        assert _category(built) == "rpm_header"


# --- Consumed tags (`rpm_header`) ---------------------------------------------


class TestConsumedTags:
    @pytest.mark.parametrize(
        "tag",
        [
            pytest.param(
                Tag(RPMTAG_SOURCERPM, STRING, _SOURCE_RPM.encode() + b"\x00", 1, 10**4),
                id="sourcerpm",
            ),
            pytest.param(
                Tag(RPMTAG_CHANGELOGTEXT, STRING_ARRAY, b"- Entry.\x00", 1, 10**4),
                id="changelogtext",
            ),
        ],
    )
    def test_main_tag_offset_out_of_range(self, tag: Tag) -> None:
        others = [t for t in main_tags(_SOURCE_RPM, _ENTRIES) if t.tag != tag.tag]

        assert _category(_with_main(*others, tag)) == "rpm_header"

    def test_offset_equal_to_the_store_size_is_out_of_range(self) -> None:
        tags = [string(RPMTAG_NAME, "example"), _sourcerpm()]
        store = sum(len(t.data) for t in tags)
        moved = Tag(RPMTAG_SOURCERPM, STRING, tags[1].data, 1, store)

        assert _category(_with_main(tags[0], moved)) == "rpm_header"

    def test_digest_offset_out_of_range(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        digest = sha256_digest(main_bytes).encode() + b"\x00"
        built = package_header(
            main_bytes=main_bytes,
            signature=[Tag(SIGTAG_SHA256, STRING, digest, 1, 10**4)],
        )

        assert _category(built) == "rpm_header"

    def test_unterminated_sourcerpm(self) -> None:
        """The last string of the store has no zero byte inside it."""
        unterminated = Tag(RPMTAG_SOURCERPM, STRING, _SOURCE_RPM.encode(), 1)

        assert _category(_with_main(string(RPMTAG_NAME, "x"), unterminated)) == (
            "rpm_header"
        )

    def test_unterminated_changelog_entry(self) -> None:
        unterminated = Tag(
            RPMTAG_CHANGELOGTEXT, STRING_ARRAY, b"- First.\x00- Second.", 2
        )

        assert _category(_with_main(_sourcerpm(), unterminated)) == "rpm_header"

    def test_string_array_count_beyond_its_strings(self) -> None:
        overcounted = string_array(RPMTAG_CHANGELOGTEXT, _ENTRIES, count=3)

        assert _category(_with_main(_sourcerpm(), overcounted)) == "rpm_header"

    def test_unterminated_digest_is_a_structure_failure(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        unterminated = Tag(SIGTAG_SHA256, STRING, sha256_digest(main_bytes).encode(), 1)
        built = package_header(main_bytes=main_bytes, signature=[unterminated])

        assert _category(built) == "rpm_header"

    def test_terminator_of_a_string_beyond_the_store(self) -> None:
        """The zero byte must lie within the data store: a string running
        into the padding after the signature store is unterminated."""
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        digest = sha256_digest(main_bytes).encode()
        signature = [
            string(SIGTAG_SHA1, "0" * 40),
            Tag(SIGTAG_SHA256, STRING, digest, 1),
        ]
        built = package_header(main_bytes=main_bytes, signature=signature)
        # The signature store ends unaligned, so zero padding follows it.
        assert (96 + len(header(signature))) % 8 != 0
        assert built.data[96 + len(header(signature))] == 0

        assert _category(built) == "rpm_header"

    @pytest.mark.parametrize(
        "duplicate",
        [
            pytest.param(_sourcerpm, id="sourcerpm"),
            pytest.param(
                lambda: string_array(RPMTAG_CHANGELOGTEXT, ["- Again."]),
                id="changelogtext",
            ),
        ],
    )
    def test_duplicate_main_tag(self, duplicate: Any) -> None:
        tags = [*main_tags(_SOURCE_RPM, _ENTRIES), duplicate()]

        assert _category(_with_main(*tags)) == "rpm_header"

    def test_duplicate_digest(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        digest = string(SIGTAG_SHA256, sha256_digest(main_bytes))
        built = package_header(main_bytes=main_bytes, signature=[digest, digest])

        assert _category(built) == "rpm_header"

    @pytest.mark.parametrize(
        "tag",
        [
            pytest.param(
                string(RPMTAG_SOURCERPM, _SOURCE_RPM, type=STRING_ARRAY),
                id="sourcerpm-string-array",
            ),
            pytest.param(
                string(RPMTAG_SOURCERPM, _SOURCE_RPM, type=BIN), id="sourcerpm-bin"
            ),
            pytest.param(
                string(RPMTAG_SOURCERPM, _SOURCE_RPM, count=2), id="sourcerpm-count-2"
            ),
            pytest.param(
                string(RPMTAG_SOURCERPM, _SOURCE_RPM, count=0), id="sourcerpm-count-0"
            ),
            pytest.param(
                string_array(RPMTAG_CHANGELOGTEXT, _ENTRIES, type=STRING),
                id="changelogtext-string",
            ),
            pytest.param(
                string_array(RPMTAG_CHANGELOGTEXT, _ENTRIES, type=9),
                id="changelogtext-i18nstring",
            ),
            pytest.param(
                string_array(RPMTAG_CHANGELOGTEXT, _ENTRIES, count=0),
                id="changelogtext-count-0",
            ),
        ],
    )
    def test_main_tag_of_another_type_or_count(self, tag: Tag) -> None:
        others = [t for t in main_tags(_SOURCE_RPM, _ENTRIES) if t.tag != tag.tag]

        assert _category(_with_main(*others, tag)) == "rpm_header"

    @pytest.mark.parametrize(
        ("kind", "count"),
        [pytest.param(BIN, 1, id="bin"), pytest.param(STRING, 2, id="count-2")],
    )
    def test_digest_of_another_type_or_count(self, kind: int, count: int) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        digest = string(
            SIGTAG_SHA256, sha256_digest(main_bytes), type=kind, count=count
        )
        built = package_header(main_bytes=main_bytes, signature=[digest])

        assert _category(built) == "rpm_header"

    def test_missing_sourcerpm(self) -> None:
        built = _with_main(
            string(RPMTAG_NAME, "example"),
            string_array(RPMTAG_CHANGELOGTEXT, _ENTRIES),
        )

        assert _category(built) == "rpm_header"

    @pytest.mark.parametrize(
        "value",
        [
            "example-1.0-160000.1.2.src.rpm",
            "Example-1.0-160000.1.1.src.rpm",
            "example-1.0-160000.1.1.nosrc.rpm",
            "example-1.0-160000.1.1.src.rpm ",
            "",
        ],
    )
    def test_different_sourcerpm(self, value: str) -> None:
        built = package_header(value, _ENTRIES)

        assert _category(built) == "rpm_header"


# --- SHA-256 digest (`checksum`) ----------------------------------------------


class TestDigest:
    def test_missing_digest_is_checksum(self) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES, digest=None)

        assert _category(built) == "checksum"

    def test_digest_of_other_bytes_is_checksum(self) -> None:
        built = package_header(_SOURCE_RPM, _ENTRIES, digest=sha256_digest(b"other"))

        assert _category(built) == "checksum"

    def test_main_header_changed_after_signing_is_checksum(self) -> None:
        """A changed byte in the main data store, within a non-consumed
        tag, is detected only by the digest."""
        built = package_header(_SOURCE_RPM, _ENTRIES)
        index = built.data.index(b"example\x00", built.start)
        data = built.data[:index] + b"Example\x00" + built.data[index + 8 :]

        assert _category(BuiltHeader(data, built.start, built.end)) == "checksum"

    def test_uppercase_digest_is_checksum(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        built = package_header(
            main_bytes=main_bytes, digest=sha256_digest(main_bytes).upper()
        )

        assert _category(built) == "checksum"

    @pytest.mark.parametrize("length", [63, 65, 0, 40, 128])
    def test_digest_of_another_length_is_checksum(self, length: int) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        value = (sha256_digest(main_bytes) * 2)[:length]
        built = package_header(main_bytes=main_bytes, digest=value)

        assert _category(built) == "checksum"

    def test_non_hexadecimal_digest_is_checksum(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        value = "g" + sha256_digest(main_bytes)[1:]
        built = package_header(main_bytes=main_bytes, digest=value)

        assert _category(built) == "checksum"

    def test_digest_covers_the_whole_main_header_not_the_store_only(self) -> None:
        main_bytes = header(main_tags(_SOURCE_RPM, _ENTRIES))
        store_only = main_bytes[16 + 16 * 4 :]
        built = package_header(main_bytes=main_bytes, digest=sha256_digest(store_only))

        assert _category(built) == "checksum"


# --- Live fixtures (2026-12-31) ---------------------------------------------------


def _live() -> dict[str, Any]:
    headers: dict[str, Any] = json.loads(
        (FIXTURE_DIR / "package_headers.json").read_text(encoding="utf-8")
    )["headers"]
    return headers


@pytest.mark.parametrize("name", sorted(_live()))
def test_live_fixture_parses_with_its_recorded_range(name: str) -> None:
    recorded = _live()[name]
    data = (FIXTURE_DIR / f"package_header_{name}.bin").read_bytes()
    start, end = recorded["fixture"]["header_range"]

    entries = parse_package_header(
        data, start=start, end=end, source_rpm=recorded["source_rpm"]
    )

    assert len(data) == end
    assert data[4] == 3
    assert len(entries) == recorded["fixture"]["changelog_entries"]
    for cve in recorded["kept_cves"]:
        assert any(cve in entry for entry in entries)
