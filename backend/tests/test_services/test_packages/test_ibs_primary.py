"""Tests for the incremental `primary.xml` parser.

Contract under test: docs/features/integrations/product-repository-downloads.md
(Primary Document: the `metadata` root in the `common` namespace, one
`arch` per entry, source entries not consumed, one `format` with one
`rpm:sourcerpm` holding a source RPM file name per binary entry, a
violation failing the whole examination; the primary rows of Resource and
XML Safety; DTD/entity rejection and parser finalization),
docs/features/packages/ibs-product-release-detection.md (Product GA
Evidence > Pool Examination: a failed examination fails the pool),
the interning decision D6 of the tracking issue, and docs/conventions.md
(External String Admissibility: an inadmissible character is an XML
failure). Documents are synthetic, in the live shape of
`tests/support/ibs_pool.py`; no network, database, or Redis is used.
"""

from __future__ import annotations

import tracemalloc
from typing import Final

import pytest

from app.services.packages.ibs_primary import (
    PRIMARY_MAX_DEPTH,
    PRIMARY_MAX_ELEMENTS,
    PRIMARY_MAX_PACKAGES,
    PrimaryParser,
)
from app.services.packages.ibs_repodata import RepositoryDataError
from tests.support.ibs_pool import (
    COMMON_NAMESPACE,
    LIBVPX_SOURCE_RPM,
    RPM_NAMESPACE,
    binary_entry,
    primary_document,
    source_entry,
)
from tests.support.inadmissible import INADMISSIBLE_CHARACTERS

pytestmark = pytest.mark.unit

_OTHER_NAMESPACE: Final = "urn:example:other"
_FORMAT: Final = "<format><rpm:sourcerpm>{}</rpm:sourcerpm></format>"


def _parse(content: bytes, *, chunk: int | None = None) -> frozenset[str]:
    parser = PrimaryParser()
    if chunk is None:
        parser.feed(content)
    else:
        for offset in range(0, len(content), chunk):
            parser.feed(content[offset : offset + chunk])
    return parser.close()


def _failure(content: bytes) -> str:
    with pytest.raises(RepositoryDataError) as caught:
        _parse(content)
    return caught.value.category


def _entry(body: str, *, arch: str = "<arch>x86_64</arch>") -> str:
    """A `package` entry with `arch` and the rest of its content verbatim."""
    return f'<package type="rpm"><name>example</name>{arch}{body}</package>'


# --- Valid documents -------------------------------------------------------------


def test_binary_entries_yield_their_source_rpms() -> None:
    content = primary_document(
        binary_entry("libvpx7", LIBVPX_SOURCE_RPM),
        binary_entry("libvpx-devel", LIBVPX_SOURCE_RPM),
        binary_entry("example-data", "example-2.0-1.1.src.rpm", arch="noarch"),
        binary_entry("kernel-default", "kernel-default-6.4.0-1.1.nosrc.rpm"),
    )

    assert _parse(content) == {
        LIBVPX_SOURCE_RPM,
        "example-2.0-1.1.src.rpm",
        "kernel-default-6.4.0-1.1.nosrc.rpm",
    }


def test_document_without_entries_is_an_empty_pool() -> None:
    assert _parse(primary_document()) == frozenset()


@pytest.mark.parametrize("chunk", [1, 7, 4096])
def test_any_chunking_yields_the_same_contents(chunk: int) -> None:
    content = primary_document(
        binary_entry("a", "a-1-1.src.rpm"), binary_entry("b", "b-1-1.src.rpm")
    )

    assert _parse(content, chunk=chunk) == {"a-1-1.src.rpm", "b-1-1.src.rpm"}


@pytest.mark.parametrize("arch", ["src", "nosrc"])
@pytest.mark.parametrize(
    "body",
    [
        pytest.param("", id="no-format"),
        pytest.param("<format/><format/>", id="two-formats"),
        pytest.param(_FORMAT.format("not a source rpm"), id="malformed-sourcerpm"),
        pytest.param(
            "<format><rpm:sourcerpm/><rpm:sourcerpm/></format>", id="two-sourcerpms"
        ),
    ],
)
def test_source_entries_are_not_consumed(arch: str, body: str) -> None:
    content = primary_document(
        source_entry("example", arch=arch, body=body),
        binary_entry("example-tools", "example-1-1.src.rpm"),
    )

    assert _parse(content) == {"example-1-1.src.rpm"}


def test_source_entry_with_its_own_sourcerpm_does_not_add_it() -> None:
    content = primary_document(
        source_entry("example", body=_FORMAT.format("example-1-1.src.rpm"))
    )

    assert _parse(content) == frozenset()


@pytest.mark.parametrize(
    "arch", ["SRC", "Src", " src", "src ", "source", "noarch", "s" * 300]
)
def test_other_arch_text_is_a_binary_entry(arch: str) -> None:
    assert _parse(primary_document(binary_entry("x", "x-1-1.src.rpm", arch=arch))) == {
        "x-1-1.src.rpm"
    }
    assert _failure(primary_document(source_entry("x", arch=arch))) == ("xml_structure")


def test_prefixed_names_in_the_exact_namespaces_are_accepted() -> None:
    content = (
        f'<c:metadata xmlns:c="{COMMON_NAMESPACE}" xmlns:r="{RPM_NAMESPACE}">'
        "<c:package><c:arch>x86_64</c:arch><c:format>"
        "<r:sourcerpm>example-1-1.src.rpm</r:sourcerpm></c:format></c:package>"
        "</c:metadata>"
    ).encode()

    assert _parse(content) == {"example-1-1.src.rpm"}


def test_unknown_elements_and_attributes_are_ignored() -> None:
    content = primary_document(
        binary_entry(
            "example",
            "example-1-1.src.rpm",
            format_extra=(
                "<rpm:provides><rpm:entry name='x'/></rpm:provides>"
                "<file>/usr/bin/example</file><rpm:sourcerpmx>junk</rpm:sourcerpmx>"
                f'<o:sourcerpm xmlns:o="{_OTHER_NAMESPACE}">junk</o:sourcerpm>'
            ),
            extra=f'<o:arch xmlns:o="{_OTHER_NAMESPACE}">src</o:arch><unknown a="1"/>',
        ),
        f'<o:package xmlns:o="{_OTHER_NAMESPACE}"><o:arch/></o:package>',
        "<other><package><arch>x</arch></package></other>",
    ).replace(b'packages="', b'extra="1" packages="')

    assert _parse(content) == {"example-1-1.src.rpm"}


def test_packages_attribute_is_not_consumed() -> None:
    content = primary_document(binary_entry("a", "a-1-1.src.rpm"), count=99)

    assert _parse(content) == {"a-1-1.src.rpm"}


def test_character_references_are_decoded_before_validation() -> None:
    content = primary_document(
        binary_entry("a", "x").replace(">x<", ">a&#x2D;1-1.src.rpm<")
    )

    assert _parse(content) == {"a-1-1.src.rpm"}


# --- Root ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(
            primary_document(namespace=_OTHER_NAMESPACE), id="other-namespace"
        ),
        pytest.param(primary_document(namespace=""), id="no-namespace"),
        pytest.param(primary_document(root="Metadata"), id="local-name-case"),
        pytest.param(primary_document(root="updates"), id="other-local-name"),
        pytest.param(
            f'<metadata xmlns="{RPM_NAMESPACE}"/>'.encode(), id="rpm-namespace"
        ),
    ],
)
def test_wrong_root_fails(content: bytes) -> None:
    assert _failure(content) == "xml_structure"


# --- Binary entries ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("arch", "body"),
    [
        pytest.param("", _FORMAT.format("a-1-1.src.rpm"), id="missing-arch"),
        pytest.param(
            "<arch>x86_64</arch><arch>x86_64</arch>",
            _FORMAT.format("a-1-1.src.rpm"),
            id="duplicate-arch",
        ),
        pytest.param(
            "<arch>src</arch><arch>src</arch>", "", id="duplicate-source-arch"
        ),
        pytest.param(
            f'<o:arch xmlns:o="{_OTHER_NAMESPACE}">x86_64</o:arch>',
            _FORMAT.format("a-1-1.src.rpm"),
            id="arch-in-other-namespace",
        ),
        pytest.param(
            "<arch>x86<b/>_64</arch>", _FORMAT.format("a-1-1.src.rpm"), id="arch-child"
        ),
        pytest.param("<arch>s<b/>rc</arch>", "", id="arch-child-spelling-src"),
        pytest.param("<arch>x86_64</arch>", "", id="missing-format"),
        pytest.param(
            "<arch>x86_64</arch>",
            _FORMAT.format("a-1-1.src.rpm") * 2,
            id="duplicate-format",
        ),
        pytest.param(
            "<arch>x86_64</arch>",
            f'<o:format xmlns:o="{_OTHER_NAMESPACE}">'
            "<rpm:sourcerpm>a-1-1.src.rpm</rpm:sourcerpm></o:format>",
            id="format-in-other-namespace",
        ),
        pytest.param("<arch>x86_64</arch>", "<format/>", id="missing-sourcerpm"),
        pytest.param(
            "<arch>x86_64</arch>",
            "<format><rpm:sourcerpm>a-1-1.src.rpm</rpm:sourcerpm>"
            "<rpm:sourcerpm>a-1-1.src.rpm</rpm:sourcerpm></format>",
            id="duplicate-sourcerpm",
        ),
        pytest.param(
            "<arch>x86_64</arch>",
            "<format><sourcerpm>a-1-1.src.rpm</sourcerpm></format>",
            id="sourcerpm-in-common-namespace",
        ),
        pytest.param(
            "<arch>x86_64</arch>",
            "<rpm:sourcerpm>a-1-1.src.rpm</rpm:sourcerpm><format/>",
            id="sourcerpm-outside-format",
        ),
        pytest.param(
            "<arch>x86_64</arch>",
            "<format><rpm:x><rpm:sourcerpm>a-1-1.src.rpm</rpm:sourcerpm></rpm:x>"
            "</format>",
            id="sourcerpm-nested-deeper",
        ),
        pytest.param(
            "<arch>x86_64</arch>",
            "<format><rpm:sourcerpm>a-1-1<b/>.src.rpm</rpm:sourcerpm></format>",
            id="sourcerpm-child",
        ),
    ],
)
def test_malformed_binary_entry_fails_the_pool(arch: str, body: str) -> None:
    content = primary_document(
        binary_entry("good", "good-1-1.src.rpm"), _entry(body, arch=arch)
    )

    assert _failure(content) == "xml_structure"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("", id="empty"),
        pytest.param("example-1-1", id="no-suffix"),
        pytest.param("example-1-1.rpm", id="binary-suffix"),
        pytest.param("example-1-1.x86_64.rpm", id="binary-rpm"),
        pytest.param(".src.rpm", id="suffix-only"),
        pytest.param("-example-1-1.src.rpm", id="leading-dash"),
        pytest.param("_example-1-1.src.rpm", id="leading-underscore"),
        pytest.param("example 1-1.src.rpm", id="space"),
        pytest.param(" example-1-1.src.rpm", id="leading-space"),
        pytest.param("example-1-1.src.rpm\n", id="trailing-newline"),
        pytest.param("src/example-1-1.src.rpm", id="path"),
        pytest.param("example-1-1.SRC.RPM", id="suffix-case"),
        pytest.param("example-1-1.src.rpm.gz", id="extended-suffix"),
        pytest.param("exämple-1-1.src.rpm", id="non-ascii"),
        pytest.param("example%2F1-1.src.rpm", id="percent"),
        pytest.param("example&amp;1-1.src.rpm", id="ampersand"),
        pytest.param("a" * 248 + ".src.rpm", id="256-characters"),
        pytest.param("a" * 1000 + ".src.rpm", id="overlong"),
    ],
)
def test_malformed_sourcerpm_fails_the_pool(value: str) -> None:
    content = primary_document(
        binary_entry("good", "good-1-1.src.rpm"), _entry(_FORMAT.format(value))
    )

    assert _failure(content) == "xml_structure"


@pytest.mark.parametrize(
    "value",
    [
        "a.src.rpm",
        "a.nosrc.rpm",
        "Ab9._+~^-x-1.0-150700.1.1.src.rpm",
        "aaa_base-84.87+git20180409.04c9dae-150300.10.28.2.src.rpm",
        "a" * 247 + ".src.rpm",
    ],
)
def test_valid_sourcerpm_shapes_are_accepted(value: str) -> None:
    assert len(value) <= 255
    assert _parse(primary_document(_entry(_FORMAT.format(value)))) == {value}


def test_failure_after_many_valid_entries_is_not_skipped() -> None:
    entries = [binary_entry(f"p{i}", f"p{i}-1-1.src.rpm") for i in range(500)]
    content = primary_document(*entries, _entry("<format/>"))

    assert _failure(content) == "xml_structure"


@pytest.mark.parametrize("character", INADMISSIBLE_CHARACTERS)
@pytest.mark.parametrize("encoding", ["raw", "reference"])
@pytest.mark.parametrize("site", ["sourcerpm", "arch", "unknown"])
def test_inadmissible_character_fails_the_pool(
    character: str, encoding: str, site: str
) -> None:
    injected = (
        character.encode("utf-8", "surrogatepass")
        if encoding == "raw"
        else f"&#x{ord(character):X};".encode()
    )
    entry = {
        "sourcerpm": binary_entry("a", "aQQ-1-1.src.rpm"),
        "arch": binary_entry("a", "a-1-1.src.rpm", arch="srcQQ"),
        "unknown": binary_entry("a", "a-1-1.src.rpm", extra="<note>QQ</note>"),
    }[site]
    content = primary_document(entry).replace(b"QQ", injected)

    assert _failure(content) == "xml_structure"


# --- XML safety and limits -----------------------------------------------------------

_DECLARATION: Final = b'<?xml version="1.0" encoding="UTF-8"?>\n'
_VALID: Final = primary_document(binary_entry("a", "a-1-1.src.rpm"))


def _with_prolog(prolog: bytes, document: bytes = _VALID) -> bytes:
    return _DECLARATION + prolog + document[len(_DECLARATION) :]


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(_with_prolog(b"<!DOCTYPE metadata>"), id="dtd"),
        pytest.param(
            _with_prolog(b'<!DOCTYPE metadata [<!ENTITY e "x">]>'),
            id="entity-declaration",
        ),
        pytest.param(
            _with_prolog(
                b'<!DOCTYPE metadata [<!ENTITY e SYSTEM "file:///etc/hostname">]>',
                _VALID.replace(b"<name>", b"<name>&e;"),
            ),
            id="external-entity",
        ),
        pytest.param(
            _VALID.replace(b"<name>", b"<name>&undefined;"), id="undefined-entity"
        ),
        pytest.param(_VALID.replace(b"</metadata>", b""), id="unfinalized"),
        pytest.param(_VALID[:-40], id="truncated-inside-entry"),
        pytest.param(_VALID + b"<metadata/>", id="second-root"),
        pytest.param(b"", id="empty"),
    ],
)
def test_unsafe_or_incomplete_document_fails(content: bytes) -> None:
    assert _failure(content) == "xml_structure"


def test_truncated_document_fails_only_when_finalized() -> None:
    parser = PrimaryParser()
    parser.feed(_VALID.replace(b"</metadata>\n", b""))

    with pytest.raises(RepositoryDataError) as caught:
        parser.close()

    assert caught.value.category == "xml_structure"


def _nested(depth: int) -> str:
    return "<x>" * depth + "</x>" * depth


def test_depth_at_limit_is_accepted() -> None:
    # Root 1, package 2, format 3: the nesting below `format` adds depth.
    entry = binary_entry(
        "a", "a-1-1.src.rpm", format_extra=_nested(PRIMARY_MAX_DEPTH - 3)
    )

    assert _parse(primary_document(entry)) == {"a-1-1.src.rpm"}


def test_depth_over_limit_fails_as_resource_limit() -> None:
    entry = binary_entry(
        "a", "a-1-1.src.rpm", format_extra=_nested(PRIMARY_MAX_DEPTH - 2)
    )

    assert _failure(primary_document(entry)) == "resource_limit"


def test_package_count_at_limit_is_accepted_and_over_it_fails() -> None:
    entry = "<package><arch>src</arch></package>"
    at_limit = primary_document(entry * PRIMARY_MAX_PACKAGES)
    over = primary_document(entry * (PRIMARY_MAX_PACKAGES + 1))

    assert _parse(at_limit) == frozenset()
    assert _failure(over) == "resource_limit"


def test_package_in_other_namespace_does_not_count() -> None:
    other = f'<o:package xmlns:o="{_OTHER_NAMESPACE}"/>'
    content = primary_document(other * (PRIMARY_MAX_PACKAGES + 1))

    assert _parse(content) == frozenset()


def _feed_empty_elements(parser: PrimaryParser, count: int) -> None:
    """Feed `count` empty elements below the root in bounded chunks, so
    that the multi-million-element document is never held in memory."""
    batch = 100_000
    for offset in range(0, count, batch):
        parser.feed(b"<x/>" * min(batch, count - offset))


def test_element_count_over_limit_fails_as_resource_limit() -> None:
    # The root counts as one element.
    head, tail = primary_document("|").split(b"|")
    at_limit = PrimaryParser()
    at_limit.feed(head)
    _feed_empty_elements(at_limit, PRIMARY_MAX_ELEMENTS - 1)
    at_limit.feed(tail)
    over = PrimaryParser()
    over.feed(head)

    assert at_limit.close() == frozenset()
    with pytest.raises(RepositoryDataError) as caught:
        _feed_empty_elements(over, PRIMARY_MAX_ELEMENTS)
    assert caught.value.category == "resource_limit"


@pytest.mark.parametrize(
    ("element", "body"),
    [
        pytest.param("<arch>x86_64</arch>", "", id="arch"),
        pytest.param(
            "<rpm:sourcerpm>a-1-1.src.rpm</rpm:sourcerpm>", "<format>", id="sourcerpm"
        ),
    ],
)
def test_repeated_consumed_element_keeps_memory_constant(
    element: str, body: str
) -> None:
    """A hostile entry repeating `arch` or `sourcerpm` within the element
    limit retains only the first occurrence's text until it fails."""
    head, _ = primary_document("|").split(b"|")
    parser = PrimaryParser()
    parser.feed(head + f'<package type="rpm"><arch>x86_64</arch>{body}'.encode())
    batch = element.encode() * 10_000
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        for _ in range(20):
            parser.feed(batch)
        grown = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    closing = "</format></package>" if body else "</package>"

    # 200,000 retained occurrences would hold well over 10 MB.
    assert grown < 1024 * 1024
    with pytest.raises(RepositoryDataError) as caught:
        parser.feed(f"{closing}</metadata>".encode())
    assert caught.value.category == "xml_structure"


def test_limit_constants_match_the_specification() -> None:
    assert PRIMARY_MAX_DEPTH == 16
    assert PRIMARY_MAX_ELEMENTS == 8_000_000
    assert PRIMARY_MAX_PACKAGES == 100_000


# --- Interning (D6) -------------------------------------------------------------------


def test_shared_interner_makes_equal_names_one_instance() -> None:
    interner: dict[str, str] = {}
    content = primary_document(binary_entry("libvpx7", LIBVPX_SOURCE_RPM))
    first = PrimaryParser(interner=interner)
    second = PrimaryParser(interner=interner)

    first.feed(content)
    second.feed(content)
    (one,) = first.close()
    (two,) = second.close()

    assert one == two == LIBVPX_SOURCE_RPM
    assert one is two
    assert interner == {LIBVPX_SOURCE_RPM: LIBVPX_SOURCE_RPM}
    assert interner[LIBVPX_SOURCE_RPM] is one


def test_parsers_without_interner_do_not_share_state() -> None:
    content = primary_document(binary_entry("libvpx7", LIBVPX_SOURCE_RPM))

    assert _parse(content) == _parse(content) == {LIBVPX_SOURCE_RPM}
