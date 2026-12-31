"""Synthetic RPM package headers and header-located `primary` entries.

The package header of docs/features/integrations/product-repository-downloads.md
(Package Header > Structure): the 96-byte lead, the signature header, and
the main header at the end of the signature header rounded up to a
multiple of 8. Each header is the magic `8e ad e8 01`, four ignored
bytes, the index entry count, the data store size, the 16-byte index
entries (tag, type, offset, count), and the data store; integers are
big-endian. `package_header()` builds a valid one from tag lists: the
signature carries the SHA-256 digest of the main header (tag 273), and
the main header `SOURCERPM` (1044) and `CHANGELOGTEXT` (1082). Every part
can be overridden, so the hostile shapes that no live fixture represents
are built from the same code (`parse_package_header()` tests).

`header_entry()` renders one binary `package` entry of a `primary`
document in the live shape of 2026-12-31 (External Contract Verification
Status: a `location` and an `rpm:header-range` inside `format`), with
every consumed field controllable.

All data is fictional.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final
from xml.sax.saxutils import escape, quoteattr

LEAD_BYTES: Final = 96
LEAD_MAGIC: Final = b"\xed\xab\xee\xdb"
HEADER_MAGIC: Final = b"\x8e\xad\xe8\x01"

SIGTAG_SHA1: Final = 269
SIGTAG_SHA256: Final = 273
RPMTAG_NAME: Final = 1000
RPMTAG_SOURCERPM: Final = 1044
RPMTAG_CHANGELOGTIME: Final = 1080
RPMTAG_CHANGELOGTEXT: Final = 1082

INT32: Final = 4
STRING: Final = 6
BIN: Final = 7
STRING_ARRAY: Final = 8

LIVE_START: Final = 4504
"""A live header range start (every one observed was 4,504 or 5,608)."""


@dataclass(frozen=True, slots=True)
class Tag:
    """One index entry and its data store bytes.

    `offset`, when set, replaces the entry's actual offset in the store;
    `count` is the declared count.
    """

    tag: int
    type: int
    data: bytes
    count: int
    offset: int | None = None


def string(tag: int, value: str | bytes, **kwargs: int) -> Tag:
    """A zero-terminated string (type 6, count 1 unless overridden)."""
    raw = value.encode() if isinstance(value, str) else value
    fields: dict[str, int] = {"type": STRING, "count": 1, **kwargs}
    return Tag(tag=tag, data=raw + b"\x00", **fields)


def string_array(tag: int, values: Sequence[str | bytes], **kwargs: int) -> Tag:
    """Consecutive zero-terminated strings (type 8, count `len(values)`)."""
    raw = b"".join(
        (value.encode() if isinstance(value, str) else value) + b"\x00"
        for value in values
    )
    fields: dict[str, int] = {"type": STRING_ARRAY, "count": len(values), **kwargs}
    return Tag(tag=tag, data=raw, **fields)


def int32(tag: int, *values: int) -> Tag:
    """Big-endian 32-bit integers (type 4)."""
    return Tag(
        tag=tag,
        type=INT32,
        data=b"".join(struct.pack(">I", value) for value in values),
        count=len(values),
    )


def header(
    tags: Iterable[Tag],
    *,
    magic: bytes = HEADER_MAGIC,
    store_size: int | None = None,
    extra: bytes = b"",
) -> bytes:
    """One header structure: introduction, index, and data store.

    `extra` is appended to the store without an index entry;
    `store_size`, when set, replaces the declared data store size.
    """
    index = bytearray()
    store = bytearray()
    entries = 0
    for item in tags:
        offset = len(store) if item.offset is None else item.offset
        store += item.data
        index += struct.pack(">IIII", item.tag, item.type, offset, item.count)
        entries += 1
    store += extra
    declared = len(store) if store_size is None else store_size
    return magic + b"\x00" * 4 + struct.pack(">II", entries, declared) + index + store


def lead(*, magic: bytes = LEAD_MAGIC, major: int = 3) -> bytes:
    """The 96-byte lead: magic, major and minor version, then zero bytes."""
    return magic + bytes([major, 0]) + b"\x00" * (LEAD_BYTES - len(magic) - 2)


def sha256_digest(main: bytes) -> str:
    return hashlib.sha256(main).hexdigest()


def main_tags(
    source_rpm: str | bytes, changelog: Sequence[str | bytes] | None = ()
) -> list[Tag]:
    """The live main tags: `NAME`, `SOURCERPM`, and, unless `changelog` is
    `None`, `CHANGELOGTIME` and `CHANGELOGTEXT` with one entry each."""
    tags = [string(RPMTAG_NAME, "example"), string(RPMTAG_SOURCERPM, source_rpm)]
    if changelog is not None and len(changelog) > 0:
        tags.append(int32(RPMTAG_CHANGELOGTIME, *(1_700_000_000,) * len(changelog)))
        tags.append(string_array(RPMTAG_CHANGELOGTEXT, changelog))
    return tags


@dataclass(frozen=True, slots=True)
class BuiltHeader:
    """The bytes of a package header and its header range."""

    data: bytes
    start: int
    end: int


def package_header(
    source_rpm: str | bytes = "example-1.0-160000.1.1.src.rpm",
    changelog: Sequence[str | bytes] | None = (),
    *,
    main: Iterable[Tag] | None = None,
    main_bytes: bytes | None = None,
    signature: Iterable[Tag] | None = None,
    digest: str | bytes | None = "auto",
    start: int | None = None,
    lead_bytes: bytes | None = None,
) -> BuiltHeader:
    """A package header whose main header starts at `start`.

    By default the main header holds `main_tags(source_rpm, changelog)`,
    and the signature header a SHA-1 placeholder (tag 269) and the
    SHA-256 digest (tag 273) of the main header bytes: `digest="auto"`
    computes it, another value is stored as given, `None` omits the tag.
    `main` replaces the main tags, `main_bytes` the complete main header,
    `signature` the signature tags (then `digest` is not added). Without
    `start`, the signature header is followed by its zero padding to a
    multiple of 8, as live; with an 8-aligned `start`, unreferenced bytes
    in the signature store end it there exactly.
    """
    if main_bytes is None:
        main_bytes = header(main_tags(source_rpm, changelog) if main is None else main)
    if signature is None:
        tags = [string(SIGTAG_SHA1, "0" * 40)]
        if digest is not None:
            value = sha256_digest(main_bytes) if digest == "auto" else digest
            tags.append(string(SIGTAG_SHA256, value))
        signature = tags
    signature = list(signature)
    natural = LEAD_BYTES + len(header(signature))
    if start is None:
        signature_bytes = header(signature)
        start = natural + (-natural % 8)
    else:
        assert start % 8 == 0
        assert start >= natural
        signature_bytes = header(signature, extra=b"\x00" * (start - natural))
    head = lead() if lead_bytes is None else lead_bytes
    padding = b"\x00" * (start - len(head) - len(signature_bytes))
    data = head + signature_bytes + padding + main_bytes
    return BuiltHeader(data=data, start=start, end=len(data))


def split_source_rpm(source_rpm: str) -> tuple[str, str, str, str]:
    """`(name, version, release, arch)` of a `{N}-{v}-{r}.{arch}.rpm`
    source RPM file name of the test data."""
    stem, _, arch = source_rpm.removesuffix(".rpm").rpartition(".")
    name, version, release = stem.rsplit("-", 2)
    return name, version, release, arch


def package_location(source_rpm: str, *, arch: str = "x86_64") -> str:
    """The live-shaped location of the binary package named after its
    source package: `{arch}/{N}-{v}-{r}.{arch}.rpm`."""
    name, version, release, _ = split_source_rpm(source_rpm)
    return f"{arch}/{name}-{version}-{release}.{arch}.rpm"


def header_entry(
    source_rpm: str,
    *,
    name: str | None = None,
    location: str | None = None,
    start: str | int | None = LIVE_START,
    end: str | int | None = 600_000,
    arch: str = "x86_64",
    location_markup: str | None = None,
    range_markup: str | None = None,
) -> str:
    """One binary `package` entry of a `primary` with a header location.

    `location` defaults to `package_location(source_rpm, arch=arch)`;
    `start` or `end` set to `None` omits that attribute.
    `location_markup` and `range_markup` replace the complete `location`
    and `rpm:header-range` markup (an empty string omits it).
    """
    if name is None:
        name = split_source_rpm(source_rpm)[0]
    if location is None:
        location = package_location(source_rpm, arch=arch)
    if location_markup is None:
        location_markup = f"<location href={quoteattr(location)}/>"
    if range_markup is None:
        attributes = "".join(
            f" {key}={quoteattr(str(value))}"
            for key, value in (("start", start), ("end", end))
            if value is not None
        )
        range_markup = f"<rpm:header-range{attributes}/>"
    return (
        '<package type="rpm">'
        f"<name>{escape(name)}</name><arch>{escape(arch)}</arch>"
        '<version epoch="0" ver="1.0" rel="1.1"/>'
        "<summary>Fictional summary</summary>"
        "<packager>https://packager.example.test/</packager>"
        f"{location_markup}"
        "<format><rpm:license>MIT</rpm:license>"
        f"<rpm:sourcerpm>{escape(source_rpm)}</rpm:sourcerpm>"
        f"{range_markup}</format></package>"
    )
