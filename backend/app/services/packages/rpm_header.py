"""Validation of the package header of one binary RPM package.

Implements docs/features/integrations/product-repository-downloads.md,
Package Header (Structure and its tag table), over the bytes that one
ranged request returned: the lead, the signature header, and the main
header, which ends at the header range end. Integers are big-endian and
unsigned. Only the consumed tags are interpreted:

- signature tag 273, the SHA-256 header digest: one string of 64 lowercase
  hexadecimal characters equal to the SHA-256 of the main header bytes;
  missing or different is a `checksum` failure;
- main tag 1044 `SOURCERPM`: one string equal byte for byte to the source
  RPM file name of the `primary` entry;
- main tag 1082 `CHANGELOGTEXT`: an optional string array, one changelog
  entry per string, decoded as UTF-8 with replacement characters; without
  it the changelog has no entry.

Every other violation is an `rpm_header` failure. Each consumed tag has at
most one index entry, with its type, count, and an offset below the data
store size; a string ends at a zero byte inside the data store. The
package signature is not verified. Category B: no I/O; the only exception
is `RepositoryDataError`.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Final

from app.services.packages.ibs_repodata import RepositoryDataError

LEAD_BYTES: Final = 96
LEAD_MAGIC: Final = b"\xed\xab\xee\xdb"
LEAD_MAJOR_VERSIONS: Final = frozenset({3, 4})
HEADER_MAGIC: Final = b"\x8e\xad\xe8\x01"
MIN_HEADER_START: Final = LEAD_BYTES + 16
"""The smallest header range start: the lead and one header introduction."""

SIGTAG_SHA256: Final = 273
RPMTAG_SOURCERPM: Final = 1044
RPMTAG_CHANGELOGTEXT: Final = 1082

_STRING: Final = 6
_STRING_ARRAY: Final = 8
_INTRODUCTION: Final = struct.Struct(">4s4xII")
_INDEX_ENTRY: Final = struct.Struct(">IIII")
_SHA256_HEX: Final = re.compile(rb"[0-9a-f]{64}")


def parse_package_header(
    data: bytes, *, start: int, end: int, source_rpm: str
) -> tuple[str, ...]:
    """The changelog entries of a valid package header.

    `data` is the complete body of the ranged request, `start` and `end`
    the header range of the `primary` entry, `source_rpm` its source RPM
    file name. Raises `RepositoryDataError` (`size`, `rpm_header`, or
    `checksum`) for any violation.
    """
    if len(data) != end:
        raise RepositoryDataError("size")
    if data[:4] != LEAD_MAGIC or len(data) < LEAD_BYTES:
        raise RepositoryDataError("rpm_header")
    if data[4] not in LEAD_MAJOR_VERSIONS:
        raise RepositoryDataError("rpm_header")
    signature, signature_store, signature_end = _header(
        data, LEAD_BYTES, {SIGTAG_SHA256: (_STRING, 1)}
    )
    if signature_end + (-signature_end % 8) != start:
        raise RepositoryDataError("rpm_header")
    main, main_store, main_end = _header(
        data,
        start,
        {RPMTAG_SOURCERPM: (_STRING, 1), RPMTAG_CHANGELOGTEXT: (_STRING_ARRAY, 0)},
    )
    if main_end != end:
        raise RepositoryDataError("rpm_header")

    digest = signature.get(SIGTAG_SHA256)
    if digest is None:
        raise RepositoryDataError("checksum")
    (value,) = _strings(signature_store, digest[0], 1)
    actual = hashlib.sha256(memoryview(data)[start:end]).hexdigest()
    if _SHA256_HEX.fullmatch(value) is None or value.decode("ascii") != actual:
        raise RepositoryDataError("checksum")

    sourcerpm = main.get(RPMTAG_SOURCERPM)
    if sourcerpm is None:
        raise RepositoryDataError("rpm_header")
    (name,) = _strings(main_store, sourcerpm[0], 1)
    if name != source_rpm.encode("ascii"):
        raise RepositoryDataError("rpm_header")

    changelog = main.get(RPMTAG_CHANGELOGTEXT)
    if changelog is None:
        return ()
    return tuple(
        text.decode("utf-8", errors="replace")
        for text in _strings(main_store, changelog[0], changelog[1])
    )


def _header(
    data: bytes, offset: int, consumed: dict[int, tuple[int, int]]
) -> tuple[dict[int, tuple[int, int]], bytes, int]:
    """Parse one header at `offset`.

    `consumed` maps a tag to its type and count, where count 0 means at
    least one. Returns the (offset, count) of each consumed tag present,
    the data store, and the end offset of the header. The header must lie
    within `data`.
    """
    if len(data) < offset + _INTRODUCTION.size:
        raise RepositoryDataError("rpm_header")
    magic, entries, store_size = _INTRODUCTION.unpack_from(data, offset)
    if magic != HEADER_MAGIC:
        raise RepositoryDataError("rpm_header")
    index = offset + _INTRODUCTION.size
    store = index + entries * _INDEX_ENTRY.size
    end = store + store_size
    if end > len(data):
        raise RepositoryDataError("rpm_header")
    found: dict[int, tuple[int, int]] = {}
    for tag, kind, position, count in _INDEX_ENTRY.iter_unpack(
        memoryview(data)[index:store]
    ):
        rule = consumed.get(tag)
        if rule is None:
            continue
        wanted_kind, wanted_count = rule
        if (
            tag in found
            or kind != wanted_kind
            or position >= store_size
            or count < 1
            or (wanted_count and count != wanted_count)
        ):
            raise RepositoryDataError("rpm_header")
        found[tag] = (position, count)
    return found, data[store:end], end


def _strings(store: bytes, position: int, count: int) -> list[bytes]:
    """`count` consecutive zero-terminated strings from `position`."""
    values: list[bytes] = []
    for _ in range(count):
        terminator = store.find(b"\x00", position)
        if terminator < 0:
            raise RepositoryDataError("rpm_header")
        values.append(store[position:terminator])
        position = terminator + 1
    return values
