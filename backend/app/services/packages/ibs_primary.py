"""Incremental validation of a repository's `primary.xml`.

Implements docs/features/integrations/product-repository-downloads.md:

- Primary Document: the set of source RPM file names that the binary
  packages of the repository were built from, such as the pool contents of
  docs/features/packages/ibs-product-release-detection.md (Product GA
  Evidence > Pool Examination);
- the primary rows of Resource and XML Safety (depth, total elements,
  `package` elements in the `common` namespace), which apply to every
  primary;
- for a consumer that reads package headers (`header_locations=True`), the
  header location of a binary entry: exactly one `location` whose `href`
  passes Package location and exactly one `rpm:header-range` of `format`
  with canonical decimal `start` and `end`, `112 <= start < end`. An entry
  without one stays valid; per source RPM file name, only the header
  location with the smallest range end, then the lexically smallest
  location, is kept (git-product-release-detection.md, Changelog Builds).

The parser receives the decompressed document in chunks and keeps only the
validated source RPM file names, never the document. Every violation fails
the complete examination with `RepositoryDataError` (`xml_structure`, or
`resource_limit` for a limit); no entry is skipped, because a skipped entry
could hide a build that the repository ships. Unknown non-consumed
elements and attributes, and the content of source (`src`, `nosrc`)
entries, are ignored.

A consumed text value (`arch`, `sourcerpm`) is the character data of its
element; an element child inside it makes the entry malformed, as for the
text fields of the Repomd Contract. Text is accumulated only up to
`_MAX_TEXT` characters, so memory does not grow with hostile text: longer
`arch` text is not `src` or `nosrc`, and a longer `sourcerpm` is not a
source RPM file name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from app.services.ibs_request_evidence import is_source_rpm_name
from app.services.packages.ibs_repodata import RepositoryDataError
from app.services.xml_safety import (
    NAMESPACE_SEPARATOR,
    SafeXMLParser,
    XMLLimits,
    XMLSafetyError,
)

COMMON_NAMESPACE: Final = "http://linux.duke.edu/metadata/common"
RPM_NAMESPACE: Final = "http://linux.duke.edu/metadata/rpm"

PRIMARY_MAX_DEPTH: Final = 16
PRIMARY_MAX_ELEMENTS: Final = 8_000_000
PRIMARY_MAX_PACKAGES: Final = 100_000

_ROOT: Final = f"{COMMON_NAMESPACE}{NAMESPACE_SEPARATOR}metadata"
_PACKAGE: Final = f"{COMMON_NAMESPACE}{NAMESPACE_SEPARATOR}package"
_ARCH: Final = f"{COMMON_NAMESPACE}{NAMESPACE_SEPARATOR}arch"
_FORMAT: Final = f"{COMMON_NAMESPACE}{NAMESPACE_SEPARATOR}format"
_SOURCERPM: Final = f"{RPM_NAMESPACE}{NAMESPACE_SEPARATOR}sourcerpm"
_LOCATION: Final = f"{COMMON_NAMESPACE}{NAMESPACE_SEPARATOR}location"
_HEADER_RANGE: Final = f"{RPM_NAMESPACE}{NAMESPACE_SEPARATOR}header-range"

MIN_HEADER_START: Final = 112
"""The smallest header range start: the 96-byte lead and one 16-byte
header introduction (Package Header)."""
_PACKAGE_SEGMENT: Final = re.compile(r"[A-Za-z0-9._+~-]+")
_CANONICAL_DECIMAL: Final = re.compile(r"0|[1-9][0-9]{0,19}")

PRIMARY_LIMITS: Final = XMLLimits(
    max_depth=PRIMARY_MAX_DEPTH,
    max_elements=PRIMARY_MAX_ELEMENTS,
    max_element_counts=frozendict({_PACKAGE: PRIMARY_MAX_PACKAGES}),
)

_SOURCE_ARCHITECTURES: Final = frozenset({"src", "nosrc"})
_MAX_TEXT: Final = 256
"""Accumulated characters per consumed text value; a source RPM file name
has at most 255."""


@dataclass(frozen=True, slots=True, order=True)
class HeaderLocation:
    """The header location of a binary package entry: its header range end
    first, so that the natural order is the selection order of Changelog
    Builds (smallest end, then lexically smallest location)."""

    end: int
    location: str
    start: int


def is_package_location(href: str) -> bool:
    """Whether `href` passes Package location: relative segments of
    `[A-Za-z0-9._+~-]+`, none `.` or `..`, the last ending in `.rpm`."""
    segments = href.split("/")
    return (
        href.isascii()
        and segments[-1].endswith(".rpm")
        and all(
            segment not in (".", "..") and _PACKAGE_SEGMENT.fullmatch(segment)
            for segment in segments
        )
    )


def header_location(
    href: str | None, start: str | None, end: str | None
) -> HeaderLocation | None:
    """The header location of these attribute values, or `None` when one is
    missing or invalid."""
    if href is None or start is None or end is None or not is_package_location(href):
        return None
    if not (
        start.isascii()
        and end.isascii()
        and _CANONICAL_DECIMAL.fullmatch(start)
        and _CANONICAL_DECIMAL.fullmatch(end)
    ):
        return None
    first, last = int(start), int(end)
    if not MIN_HEADER_START <= first < last:
        return None
    return HeaderLocation(end=last, location=href, start=first)


class _Text:
    """The bounded character data of one consumed element."""

    __slots__ = ("_length", "_parts", "has_child")

    def __init__(self) -> None:
        self._parts: list[str] = []
        self._length = 0
        self.has_child = False

    def append(self, data: str) -> None:
        self._length += len(data)
        if self._length <= _MAX_TEXT:
            self._parts.append(data)

    @property
    def value(self) -> str | None:
        """The text, or `None` when it exceeded `_MAX_TEXT` characters."""
        return "".join(self._parts) if self._length <= _MAX_TEXT else None


class _Occurrences:
    """The occurrences of one consumed element in a `package` entry: their
    count and the text of the first one only, so that memory does not grow
    with repeated elements, which fail the entry anyway."""

    __slots__ = ("count", "first")

    def __init__(self) -> None:
        self.count = 0
        self.first: _Text | None = None


class _Package:
    """Consumed content of one `package` entry while it is parsed."""

    __slots__ = ("arches", "formats", "header_ranges", "locations", "sourcerpms")

    def __init__(self) -> None:
        self.arches = _Occurrences()
        self.formats = 0
        self.sourcerpms = _Occurrences()
        # The attributes of every `location` and `rpm:header-range`, only
        # with `header_locations`: a header location needs exactly one.
        self.locations: list[str | None] = []
        self.header_ranges: list[tuple[str | None, str | None]] = []


class _PrimaryHandler:
    # Depths: 1 `metadata`, 2 `package`, 3 `arch` or `format`, 4 `sourcerpm`.

    def __init__(
        self, interner: dict[str, str] | None, *, header_locations: bool
    ) -> None:
        self._interner = interner
        self._header_locations = header_locations
        self.headers: dict[str, HeaderLocation] = {}
        self._depth = 0
        self._package: _Package | None = None
        self._in_format = False
        self._text: _Text | None = None
        self._text_depth = 0
        self.source_rpms: set[str] = set()

    def start_element(self, name: str, attributes: dict[str, str]) -> None:
        self._depth += 1
        depth = self._depth
        if depth == 1:
            if name != _ROOT:
                raise RepositoryDataError("xml_structure")
            return
        if self._text is not None:
            self._text.has_child = True
            return
        package = self._package
        if depth == 2:
            if name == _PACKAGE:
                self._package = _Package()
        elif package is None:
            return
        elif depth == 3:
            if name == _ARCH:
                self._capture(package.arches)
            elif name == _FORMAT:
                package.formats += 1
                self._in_format = True
            elif (
                name == _LOCATION
                and self._header_locations
                # Two values already prove that there is not exactly one.
                and len(package.locations) < 2
            ):
                package.locations.append(attributes.get("href"))
        elif depth == 4 and self._in_format:
            if name == _SOURCERPM:
                self._capture(package.sourcerpms)
            elif (
                name == _HEADER_RANGE
                and self._header_locations
                and len(package.header_ranges) < 2
            ):
                package.header_ranges.append(
                    (attributes.get("start"), attributes.get("end"))
                )

    def end_element(self, name: str) -> None:
        depth = self._depth
        self._depth -= 1
        if self._text is not None:
            if depth == self._text_depth:
                self._text = None
            return
        if depth == 3:
            self._in_format = False
        elif depth == 2 and self._package is not None:
            self._finish(self._package)
            self._package = None

    def character_data(self, data: str) -> None:
        if self._text is not None and self._depth == self._text_depth:
            self._text.append(data)

    def _capture(self, occurrences: _Occurrences) -> None:
        occurrences.count += 1
        if occurrences.first is None:
            occurrences.first = self._text = _Text()
            self._text_depth = self._depth

    def _finish(self, package: _Package) -> None:
        arch = package.arches.first
        if package.arches.count != 1 or arch is None or arch.has_child:
            raise RepositoryDataError("xml_structure")
        if arch.value in _SOURCE_ARCHITECTURES:
            return
        sourcerpm = package.sourcerpms.first
        if package.formats != 1 or package.sourcerpms.count != 1 or sourcerpm is None:
            raise RepositoryDataError("xml_structure")
        name = sourcerpm.value
        if sourcerpm.has_child or name is None or not is_source_rpm_name(name):
            raise RepositoryDataError("xml_structure")
        if self._interner is not None:
            name = self._interner.setdefault(name, name)
        self.source_rpms.add(name)
        if (
            self._header_locations
            and len(package.locations) == 1
            and len(package.header_ranges) == 1
        ):
            location = header_location(package.locations[0], *package.header_ranges[0])
            if location is not None:
                kept = self.headers.get(name)
                if kept is None or location < kept:
                    self.headers[name] = location


class PrimaryParser:
    """Incremental parser of one decompressed `primary.xml` document.

    `close()` returns the source RPM file names of every binary entry, for
    a pool its contents. `interner`, when given, is shared by the parsers
    of one invocation: each retained name is replaced by the instance it
    already holds for an equal name, so repositories that ship the same
    builds share their strings.
    """

    def __init__(
        self,
        *,
        interner: dict[str, str] | None = None,
        header_locations: bool = False,
    ) -> None:
        self._handler = _PrimaryHandler(interner, header_locations=header_locations)
        self._parser = SafeXMLParser(self._handler, limits=PRIMARY_LIMITS)

    def feed(self, data: bytes) -> None:
        """Parse the next decompressed chunk."""
        try:
            self._parser.feed(data)
        except XMLSafetyError as exc:
            raise _document_error(exc) from None

    def close(self) -> frozenset[str]:
        """Finalize the document and return its source RPM file names."""
        try:
            self._parser.close()
        except XMLSafetyError as exc:
            raise _document_error(exc) from None
        return frozenset(self._handler.source_rpms)

    @property
    def header_locations(self) -> dict[str, HeaderLocation]:
        """After `close()`, with `header_locations`: the selected header
        location per source RPM file name that has one."""
        return self._handler.headers


def _document_error(exc: XMLSafetyError) -> RepositoryDataError:
    if exc.reason == "resource_limit":
        return RepositoryDataError("resource_limit")
    return RepositoryDataError("xml_structure")
