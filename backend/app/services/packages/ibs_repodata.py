"""IBS Product repository names, paths, and `repomd.xml` validation.

Pure functions of the IBS Product repository download boundary
(docs/features/packages/ibs-product-release-detection.md, and the rules of
docs/features/integrations/product-repository-downloads.md):

- Repository Paths > Repository qualification and URL construction: which
  retained `ProductRepository.repo_name` values are requested, and the URL
  built from their validated segments (Download Origin > Repository root);
- Product GA Evidence > Pool Repositories: the same rules for the
  `SUSE:Products:` pool names and their `/product` roots;
- Repository Traversal: the deterministic order within one tier;
- Download Origin > Artifact location: validation of the updateinfo and
  pool primary `location/@href`;
- Repomd Contract (with Checksums) and the `repomd.xml` rows of Resource
  and XML Safety: the identity tuple of the `updateinfo` or `primary`
  entry of a complete document under the limits of that data type, and
  (Product GA Evidence > Pool Examination, Metadata, and Snapshot
  Consistency) the identity tuple of the pool `primary` entry, decided
  from a location that does not end in `.gz` alone;
- Repomd Contract > Compression: the compression row that a validated
  artifact location selects, and the fixed Zstandard window limit.

`RepositoryDataError` carries the bounded failure category shared by the
whole boundary (product-repository-downloads.md, Examination Outcomes; the
`reason_category` of Irreversibility, Audit, and Observability). No function
performs I/O.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final, Literal

from app.services.xml_safety import (
    NAMESPACE_SEPARATOR,
    SafeXMLParser,
    XMLLimits,
    XMLSafetyError,
)

RepositoryFailureCategory = Literal[
    "transport",
    "timeout",
    "http_status",
    "redirect",
    "unsafe_path",
    "content_type",
    "size",
    "checksum",
    "gzip",
    "zstd",
    "xml_structure",
    "resource_limit",
    "snapshot_changed",
    "rpm_header",
]
"""Why one repository examination or package header examination did not
complete (`rpm_header`: a package header that violates the Package Header
contract of product-repository-downloads.md)."""


class RepositoryDataError(Exception):
    """A repository examination failed with a bounded category.

    The message never contains upstream content, a URL, or configuration.
    """

    def __init__(
        self, category: RepositoryFailureCategory, *, http_status: int | None = None
    ) -> None:
        super().__init__(f"IBS Product repository failure: {category}")
        self.category: RepositoryFailureCategory = category
        self.http_status = http_status


# --- Resource limits (fixed engineering constants) -------------------------

REPOMD_MAX_BYTES: Final = 64 * 1024
REPOMD_MAX_DEPTH: Final = 16
REPOMD_MAX_ELEMENTS: Final = 10_000
UPDATEINFO_MAX_COMPRESSED_BYTES: Final = 32 * 1024 * 1024
UPDATEINFO_MAX_OPEN_BYTES: Final = 256 * 1024 * 1024
UPDATEINFO_MAX_RATIO: Final = 100
# The primary rows apply to every primary, of an IBS pool or of a Product
# repository of a Git track; the ratio is the shared 100:1.
PRIMARY_MAX_COMPRESSED_BYTES: Final = 32 * 1024 * 1024
PRIMARY_MAX_OPEN_BYTES: Final = 512 * 1024 * 1024
PRIMARY_MAX_RATIO: Final = 100
ZSTD_MAX_WINDOW_BYTES: Final = 128 * 1024 * 1024
"""The Zstandard window size limit, checked from the frame header before
decompression (Resource and XML Safety)."""
PACKAGE_HEADER_MAX_BYTES: Final = 64 * 1024 * 1024
"""The package header limit: the largest header range end that a header
examination requests (Resource and XML Safety)."""

# --- Repository names --------------------------------------------------------

_REPOSITORY_PREFIX: Final = "SUSE:Updates:"
_POOL_PREFIX: Final = "SUSE:Products:"
_SEGMENT: Final = re.compile(r"[A-Za-z0-9._+-]+")
_EXCLUDED_TERMINAL_SEGMENTS: Final = frozenset({"debug", "src"})
_NON_RPM_TARGETS: Final = ("Debian", "Ubuntu")

RECOGNIZED_ARCHITECTURES: Final = frozenset(
    {"aarch64", "i586", "i686", "ia64", "ppc64", "ppc64le", "s390x", "x86_64"}
)


def qualify_repository_name(repo_name: str) -> tuple[str, ...] | None:
    """Return the validated colon-separated segments, or `None`.

    `None` means the name is not a candidate and is never requested: it
    does not start with `SUSE:Updates:`, a segment is empty, `.`, `..`,
    or outside `[A-Za-z0-9._+-]+`, the terminal segment is `debug` or
    `src`, or a segment identifies a Debian or Ubuntu target (exactly
    `Debian` or `Ubuntu`, or beginning with `Debian-` or `Ubuntu-`). Dot
    segments are rejected because URL normalization would otherwise move
    the request outside `SUSE/Updates` or the configured base path.
    """
    return _qualify(repo_name, _REPOSITORY_PREFIX)


def qualify_pool_name(repo_name: str) -> tuple[str, ...] | None:
    """Return the validated segments of a pool repository name, or `None`.

    The rules of `qualify_repository_name()` with the prefix
    `SUSE:Products:` instead of `SUSE:Updates:` (Product GA Evidence >
    Pool Repositories); `None` means the name is not a pool repository.
    """
    return _qualify(repo_name, _POOL_PREFIX)


def _qualify(repo_name: str, prefix: str) -> tuple[str, ...] | None:
    if not repo_name.startswith(prefix):
        return None
    segments = tuple(repo_name.split(":"))
    if not all(
        segment not in (".", "..") and _SEGMENT.fullmatch(segment)
        for segment in segments
    ):
        return None
    if segments[-1] in _EXCLUDED_TERMINAL_SEGMENTS:
        return None
    for segment in segments:
        for target in _NON_RPM_TARGETS:
            if segment == target or segment.startswith(f"{target}-"):
                return None
    return segments


def repository_root_url(base_url: str, segments: tuple[str, ...]) -> str:
    """The repository root: validated base, `/`-joined segments, `/update`.

    `base_url` is the validated, canonicalized `IBS_DOWNLOAD_BASE_URL`
    (no trailing slash); `segments` come from `qualify_repository_name()`.
    """
    return f"{base_url}/{'/'.join(segments)}/update"


def pool_root_url(base_url: str, segments: tuple[str, ...]) -> str:
    """The pool repository root: validated base, `/`-joined segments,
    `/product`; `segments` come from `qualify_pool_name()`."""
    return f"{base_url}/{'/'.join(segments)}/product"


def order_tier(
    repo_names: Iterable[str],
    *,
    qualify: Callable[[str], tuple[str, ...] | None] = qualify_repository_name,
) -> list[str]:
    """Qualified, distinct repository names of one tier in traversal order.

    Names without a recognized terminal architecture come first in lexical
    order, then terminal `x86_64` names in lexical order, then the other
    recognized architectures in lexical architecture order with the name
    as final tiebreaker. Names that `qualify` rejects (by default
    `qualify_repository_name()`; `qualify_pool_name()` for pools) are
    dropped.
    """

    def key(name: str) -> tuple[int, str, str]:
        architecture = name.rsplit(":", 1)[-1]
        if architecture not in RECOGNIZED_ARCHITECTURES:
            return (0, "", name)
        if architecture == "x86_64":
            return (1, "", name)
        return (2, architecture, name)

    qualified = {name for name in repo_names if qualify(name)}
    return sorted(qualified, key=key)


# --- Artifact location -------------------------------------------------------

_LOCATION_PREFIX: Final = "repodata/"
_ZSTD_SUFFIX: Final = ".zst"

Compression = Literal["gzip", "zstd"]
"""A row of the Compression table of the Repomd Contract."""


def artifact_compression(location: str) -> Compression:
    """The compression row that a validated artifact location selects.

    A last segment ending in `.zst` selects zstd; every other location
    selects gzip, as before zstd was accepted. The response's media type
    never selects the row.
    """
    return "zstd" if location.rsplit("/", 1)[-1].endswith(_ZSTD_SUFFIX) else "gzip"


def validate_artifact_location(href: str) -> str:
    """Return `href` unchanged if it is a safe relative repodata path.

    It must begin with `repodata/` followed by at least one segment, every
    segment must be non-empty, neither `.` nor `..`, and match
    `[A-Za-z0-9._+-]+`. This excludes a scheme, authority, leading slash,
    backslash, percent escape, query, fragment, control character, and
    duplicate separator, so resolving it against the repository root stays
    below that root. Anything else raises `RepositoryDataError`
    (`unsafe_path`); alternatives are rejected rather than repaired.
    """
    segments = href.split("/")
    if (
        not href.startswith(_LOCATION_PREFIX)
        or len(segments) < 2
        or any(
            segment in (".", "..") or not _SEGMENT.fullmatch(segment)
            for segment in segments
        )
    ):
        raise RepositoryDataError("unsafe_path")
    return href


# --- Repomd ------------------------------------------------------------------

REPOMD_NAMESPACE: Final = "http://linux.duke.edu/metadata/repo"

_ROOT: Final = f"{REPOMD_NAMESPACE}{NAMESPACE_SEPARATOR}repomd"
_DATA: Final = f"{REPOMD_NAMESPACE}{NAMESPACE_SEPARATOR}data"
_FIELDS: Final = (
    "location",
    "checksum",
    "open-checksum",
    "size",
    "open-size",
    "timestamp",
)
_FIELD_NAMES: Final[frozendict[str, str]] = frozendict(
    {f"{REPOMD_NAMESPACE}{NAMESPACE_SEPARATOR}{field}": field for field in _FIELDS}
)
_TEXT_FIELDS: Final = frozenset(_FIELDS) - {"location"}
_MAX_FIELD_TEXT: Final = 128

CHECKSUM_ALGORITHMS: Final[frozendict[str, tuple[str, int]]] = frozendict(
    {"sha512": ("sha512", 128), "sha256": ("sha256", 64), "sha": ("sha1", 40)}
)
"""Accepted repomd checksum names: hashlib name and hexadecimal length."""

_HEX: Final = re.compile(r"[0-9A-Fa-f]+")
CANONICAL_UNSIGNED: Final = re.compile(r"0|[1-9][0-9]*")
"""Canonical unsigned decimal: no sign, fraction, whitespace, or leading
zero."""


@dataclass(frozen=True, slots=True)
class ArtifactIdentity:
    """The identity tuple of one repodata artifact in a `repomd.xml`
    snapshot: the updateinfo entry, or the `primary` entry of a pool.

    Checksum values are lowercase; two snapshots are consistent when their
    identities are equal (Snapshot Consistency, step 4).
    """

    location: str
    checksum_type: str
    checksum: str
    open_checksum_type: str
    open_checksum: str
    size: int
    open_size: int
    timestamp: int


@dataclass(frozen=True, slots=True)
class NonGzipPrimary:
    """A pool `primary` entry whose safe location does not end with `.gz`.

    The pool is complete and ships nothing; its artifact is never
    requested and the entry's other fields are not validated (Product GA
    Evidence > Pool Examination, Metadata).
    """


# One consumed field occurrence: its attributes, its text, and whether the
# text stayed valid while parsing (no child element in a text field, no
# text beyond `_MAX_FIELD_TEXT`).
_Value = tuple[dict[str, str], str, bool]
_Entry = dict[str, list[_Value]]


class _RepomdHandler:
    """Collects the consumed fields of every `data` child of the root whose
    exact `type` is `data_type`.

    With `eager`, a child element in a text field or overlong field text
    fails the document while parsing; otherwise the field occurrence is
    only marked invalid, so that an entry whose fields are never read
    cannot fail the document because of them.
    """

    def __init__(self, data_type: str, *, eager: bool) -> None:
        self._data_type = data_type
        self._eager = eager
        self.entries: list[_Entry] = []
        self._stack: list[str] = []
        self._entry: _Entry | None = None
        self._field: str | None = None
        self._field_attributes: dict[str, str] = {}
        self._text: list[str] = []
        self._text_length = 0
        self._field_has_child = False
        self._text_overflow = False

    def start_element(self, name: str, attributes: dict[str, str]) -> None:
        depth = len(self._stack)
        if depth == 0 and name != _ROOT:
            raise RepositoryDataError("xml_structure")
        if depth == 1 and name == _DATA and attributes.get("type") == self._data_type:
            self._entry = {}
            self.entries.append(self._entry)
        elif depth == 2 and self._entry is not None and name in _FIELD_NAMES:
            self._field = _FIELD_NAMES[name]
            self._field_attributes = attributes
            self._text = []
            self._text_length = 0
            self._field_has_child = False
            self._text_overflow = False
        elif depth >= 3 and self._field is not None:
            self._field_has_child = True
        self._stack.append(name)

    def end_element(self, name: str) -> None:
        self._stack.pop()
        depth = len(self._stack)
        if depth == 2 and self._field is not None and self._entry is not None:
            invalid_child = self._field_has_child and self._field in _TEXT_FIELDS
            if invalid_child and self._eager:
                raise RepositoryDataError("xml_structure")
            text = "".join(self._text)
            valid = not (invalid_child or self._text_overflow)
            self._entry.setdefault(self._field, []).append(
                (self._field_attributes, text, valid)
            )
            self._field = None
        elif depth == 1:
            self._entry = None

    def character_data(self, data: str) -> None:
        if self._field is not None and len(self._stack) == 3:
            self._text_length += len(data)
            if self._text_length > _MAX_FIELD_TEXT:
                if self._eager:
                    raise RepositoryDataError("xml_structure")
                self._text_overflow = True
                self._text = []
                return
            self._text.append(data)


def _single(entry: _Entry, field: str) -> _Value:
    values = entry.get(field, [])
    if len(values) != 1:
        raise RepositoryDataError("xml_structure")
    return values[0]


def _valid_text(entry: _Entry, field: str) -> tuple[dict[str, str], str]:
    attributes, text, valid = _single(entry, field)
    if not valid:
        raise RepositoryDataError("xml_structure")
    return attributes, text


def _unsigned(entry: _Entry, field: str) -> int:
    _, text = _valid_text(entry, field)
    if not CANONICAL_UNSIGNED.fullmatch(text):
        raise RepositoryDataError("xml_structure")
    return int(text)


def _checksum(entry: _Entry, field: str) -> tuple[str, str]:
    attributes, text = _valid_text(entry, field)
    algorithm = CHECKSUM_ALGORITHMS.get(attributes.get("type", ""))
    if algorithm is None:
        raise RepositoryDataError("checksum")
    if len(text) != algorithm[1] or not _HEX.fullmatch(text):
        raise RepositoryDataError("checksum")
    return attributes["type"], text.lower()


def _entries(content: bytes, data_type: str, *, eager: bool) -> list[_Entry]:
    """The entries of `data_type` of a complete, safe `repomd.xml`."""
    handler = _RepomdHandler(data_type, eager=eager)
    parser = SafeXMLParser(
        handler,
        limits=XMLLimits(max_depth=REPOMD_MAX_DEPTH, max_elements=REPOMD_MAX_ELEMENTS),
    )
    try:
        parser.feed(content)
        parser.close()
    except XMLSafetyError as exc:
        category: RepositoryFailureCategory = (
            "resource_limit" if exc.reason == "resource_limit" else "xml_structure"
        )
        raise RepositoryDataError(category) from None
    return handler.entries


def _location(entry: _Entry) -> str:
    attributes, _, _ = _single(entry, "location")
    return validate_artifact_location(attributes.get("href", ""))


def _identity(
    entry: _Entry,
    location: str,
    *,
    max_compressed: int,
    max_open: int,
    max_ratio: int,
) -> ArtifactIdentity:
    checksum_type, checksum = _checksum(entry, "checksum")
    open_checksum_type, open_checksum = _checksum(entry, "open-checksum")
    size = _unsigned(entry, "size")
    open_size = _unsigned(entry, "open-size")
    timestamp = _unsigned(entry, "timestamp")

    if size == 0:
        raise RepositoryDataError("size")
    if size > max_compressed or open_size > max_open or open_size > size * max_ratio:
        raise RepositoryDataError("resource_limit")
    return ArtifactIdentity(
        location=location,
        checksum_type=checksum_type,
        checksum=checksum,
        open_checksum_type=open_checksum_type,
        open_checksum=open_checksum,
        size=size,
        open_size=open_size,
        timestamp=timestamp,
    )


DataType = Literal["updateinfo", "primary"]
"""The data types that the shared repository rules define (Consumers)."""

# Compressed size, open size, and ratio limits of each data type.
_SIZE_LIMITS: Final[frozendict[DataType, tuple[int, int, int]]] = frozendict(
    {
        "updateinfo": (
            UPDATEINFO_MAX_COMPRESSED_BYTES,
            UPDATEINFO_MAX_OPEN_BYTES,
            UPDATEINFO_MAX_RATIO,
        ),
        "primary": (
            PRIMARY_MAX_COMPRESSED_BYTES,
            PRIMARY_MAX_OPEN_BYTES,
            PRIMARY_MAX_RATIO,
        ),
    }
)


def parse_repomd(content: bytes, data_type: DataType) -> ArtifactIdentity | None:
    """Validate a complete `repomd.xml` and return the identity of its
    `data_type` entry.

    Returns `None` when the document has no `data` child of that type in
    the repomd namespace; its meaning is the consumer's (No entry). Raises
    `RepositoryDataError` for a document that is not complete, safe XML
    within the repomd limits (`xml_structure`, `resource_limit`), for a
    root other than `repomd` in the exact namespace or more than one entry
    of the type (`xml_structure`), and for a missing, duplicate, empty, or
    malformed consumed field: location (`unsafe_path`), checksums
    (`checksum`), sizes and timestamp (`xml_structure`), or sizes outside
    the limits of the data type (`size` for a zero compressed size,
    `resource_limit` otherwise). Every compression row is accepted; the
    location selects it (`artifact_compression()`). Unknown non-consumed
    elements and attributes are ignored.
    """
    entries = _entries(content, data_type, eager=True)
    if not entries:
        return None
    if len(entries) > 1:
        raise RepositoryDataError("xml_structure")
    entry = entries[0]
    max_compressed, max_open, max_ratio = _SIZE_LIMITS[data_type]
    return _identity(
        entry,
        _location(entry),
        max_compressed=max_compressed,
        max_open=max_open,
        max_ratio=max_ratio,
    )


_GZIP_SUFFIX: Final = ".gz"


def parse_pool_repomd(content: bytes) -> ArtifactIdentity | NonGzipPrimary:
    """Validate a pool's complete `repomd.xml` and return its primary
    identity (Product GA Evidence > Pool Examination, Metadata).

    The document must have exactly one `data` child of type `primary` in
    the repomd namespace; zero or several fail (`xml_structure`). The entry
    must have exactly one `location` (`xml_structure`) whose `href` is a
    safe artifact location (`unsafe_path`). An `href` that does not end
    with `.gz` returns `NonGzipPrimary` without validating the entry's
    other fields: the IBS pool examination reads only gzip primaries.
    Otherwise the fields are validated as by `parse_repomd()` with the
    primary size limits. Document-level failures are those of
    `parse_repomd()`.
    """
    entries = _entries(content, "primary", eager=False)
    if len(entries) != 1:
        raise RepositoryDataError("xml_structure")
    entry = entries[0]
    location = _location(entry)
    if not location.endswith(_GZIP_SUFFIX):
        return NonGzipPrimary()
    _valid_text(entry, "location")
    return _identity(
        entry,
        location,
        max_compressed=PRIMARY_MAX_COMPRESSED_BYTES,
        max_open=PRIMARY_MAX_OPEN_BYTES,
        max_ratio=PRIMARY_MAX_RATIO,
    )
