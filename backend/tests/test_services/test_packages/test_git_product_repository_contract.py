"""Contract tests for the zstd Product repositories of Git tracks.

Contract under test: docs/features/integrations/product-repository-downloads.md
(HTTP and Redirect Contract; Repomd Contract with Checksums, the `sha512`
row, and Compression, the zstd row; Resource and XML Safety, the Zstandard
window and the primary and updateinfo rows; Updateinfo Document; Primary
Document; External Contract Verification Status, 2026-12-29), verified
against the sanitized live captures of 2026-12-29 described in
`tests/support/ibs_download.py` (docs/conventions.md, External Integration
Contract Verification). Every consumed field is asserted for name,
namespace, cardinality, and format with the standard-library tree parser
(the fixtures are trusted); the boundary's own readers then run over the
same captures, served with the recorded live HTTP shapes.

Not observable live, and therefore covered by synthetic fixtures only
(`test_ibs_repository_zstd.py`): a frame with a declared content size, a
content checksum, a dictionary ID, a window over the limit, a second or
skippable frame, trailing bytes, and every hostile document.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any, Final

import httpx
import pytest

from app.services.packages.ibs_primary import PrimaryParser
from app.services.packages.ibs_product_download import (
    ProductReleaseMatch,
    ProductReleaseNoMatch,
    RequestSpacer,
)
from app.services.packages.ibs_repodata import (
    PRIMARY_MAX_COMPRESSED_BYTES,
    PRIMARY_MAX_OPEN_BYTES,
    UPDATEINFO_MAX_COMPRESSED_BYTES,
    UPDATEINFO_MAX_OPEN_BYTES,
    ZSTD_MAX_WINDOW_BYTES,
    ArtifactIdentity,
    DataType,
    artifact_compression,
    max_compressed_bytes,
    parse_repomd,
    qualify_pool_name,
)
from app.services.packages.ibs_repository_http import (
    COMPRESSION_ROWS,
    ArtifactSink,
    RepositoryHTTP,
    parse_zstd_frame_header,
)
from app.services.packages.ibs_updateinfo import UpdateinfoParser
from tests.support.ibs_download import (
    REDIRECT_HOST,
    REPOMD_NAMESPACE,
    TEST_BASE_URL,
    Artifact,
    DownloadServer,
    candidate,
    load_product_fixture,
    load_responses,
    observe,
    unread_response,
    xml_response,
    zstd_artifact,
    zstd_frame,
)
from tests.support.ibs_pool import (
    COMMON_NAMESPACE,
    RPM_NAMESPACE,
    load_pool_repomd_fixture,
    pool_path,
    pool_repomd,
    primary_data,
)

pytestmark = pytest.mark.unit

_NS: Final = f"{{{REPOMD_NAMESPACE}}}"
_COMMON: Final = f"{{{COMMON_NAMESPACE}}}"
_RPM: Final = f"{{{RPM_NAMESPACE}}}"
_REPOSITORIES: Final = ("sles_16_0", "mlm_server_5_1")
_DATA_TYPES: Final[tuple[DataType, ...]] = ("primary", "updateinfo")
_CONSUMED: Final = (
    "location",
    "checksum",
    "open-checksum",
    "size",
    "open-size",
    "timestamp",
)
_CANONICAL: Final = re.compile(r"0|[1-9][0-9]*")
_SEGMENT: Final = re.compile(r"[A-Za-z0-9._+-]+")
_SOURCE_RPM: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^-]*\.(src|nosrc)\.rpm")
_MEDIA_TYPE: Final = re.compile(r"([^/;\s]+/[^/;\s]+)(;.*)?")
_LIMITS: Final = {
    "primary": (PRIMARY_MAX_COMPRESSED_BYTES, PRIMARY_MAX_OPEN_BYTES),
    "updateinfo": (UPDATEINFO_MAX_COMPRESSED_BYTES, UPDATEINFO_MAX_OPEN_BYTES),
}
_KERNEL_CVE: Final = "CVE-2025-37916"
_UPDATEINFO_TIMESTAMP: Final = 1_797_802_973
"""The `timestamp` of the captured SLES 16.0 updateinfo entry."""
_KERNEL_ADVISORY: Final = "SUSE-SLES-16.0-113"
_EXCERPT_SOURCE_RPMS: Final = frozenset(
    {
        "avahi-0.8-160000.2.2.src.rpm",
        "avahi-glib2-0.8-160000.2.2.src.rpm",
        "curl-8.14.1-160000.2.2.src.rpm",
        "kernel-default-6.12.0-160000.26.1.nosrc.rpm",
        "kernel-source-6.12.0-160000.26.1.src.rpm",
        "rust1.90-1.90.0-160000.1.1.nosrc.rpm",
    }
)


def _products() -> dict[str, Any]:
    products: dict[str, Any] = load_responses()["products"]
    return products


def _base_media_type(value: str) -> str:
    match = _MEDIA_TYPE.fullmatch(value)
    assert match is not None, value
    return match[1].lower()


def _repomd(name: str) -> bytes:
    return load_product_fixture(f"repomd_product_{name}")


def _entry(name: str, data_type: str) -> ET.Element:
    root = ET.fromstring(_repomd(name))
    entries = [d for d in root.findall(f"{_NS}data") if d.get("type") == data_type]
    assert len(entries) == 1, data_type
    return entries[0]


def _child(entry: ET.Element, field: str) -> ET.Element:
    element = entry.find(f"{_NS}{field}")
    assert element is not None, field
    return element


def _recorded(name: str, data_type: str) -> dict[str, Any]:
    recorded: dict[str, Any] = _products()["artifacts"][f"{data_type}_{name}"]
    return recorded


# --- Repomd -------------------------------------------------------------------


@pytest.mark.parametrize("name", _REPOSITORIES)
def test_repomd_root_is_repomd_in_exact_namespace_within_limits(name: str) -> None:
    content = _repomd(name)
    root = ET.fromstring(content)

    def depth(element: ET.Element) -> int:
        return 1 + max((depth(child) for child in element), default=0)

    assert root.tag == f"{_NS}repomd"
    assert len(content) <= 64 * 1024
    assert depth(root) <= 16
    assert sum(1 for _ in root.iter()) <= 10_000
    assert b"<!DOCTYPE" not in content


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_entry_has_each_consumed_field_once_with_a_zstd_location(
    name: str, data_type: str
) -> None:
    entry = _entry(name, data_type)
    href = _child(entry, "location").get("href") or ""
    segments = href.split("/")

    for field in _CONSUMED:
        assert len(entry.findall(f"{_NS}{field}")) == 1, field
    assert segments[0] == "repodata"
    assert len(segments) == 2
    assert all(_SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments)
    assert href.endswith(f"-{data_type}.xml.zst")
    assert artifact_compression(href) == "zstd"


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_entry_checksums_are_sha512_of_exact_length(name: str, data_type: str) -> None:
    entry = _entry(name, data_type)
    for field in ("checksum", "open-checksum"):
        element = _child(entry, field)
        assert element.get("type") == "sha512"
        assert re.fullmatch(r"[0-9a-f]{128}", element.text or "")


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_entry_sizes_are_canonical_and_within_the_limits_of_the_type(
    name: str, data_type: str
) -> None:
    entry = _entry(name, data_type)
    values = {}
    for field in ("size", "open-size", "timestamp"):
        text = _child(entry, field).text or ""
        assert _CANONICAL.fullmatch(text), field
        values[field] = int(text)
    max_compressed, max_open = _LIMITS[data_type]

    assert 0 < values["size"] <= max_compressed
    assert values["open-size"] <= max_open
    assert values["open-size"] <= values["size"] * 100


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_boundary_parses_the_entry_identity(name: str, data_type: DataType) -> None:
    entry = _entry(name, data_type)

    assert parse_repomd(_repomd(name), data_type) == ArtifactIdentity(
        location=_child(entry, "location").get("href") or "",
        checksum_type="sha512",
        checksum=_child(entry, "checksum").text or "",
        open_checksum_type="sha512",
        open_checksum=_child(entry, "open-checksum").text or "",
        size=int(_child(entry, "size").text or ""),
        open_size=int(_child(entry, "open-size").text or ""),
        timestamp=int(_child(entry, "timestamp").text or ""),
    )


def test_boundary_reads_the_sha512_primary_of_the_ibs_zstd_pool_capture() -> None:
    identity = parse_repomd(load_pool_repomd_fixture("zstd"), "primary")

    assert identity is not None
    assert identity.checksum_type == "sha512"
    assert artifact_compression(identity.location) == "zstd"


# --- HTTP responses -------------------------------------------------------------


@pytest.mark.parametrize("name", _REPOSITORIES)
def test_repomd_response_is_200_with_accepted_media_type(name: str) -> None:
    response = _products()["repomd"][name]
    segments = qualify_pool_name(response["repo_name"])

    assert segments is not None
    assert response["url_path"] == (
        f"{pool_path(response['repo_name'])}/repodata/repomd.xml"
    )
    assert response["status"] == 200
    assert _base_media_type(response["content_type"]) in {"application/xml", "text/xml"}
    assert "content_encoding" not in response
    (length,) = response["content_length"]
    assert int(length) == len(_repomd(name))


@pytest.mark.parametrize("data_type", _DATA_TYPES)
def test_large_artifact_is_one_same_path_302_to_dist_then_application_zstd(
    data_type: str,
) -> None:
    redirect, final = _recorded("sles_16_0", data_type)["responses"]
    href = _child(_entry("sles_16_0", data_type), "location").get("href")
    root = pool_path(_products()["repomd"]["sles_16_0"]["repo_name"])

    assert redirect["url_path"] == f"{root}/{href}"
    assert redirect["status"] == 302
    assert redirect["location"] == f"https://{REDIRECT_HOST}{redirect['url_path']}"
    assert final["url_path"] == redirect["url_path"]
    assert final["status"] == 200
    assert final["content_type"] == "application/zstd"
    assert "content_encoding" not in final
    (length,) = final["content_length"]
    assert int(length) == int(_child(_entry("sles_16_0", data_type), "size").text or "")


@pytest.mark.parametrize("data_type", _DATA_TYPES)
def test_small_artifact_is_served_directly_as_application_x_download(
    data_type: str,
) -> None:
    (response,) = _recorded("mlm_server_5_1", data_type)["responses"]
    href = _child(_entry("mlm_server_5_1", data_type), "location").get("href") or ""

    assert response["status"] == 200
    assert response["content_type"] == (
        f'application/x-download;name="{href.removeprefix("repodata/")}"'
    )
    assert "content_encoding" not in response
    (length,) = response["content_length"]
    assert int(length) == int(
        _child(_entry("mlm_server_5_1", data_type), "size").text or ""
    )


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_recorded_media_types_belong_to_the_zstd_row(name: str, data_type: str) -> None:
    final = _recorded(name, data_type)["responses"][-1]

    assert _base_media_type(final["content_type"]) in (
        COMPRESSION_ROWS["zstd"].media_types
    )
    assert _base_media_type(final["content_type"]) not in (
        COMPRESSION_ROWS["gzip"].media_types
    )


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_recorded_artifact_matched_its_repomd_declaration_as_one_frame(
    name: str, data_type: str
) -> None:
    verification = _recorded(name, data_type)["verification"]
    entry = _entry(name, data_type)

    assert verification["checksum_type"] == "sha512"
    assert verification["compressed_bytes"] == int(_child(entry, "size").text or "")
    assert verification["open_bytes"] == int(_child(entry, "open-size").text or "")
    for flag in (
        "size_matches",
        "open_size_matches",
        "checksum_matches",
        "open_checksum_matches",
        "single_frame",
    ):
        assert verification[flag] is True, flag
    assert verification["trailing_bytes"] == 0


@pytest.mark.parametrize("data_type", _DATA_TYPES)
@pytest.mark.parametrize("name", _REPOSITORIES)
def test_recorded_frame_header_is_accepted_by_the_reader(
    name: str, data_type: str
) -> None:
    verification = _recorded(name, data_type)["verification"]
    header = parse_zstd_frame_header(bytes.fromhex(verification["frame_header"]))

    assert header is not None
    assert header.window_size == verification["window_bytes"] <= ZSTD_MAX_WINDOW_BYTES
    assert header.content_size is None
    assert not header.has_dictionary_id
    assert not header.reserved_bit
    assert not header.content_checksum


def test_live_frame_parameters_reproduce_the_recorded_header() -> None:
    header = _recorded("sles_16_0", "updateinfo")["verification"]["frame_header"]

    frame = zstd_frame(load_product_fixture("updateinfo_product_sles_16_0"))

    assert frame[:6] == bytes.fromhex(header)


# --- Documents ----------------------------------------------------------------


def test_updateinfo_excerpt_has_the_consumed_advisory_shape() -> None:
    root = ET.fromstring(load_product_fixture("updateinfo_product_sles_16_0"))

    assert root.tag == "updates"
    for update in root:
        assert update.tag == "update"
        assert update.get("status") == "stable"
        assert update.get("type") in {"security", "recommended"}
        (issued,) = update.findall("issued")
        assert _CANONICAL.fullmatch(issued.get("date") or "")
        assert len(update.findall("id")) == 1
        assert len(update.findall("references")) == 1
        assert len(update.findall("pkglist")) == 1
        for package in update.iter("package"):
            if package.get("arch") in {"src", "nosrc"}:
                arch = package.get("arch")
                assert package.get("src") == (
                    f"{arch}/{package.get('name')}-{package.get('version')}"
                    f"-{package.get('release')}.{arch}.rpm"
                )


def test_primary_excerpt_has_one_valid_sourcerpm_per_binary_entry() -> None:
    root = ET.fromstring(load_product_fixture("primary_product_sles_16_0"))

    assert root.tag == f"{_COMMON}metadata"
    assert root.get("packages") == str(len(root))
    for package in root:
        assert package.tag == f"{_COMMON}package"
        (arch,) = package.findall(f"{_COMMON}arch")
        assert arch.text not in {"src", "nosrc"}
        (format_,) = package.findall(f"{_COMMON}format")
        (sourcerpm,) = format_.findall(f"{_RPM}sourcerpm")
        assert _SOURCE_RPM.fullmatch(sourcerpm.text or "")


def _live_shaped(server: DownloadServer, root: str, item: Artifact) -> None:
    """Serve `item` as the SLES 16.0 capture: one same-path 302 to
    `dist.suse.de` as `text/xml`, then `application/zstd`."""
    source = f"https://download.example.test{root}/{item.href}"
    target = f"https://{REDIRECT_HOST}{root}/{item.href}"
    server.script(
        source,
        lambda _: unread_response(
            302, [("Location", target), ("Content-Type", "text/xml")], b""
        ),
    )
    server.script(
        target,
        lambda _: unread_response(
            200, [("Content-Type", "application/zstd")], item.compressed
        ),
    )


def _direct(server: DownloadServer, root: str, item: Artifact) -> None:
    """Serve `item` as the Multi-Linux Manager capture: directly, as
    `application/x-download` with a `name` parameter."""
    name = item.href.removeprefix("repodata/")
    server.script(
        f"https://download.example.test{root}/{item.href}",
        lambda _: unread_response(
            200,
            [("Content-Type", f'application/x-download;name="{name}"')],
            item.compressed,
        ),
    )


_SHAPES: Final = {"redirect": _live_shaped, "direct": _direct}


def _repository(
    data_type: DataType, document: bytes, shape: str
) -> tuple[DownloadServer, str, Artifact]:
    """A fictional Product repository whose only `data_type` entry is the
    zstd-compressed excerpt, served in the recorded `shape`."""
    repo_name = "SUSE:Products:Example:16.0:x86_64"
    root = pool_path(repo_name)
    item = zstd_artifact(document, data_type=data_type, timestamp=_UPDATEINFO_TIMESTAMP)
    data = primary_data(item).replace('type="primary"', f'type="{data_type}"')
    server = DownloadServer()
    server.script(
        f"https://download.example.test{root}/repodata/repomd.xml",
        lambda _: xml_response(pool_repomd(data)),
    )
    _SHAPES[shape](server, root, item)
    return server, f"{TEST_BASE_URL}{root.removeprefix('/ibs')}", item


async def _read(
    server: DownloadServer,
    root: str,
    data_type: DataType,
    sink: Callable[[ArtifactIdentity], ArtifactSink[Any]],
) -> Any:
    async with server.client() as client:
        http = RepositoryHTTP(client, RequestSpacer())
        content = await http.fetch_repomd(root)
        assert content is not None
        identity = parse_repomd(content, data_type)
        assert identity is not None
        return await http.fetch_artifact(
            root,
            identity,
            sink(identity),
            max_compressed=max_compressed_bytes(data_type),
        )


@pytest.mark.parametrize("shape", sorted(_SHAPES))
async def test_boundary_reads_the_primary_excerpt(shape: str) -> None:
    document = load_product_fixture("primary_product_sles_16_0")
    server, root, _ = _repository("primary", document, shape)

    assert await _read(server, root, "primary", lambda _: PrimaryParser()) == (
        _EXCERPT_SOURCE_RPMS
    )


@pytest.mark.parametrize("shape", sorted(_SHAPES))
async def test_boundary_reads_the_updateinfo_excerpt(shape: str) -> None:
    document = load_product_fixture("updateinfo_product_sles_16_0")
    server, root, _ = _repository("updateinfo", document, shape)

    snapshot = await _read(
        server,
        root,
        "updateinfo",
        lambda identity: UpdateinfoParser(
            metadata_timestamp=identity.timestamp, cve_filter=frozenset({_KERNEL_CVE})
        ),
    )

    [match] = snapshot.matches(_KERNEL_CVE, "kernel-source")
    assert match.advisory_id == _KERNEL_ADVISORY
    assert snapshot.matches(_KERNEL_CVE, "kernel-default") != []
    # The stable security advisory with an empty `references` is invalid.
    assert snapshot.malformed_advisory_count == 1


async def test_update_repository_examination_matches_the_zstd_excerpt() -> None:
    """An IBS update repository reads a zstd `sha512` updateinfo too
    (ibs-product-release-detection.md, Accepted Limitations, Other
    compressions)."""
    document = load_product_fixture("updateinfo_product_sles_16_0")
    item = zstd_artifact(document, timestamp=_UPDATEINFO_TIMESTAMP)
    server = DownloadServer()
    server.add("SUSE:Updates:Example:16.0:x86_64", item)
    targets = [
        candidate(
            current=["SUSE:Updates:Example:16.0:x86_64"],
            cve_id=_KERNEL_CVE,
            package_name="kernel-source",
        ),
        candidate(
            current=["SUSE:Updates:Example:16.0:x86_64"],
            cve_id=_KERNEL_CVE,
            package_name="curl",
        ),
    ]

    async with httpx.AsyncClient(transport=server.transport()) as client:
        kernel, curl = await observe(client, *targets)

    assert isinstance(kernel, ProductReleaseMatch)
    assert kernel.advisory_id == _KERNEL_ADVISORY
    assert curl == ProductReleaseNoMatch()
