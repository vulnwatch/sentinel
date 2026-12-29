"""Contract tests for the anonymous IBS pool repository data.

Contract under test: docs/features/packages/ibs-product-release-detection.md
(Product GA Evidence > Pool Repositories and Pool Examination) and
docs/features/integrations/product-repository-downloads.md
(HTTP and Redirect Contract; Repomd Contract with Checksums; Resource and
XML Safety, primary rows; Primary Document; External Contract Verification
Status, 2026-12-16),
verified against the sanitized live captures described in
`tests/support/ibs_pool.py` (docs/conventions.md, External Integration
Contract Verification). Every consumed field is asserted for name,
namespace, nesting, cardinality, and format with the standard-library
tree parser (the fixtures are trusted); the last tests run the boundary's
own parsers over the same captures.

Not observable live, and therefore covered by synthetic fixtures only:
hostile documents, every resource ceiling, a repomd without or with
several `primary` entries, malformed or missing `sourcerpm` values, and
redirect shapes other than the same-path 302 (the specification permits
this).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Final
from urllib.parse import urlsplit

import pytest

from app.services.packages.ibs_primary import PrimaryParser
from app.services.packages.ibs_repodata import (
    ArtifactIdentity,
    NonGzipPrimary,
    parse_pool_repomd,
    qualify_pool_name,
)
from tests.support.ibs_download import REPOMD_NAMESPACE, load_responses
from tests.support.ibs_pool import (
    COMMON_NAMESPACE,
    LIBVPX_SOURCE_RPM,
    POOL_REPOMD_FIXTURES,
    POOL_REPOMD_GZIP,
    RPM_NAMESPACE,
    load_pool_repomd_fixture,
    load_primary_fixture,
    pool_path,
)

pytestmark = pytest.mark.unit

_NS: Final = f"{{{REPOMD_NAMESPACE}}}"
_COMMON: Final = f"{{{COMMON_NAMESPACE}}}"
_RPM: Final = f"{{{RPM_NAMESPACE}}}"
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
_HEX_LENGTH: Final = {"sha256": 64, "sha": 40}
_MEDIA_TYPE: Final = re.compile(r"([^/;\s]+/[^/;\s]+)(;.*)?")


def _base_media_type(value: str) -> str:
    match = _MEDIA_TYPE.fullmatch(value)
    assert match is not None, value
    return match[1].lower()


def _pools() -> dict[str, Any]:
    pools: dict[str, Any] = load_responses()["pools"]
    return pools


def _primary_entries(name: str) -> list[ET.Element]:
    root = ET.fromstring(load_pool_repomd_fixture(name))
    return [d for d in root.findall(f"{_NS}data") if d.get("type") == "primary"]


def _entry(name: str) -> ET.Element:
    (entry,) = _primary_entries(name)
    return entry


def _child(entry: ET.Element, field: str) -> ET.Element:
    element = entry.find(f"{_NS}{field}")
    assert element is not None, field
    return element


def _packages() -> list[ET.Element]:
    return list(ET.fromstring(load_primary_fixture()))


# --- Pool names and URLs -------------------------------------------------------


@pytest.mark.parametrize("kind", ["gzip", "zstd", "legacy_sha1", "absent"])
def test_recorded_pool_names_qualify_and_map_to_the_product_root(kind: str) -> None:
    response = _pools()["repomd"][kind]
    segments = qualify_pool_name(response["repo_name"])

    assert segments is not None
    assert len(segments) == 5
    assert response["url_path"] == (
        f"{pool_path(response['repo_name'])}/repodata/repomd.xml"
    )


# --- Repomd ------------------------------------------------------------------


@pytest.mark.parametrize("name", POOL_REPOMD_FIXTURES)
def test_pool_repomd_root_is_repomd_in_exact_namespace(name: str) -> None:
    root = ET.fromstring(load_pool_repomd_fixture(name))

    assert root.tag == f"{_NS}repomd"


@pytest.mark.parametrize("name", POOL_REPOMD_FIXTURES)
def test_pool_repomd_has_exactly_one_primary_entry_with_each_field_once(
    name: str,
) -> None:
    assert len(_primary_entries(name)) == 1
    children = Counter(child.tag for child in _entry(name))
    for field in _CONSUMED:
        assert children[f"{_NS}{field}"] == 1, field


@pytest.mark.parametrize("name", POOL_REPOMD_FIXTURES)
def test_pool_primary_location_is_a_safe_relative_repodata_path(name: str) -> None:
    href = _child(_entry(name), "location").get("href")
    assert href is not None
    segments = href.split("/")

    assert segments[0] == "repodata"
    assert len(segments) >= 2
    assert all(_SEGMENT.fullmatch(s) and s not in (".", "..") for s in segments)


@pytest.mark.parametrize("name", POOL_REPOMD_GZIP)
def test_gzip_pool_primary_location_ends_with_gz(name: str) -> None:
    assert (_child(_entry(name), "location").get("href") or "").endswith(".gz")


def test_zstd_pool_primary_location_is_not_gzip_and_uses_sha512() -> None:
    entry = _entry("zstd")

    assert (_child(entry, "location").get("href") or "").endswith(".xml.zst")
    # Not an accepted repomd checksum name: never validated for a non-gzip
    # primary.
    assert _child(entry, "checksum").get("type") == "sha512"
    assert _child(entry, "open-checksum").get("type") == "sha512"


@pytest.mark.parametrize("name", POOL_REPOMD_GZIP)
def test_gzip_pool_checksums_have_supported_algorithm_and_exact_length(
    name: str,
) -> None:
    entry = _entry(name)
    for field in ("checksum", "open-checksum"):
        element = _child(entry, field)
        algorithm = element.get("type")
        assert algorithm in _HEX_LENGTH
        assert re.fullmatch(
            rf"[0-9a-fA-F]{{{_HEX_LENGTH[algorithm]}}}", element.text or ""
        )


def test_gzip_pool_checksum_algorithms_cover_sha256_and_legacy_sha1() -> None:
    assert _child(_entry("gzip"), "checksum").get("type") == "sha256"
    assert _child(_entry("legacy_sha1"), "checksum").get("type") == "sha"


@pytest.mark.parametrize("name", POOL_REPOMD_GZIP)
def test_gzip_pool_sizes_and_timestamp_are_canonical_and_within_limits(
    name: str,
) -> None:
    entry = _entry(name)
    values = {}
    for field in ("size", "open-size", "timestamp"):
        text = _child(entry, field).text or ""
        assert _CANONICAL.fullmatch(text), field
        values[field] = int(text)

    assert 0 < values["size"] <= 32 * 1024 * 1024
    assert values["open-size"] <= 256 * 1024 * 1024
    assert values["open-size"] <= values["size"] * 100


@pytest.mark.parametrize("name", POOL_REPOMD_FIXTURES)
def test_pool_repomd_fits_the_transfer_and_xml_limits(name: str) -> None:
    content = load_pool_repomd_fixture(name)
    root = ET.fromstring(content)

    def depth(element: ET.Element) -> int:
        return 1 + max((depth(child) for child in element), default=0)

    assert len(content) <= 64 * 1024
    assert depth(root) <= 16
    assert sum(1 for _ in root.iter()) <= 10_000
    assert b"<!DOCTYPE" not in content


def test_boundary_parses_the_gzip_pool_repomd_identity() -> None:
    checksum = "5cef803011f6f2ca36da763ad331e0908839a21c7ae485ed3e11e55deb17d91b"

    assert parse_pool_repomd(load_pool_repomd_fixture("gzip")) == ArtifactIdentity(
        location=f"repodata/{checksum}-primary.xml.gz",
        checksum_type="sha256",
        checksum=checksum,
        open_checksum_type="sha256",
        open_checksum="bc158ec215672545006f29d84e9ec9ed42ef627734be41c016bb2f7425032078",
        size=1942787,
        open_size=14717649,
        timestamp=1746790405,
    )


def test_boundary_parses_the_legacy_sha1_pool_repomd_identity() -> None:
    assert parse_pool_repomd(load_pool_repomd_fixture("legacy_sha1")) == (
        ArtifactIdentity(
            location="repodata/primary.xml.gz",
            checksum_type="sha",
            checksum="479fa9e8a1989fd468897721ba4c390e9a19f07d",
            open_checksum_type="sha",
            open_checksum="1858a206c2927a6b3cd38fe8e6f05b866a2a5539",
            size=1045196,
            open_size=7550832,
            timestamp=1513010470,
        )
    )


def test_boundary_reads_the_zstd_pool_repomd_as_non_gzip() -> None:
    assert parse_pool_repomd(load_pool_repomd_fixture("zstd")) == NonGzipPrimary()


# --- HTTP responses -------------------------------------------------------------


@pytest.mark.parametrize("name", POOL_REPOMD_FIXTURES)
def test_pool_repomd_response_is_200_with_accepted_media_type(name: str) -> None:
    response = _pools()["repomd"][name]

    assert response["status"] == 200
    assert _base_media_type(response["content_type"]) in {"application/xml", "text/xml"}
    assert "content_encoding" not in response
    (length,) = response["content_length"]
    assert int(length) == len(load_pool_repomd_fixture(name))


def test_absent_pool_repomd_is_404() -> None:
    response = _pools()["repomd"]["absent"]

    assert response["status"] == 404
    assert _base_media_type(response["content_type"]) == "text/html"


@pytest.mark.parametrize("name", ["gzip", "legacy_sha1"])
def test_pool_primary_artifact_is_one_same_path_302_to_dist(name: str) -> None:
    redirect, final = _pools()["primary"][name]["responses"]
    location = urlsplit(redirect["location"])

    assert redirect["status"] == 302
    assert location.scheme == "https"
    assert location.netloc == "dist.suse.de"
    assert location.path == redirect["url_path"]
    assert not location.query
    assert not location.fragment
    assert final["status"] == 200
    assert final["url_path"] == redirect["url_path"]
    assert _base_media_type(final["content_type"]) == "application/x-gzip"
    assert "content_encoding" not in final


@pytest.mark.parametrize("name", ["gzip", "legacy_sha1"])
def test_downloaded_pool_primary_matched_repomd_sizes_and_checksums(name: str) -> None:
    recorded = _pools()["primary"][name]
    verification = recorded["verification"]
    identity = parse_pool_repomd(load_pool_repomd_fixture(name))

    assert isinstance(identity, ArtifactIdentity)
    assert recorded["responses"][0]["url_path"].endswith(identity.location)
    assert verification == {
        **verification,
        "size_matches": True,
        "open_size_matches": True,
        "checksum_matches": True,
        "open_checksum_matches": True,
        "gzip_magic": "1f8b",
        "single_member": True,
        "root": f"{_COMMON}metadata",
        "depth": 5,
        "binary_entries_without_sourcerpm": 0,
        "source_rpm_names_matching_contract": True,
    }
    assert verification["compressed_bytes"] == identity.size
    assert verification["open_bytes"] == identity.open_size
    assert verification["packages_attribute"] == verification["package_entries"]
    assert verification["elements"] <= 2_000_000
    assert verification["package_entries"] <= 100_000
    (length,) = recorded["responses"][-1]["content_length"]
    assert int(length) == verification["compressed_bytes"]


# --- Primary document -------------------------------------------------------------


def test_primary_root_is_metadata_in_common_namespace_with_package_count() -> None:
    content = load_primary_fixture()
    root = ET.fromstring(content)

    assert root.tag == f"{_COMMON}metadata"
    assert root.get("packages") == str(len(root))
    assert content.startswith(
        b'<?xml version="1.0" encoding="UTF-8"?>\n<metadata'
        b' xmlns="http://linux.duke.edu/metadata/common"'
        b' xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="16">\n'
    )


def test_every_root_child_is_a_common_package_with_one_arch() -> None:
    packages = _packages()

    assert len(packages) == 16
    for package in packages:
        assert package.tag == f"{_COMMON}package"
        assert len(package.findall(f"{_COMMON}arch")) == 1


def test_binary_entries_have_one_format_with_one_rpm_sourcerpm() -> None:
    for package in _packages():
        assert package.findtext(f"{_COMMON}arch") not in ("src", "nosrc")
        (format_,) = package.findall(f"{_COMMON}format")
        (sourcerpm,) = format_.findall(f"{_RPM}sourcerpm")
        value = sourcerpm.text or ""
        assert 1 <= len(value) <= 255
        assert value.isascii()
        assert _SOURCE_RPM.fullmatch(value)
        assert list(sourcerpm) == []


def test_representative_entries_are_present() -> None:
    by_name = {
        package.findtext(f"{_COMMON}name"): package.findtext(
            f"{_COMMON}format/{_RPM}sourcerpm"
        )
        for package in _packages()
    }
    arches = Counter(package.findtext(f"{_COMMON}arch") for package in _packages())

    assert by_name["libvpx7"] == by_name["libvpx-devel"] == LIBVPX_SOURCE_RPM
    assert any(value.endswith(".nosrc.rpm") for value in by_name.values() if value)
    assert arches["noarch"] >= 2
    releases = {
        value.rsplit("-", 1)[1].split(".")[0] for value in by_name.values() if value
    }
    assert {"150000", "150200", "150400", "150600", "150700"} <= releases


def test_primary_fixture_carries_only_fictional_identifiers() -> None:
    content = load_primary_fixture()

    for package in _packages():
        assert (
            package.findtext(f"{_COMMON}packager") == "https://packager.example.test/"
        )
        assert package.findtext(f"{_COMMON}url") == "https://project.example.test/"
        assert (
            package.findtext(f"{_COMMON}format/{_RPM}buildhost") == "build.example.test"
        )
    assert re.search(rb"[\w.+-]+@(?!example\.invalid)[\w-]+\.", content) is None


def test_boundary_parser_returns_the_source_rpms_of_the_fixture() -> None:
    parser = PrimaryParser()
    parser.feed(load_primary_fixture())

    contents = parser.close()

    expected = {
        package.findtext(f"{_COMMON}format/{_RPM}sourcerpm") for package in _packages()
    }
    assert contents == expected
    assert LIBVPX_SOURCE_RPM in contents
    assert "kernel-firmware-nvidia-gsp-G06-525.116.04-150500.1.1.nosrc.rpm" in contents
    # GeoIP and GeoIP-data, libvpx7 and libvpx-devel share their builds.
    assert len(contents) == 14
