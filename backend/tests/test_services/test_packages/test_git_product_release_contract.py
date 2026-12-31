"""Contract tests for the Product repositories that the Git Product release
detector reads, over the sanitized live captures of 2026-12-29.

Contract under test: docs/features/packages/git-product-release-detection.md
(Repository Examination: no `updateinfo` entry is complete without an
advisory; Advisory Evidence; Shipped Build Evidence; External Contract
Verification Status) and
docs/features/integrations/product-repository-downloads.md (Repomd
Contract; Primary Document; Updateinfo Document), verified against the
captures described in `tests/support/ibs_download.py` and
`responses.json` (`products`): the SUSE Linux Enterprise Base Container
Images 16.0 x86_64 `repomd.xml` (as served: `primary` but no `updateinfo`
entry) and a reduced excerpt of its `primary`, and the three `libsodium`
advisories of the SUSE Linux Enterprise Server 16.0 x86_64 `updateinfo`
(docs/conventions.md, External Integration Contract Verification). Every
consumed field is asserted with the standard-library tree parser (the
fixtures are trusted); the detector's own examinations and decisions then
run over the same captures, served with the recorded live HTTP shapes.

The captured case is the shipped build evidence of the specification: the
Container Images ship the build of `libsodium` that a `recommended`
advisory of the Server published after the two security advisories that
fixed `CVE-2025-15444` and `CVE-2025-69277`, whose own builds they no
longer ship.

The package header captures of 2026-12-31
(`tests/fixtures/ibs_download/package_headers.json` and the two
`package_header_sles_16_0_apache2_*.bin` files: the lead and both headers
of the first and the latest `apache2` build of the Server, with reduced
changelog text that keeps the consumed tags and the CVE references) are
the shipped changelog evidence (Shipped Changelog Evidence; External
Contract Verification Status, Example of the work item): their consumed
fields are read independently with `struct`, then replayed in the
recorded 302-then-206 shape and in the direct 206 `application/x-download`
shape, which the verification also observed but whose exact headers the
capture does not record, through `GitProductExaminations` and the
decision, with a reduced `primary` built from the recorded locations and
the fixture header ranges.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any, Final

import httpx
import pytest

from app.services.packages.git_product_release_evidence import (
    AdvisoryEvidence,
    NoEvidence,
    ShippedBuildEvidence,
    ShippedChangelogEvidence,
    SiblingProduct,
    evaluate_advisory,
    evaluate_shipped_build,
    evaluate_shipped_changelog,
)
from app.services.packages.git_product_repositories import (
    GitProductExaminations,
    HeaderResult,
    PrimaryResult,
    UpdateinfoResult,
    qualify_product_repository,
    source_package_name,
)
from app.services.packages.ibs_primary import is_package_location
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_repodata import (
    PACKAGE_HEADER_MAX_BYTES,
    artifact_compression,
    parse_repomd,
)
from app.services.packages.ibs_repository_http import PACKAGE_HEADER_MEDIA_TYPES
from app.services.packages.rpm_header import parse_package_header
from tests.support.git_product_release import ProductServer
from tests.support.ibs_download import (
    FIXTURE_DIR,
    REDIRECT_HOST,
    REPOMD_NAMESPACE,
    TEST_BASE_URL,
    load_product_fixture,
    load_responses,
    unread_response,
)
from tests.support.ibs_pool import COMMON_NAMESPACE, RPM_NAMESPACE, primary_document
from tests.support.rpm_headers import header_entry

pytestmark = pytest.mark.unit

_BCI: Final = "SUSE:Products:SLE-BCI:16.0:x86_64"
_SLES: Final = "SUSE:Products:SLE-Product-SLES:16.0:x86_64"
_PACKAGE: Final = "libsodium"
_FIRST_CVE: Final = "CVE-2025-15444"
_SECOND_CVE: Final = "CVE-2025-69277"
_SHIPPED: Final = "libsodium-1.0.22-160000.1.1.src.rpm"
_PUBLISHER: Final = "SUSE-SLES-16.0-1012"
_OCCURRENCE: Final = uuid.UUID(int=1)
_SOURCE_RPM: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^-]*\.(src|nosrc)\.rpm")


def _products() -> dict[str, Any]:
    products: dict[str, Any] = load_responses()["products"]
    return products


class TestBciRepomd:
    def test_repomd_has_a_zstd_sha512_primary_and_no_updateinfo(self) -> None:
        content = load_product_fixture("repomd_product_bci_16_0")
        root = ET.fromstring(content)
        ns = f"{{{REPOMD_NAMESPACE}}}"
        types = [data.get("type") for data in root.findall(f"{ns}data")]

        assert root.tag == f"{ns}repomd"
        assert types == _products()["repomd"]["bci_16_0"]["data_types"]
        assert "updateinfo" not in types
        (primary,) = [
            d for d in root.findall(f"{ns}data") if d.get("type") == "primary"
        ]
        assert primary.findtext(f"{ns}checksum") is not None
        assert {
            primary.find(f"{ns}checksum").get("type"),  # type: ignore[union-attr]
            primary.find(f"{ns}open-checksum").get("type"),  # type: ignore[union-attr]
        } == {"sha512"}

        identity = parse_repomd(content, "primary")
        assert identity is not None
        assert artifact_compression(identity.location) == "zstd"
        assert (
            identity.size
            == _products()["artifacts"]["primary_bci_16_0"]["verification"][
                "compressed_bytes"
            ]
        )
        assert parse_repomd(content, "updateinfo") is None

    def test_recorded_http_shapes(self) -> None:
        repomd = _products()["repomd"]["bci_16_0"]
        redirect, final = _products()["artifacts"]["primary_bci_16_0"]["responses"]

        assert repomd["status"] == 200
        assert repomd["content_type"] == 'application/xml;name="repomd.xml"'
        assert redirect["status"] == 302
        assert redirect["location"] == f"https://{REDIRECT_HOST}{redirect['url_path']}"
        assert final["status"] == 200
        assert final["content_type"] == "application/zstd"
        verification = _products()["artifacts"]["primary_bci_16_0"]["verification"]
        assert verification["frame_header"] == "28b52ffd0060"
        assert verification["single_frame"] is True
        assert verification["trailing_bytes"] == 0
        assert verification["source_entries"] == 0
        assert all(
            verification[key]
            for key in (
                "size_matches",
                "open_size_matches",
                "checksum_matches",
                "open_checksum_matches",
            )
        )


class TestBciPrimary:
    def test_every_binary_entry_has_one_valid_source_rpm(self) -> None:
        root = ET.fromstring(load_product_fixture("primary_product_bci_16_0"))
        common, rpm = f"{{{COMMON_NAMESPACE}}}", f"{{{RPM_NAMESPACE}}}"
        packages = root.findall(f"{common}package")

        assert root.tag == f"{common}metadata"
        assert root.get("packages") == str(len(packages))
        sourcerpms = set()
        for package in packages:
            (arch,) = package.findall(f"{common}arch")
            assert arch.text not in {"src", "nosrc"}
            (format_,) = package.findall(f"{common}format")
            (sourcerpm,) = format_.findall(f"{rpm}sourcerpm")
            assert sourcerpm.text is not None
            assert _SOURCE_RPM.fullmatch(sourcerpm.text)
            sourcerpms.add(sourcerpm.text)
        assert _SHIPPED in sourcerpms


class TestServerAdvisories:
    def test_two_security_advisories_and_a_later_recommended_one(self) -> None:
        root = ET.fromstring(
            load_product_fixture("updateinfo_product_sles_16_0_libsodium")
        )
        advisories = [
            (
                update.findtext("id"),
                update.get("type"),
                update.get("status"),
                int(update.find("issued").get("date")),  # type: ignore[arg-type,union-attr]
                sorted(
                    reference.get("id", "")
                    for reference in update.iter("reference")
                    if reference.get("type") == "cve"
                ),
                [
                    package.get("src")
                    for package in update.iter("package")
                    if package.get("arch") == "src"
                ],
            )
            for update in root
        ]

        assert advisories == [
            (
                "SUSE-SLES-16.0-413",
                "security",
                "stable",
                1_773_908_215,
                [_FIRST_CVE],
                ["src/libsodium-1.0.20-160000.3.1.src.rpm"],
            ),
            (
                "SUSE-SLES-16.0-649",
                "security",
                "stable",
                1_777_390_064,
                [_FIRST_CVE, _SECOND_CVE],
                ["src/libsodium-1.0.21-160000.1.1.src.rpm"],
            ),
            (
                _PUBLISHER,
                "recommended",
                "stable",
                1_782_114_854,
                [],
                [f"src/{_SHIPPED}"],
            ),
        ]


def _server() -> ProductServer:
    server = ProductServer()
    server.add(
        _SLES,
        updateinfo=load_product_fixture("updateinfo_product_sles_16_0_libsodium"),
    )
    server.add(_BCI, primary=load_product_fixture("primary_product_bci_16_0"))
    return server


_SIBLINGS: Final = tuple(
    sorted(
        (
            SiblingProduct("cpe:/o:suse:sles:16.0", (_SLES,)),
            SiblingProduct("cpe:/o:suse:sle-bci:16.0", (_BCI,)),
        ),
        key=lambda sibling: sibling.cpe,
    )
)


class TestDecisionsOverTheCaptures:
    async def test_server_records_the_first_security_advisory(self) -> None:
        server = _server()
        async with (
            server.client() as client,
            GitProductExaminations(
                client,
                spacer=RequestSpacer(),
                package_filter=[_PACKAGE],
                base_url=TEST_BASE_URL,
            ) as examinations,
        ):
            outcome = await evaluate_advisory(
                examinations,
                occurrence_id=_OCCURRENCE,
                repositories=(_SLES,),
                cve_id=_FIRST_CVE,
                package_name=_PACKAGE,
            )

        assert outcome == AdvisoryEvidence(
            _SLES,
            datetime.fromtimestamp(1_773_908_215, UTC),
            "SUSE-SLES-16.0-413",
        )

    @pytest.mark.parametrize("cve_id", [_FIRST_CVE, _SECOND_CVE])
    async def test_container_images_record_the_shipped_build(self, cve_id: str) -> None:
        """No advisory of their own (no `updateinfo` entry), then the
        build of the recommended advisory, issued after either fix time."""
        server = _server()
        async with (
            server.client() as client,
            GitProductExaminations(
                client,
                spacer=RequestSpacer(),
                package_filter=[_PACKAGE],
                base_url=TEST_BASE_URL,
            ) as examinations,
        ):
            advisory = await evaluate_advisory(
                examinations,
                occurrence_id=_OCCURRENCE,
                repositories=(_BCI,),
                cve_id=cve_id,
                package_name=_PACKAGE,
            )
            shipped = await evaluate_shipped_build(
                examinations,
                occurrence_id=_OCCURRENCE,
                siblings=_SIBLINGS,
                repositories=(_BCI,),
                cve_id=cve_id,
                package_name=_PACKAGE,
            )
            updateinfo = await examinations.updateinfo(_BCI, requester=_OCCURRENCE)

        assert advisory == NoEvidence()
        assert shipped == ShippedBuildEvidence(_BCI, _PUBLISHER)
        assert isinstance(updateinfo, UpdateinfoResult)
        assert updateinfo.snapshot.advisories == ()


# --- Flavors (captures of 2026-12-30) ----------------------------------------

_KERNEL: Final = "kernel-source"
_KERNEL_CVE: Final = "CVE-2026-74690"
_CAPTURE_TIMESTAMP: Final = 1_798_675_200
"""2026-12-31T00:00:00Z, after every issued time of the flavor captures."""
_MICRO_6_1: Final = "SUSE:Products:SL-Micro:6.1:x86_64"
_EXTRAS_6_1: Final = "SUSE:Products:SL-Micro-Extras:6.1:x86_64"
_HA_16_0: Final = "SUSE:Products:SLE-Product-HA:16.0:x86_64"
_KERNEL_FIXTURES: Final = {
    _MICRO_6_1: "updateinfo_product_sl_micro_6_1_kernel",
    _EXTRAS_6_1: "updateinfo_product_sl_micro_extras_6_1_kernel",
    _HA_16_0: "updateinfo_product_sle_ha_16_0_kernel",
    _SLES: "updateinfo_product_sles_16_0_kernel",
}


def _flavors() -> dict[str, Any]:
    flavors: dict[str, Any] = _products()["flavors"]
    return flavors


def _source_entries(
    name: str,
) -> list[tuple[str, str, int, bool, list[tuple[str | None, ...]]]]:
    """(ID, type, issued, names the Ticket CVE, sorted source entries as
    (name, version, release, arch)) of each advisory of a capture."""
    root = ET.fromstring(load_product_fixture(name))
    return [
        (
            update.findtext("id") or "",
            update.get("type") or "",
            int(update.find("issued").get("date")),  # type: ignore[arg-type,union-attr]
            any(
                reference.get("type") == "cve" and reference.get("id") == _KERNEL_CVE
                for reference in update.iter("reference")
            ),
            sorted(
                (
                    package.get("name"),
                    package.get("version"),
                    package.get("release"),
                    package.get("arch"),
                )
                for package in update.iter("package")
                if package.get("arch") in {"src", "nosrc"}
            ),
        )
        for update in root
    ]


class TestFlavorAdvisories:
    """The consumed fields of the four captured `updateinfo` excerpts: the
    advisories of one kernel update carry one issued time in every
    Product, the package's entry only where the Product ships the package,
    and the flavors with the version and release of that entry."""

    def test_sl_micro_6_1_and_its_extras_share_the_update_times(self) -> None:
        micro = _source_entries(_KERNEL_FIXTURES[_MICRO_6_1])
        extras = _source_entries(_KERNEL_FIXTURES[_EXTRAS_6_1])

        assert [(a[0], a[1], a[2], a[3]) for a in micro] == [
            ("SUSE-SLE-Micro-6.1-kernel-759", "security", 1_793_729_478, False),
            ("SUSE-SLE-Micro-6.1-kernel-798", "security", 1_795_602_565, True),
        ]
        assert [(a[0], a[1], a[2], a[3]) for a in extras] == [
            ("SUSE-SLE-Micro-Extras-6.1-kernel-759", "security", 1_793_729_478, False),
            ("SUSE-SLE-Micro-Extras-6.1-kernel-798", "security", 1_795_602_565, True),
        ]
        fix = {a[0]: a[4] for a in micro}["SUSE-SLE-Micro-6.1-kernel-798"]
        assert (_KERNEL, "6.4.0", "159998.56.1", "src") in fix
        flavors = {a[0]: a[4] for a in extras}["SUSE-SLE-Micro-Extras-6.1-kernel-798"]
        assert flavors == [
            ("kernel-obs-build", "6.4.0", "159998.56.1", "src"),
            ("kernel-syms", "6.4.0", "159998.56.1", "src"),
        ]
        # The flavors of Extras appear in no advisory of SL Micro itself.
        assert not {name for name, *_ in flavors} & {e[0] for a in micro for e in a[4]}

    def test_server_lists_the_flavor_that_ha_ships(self) -> None:
        (server,) = _source_entries(_KERNEL_FIXTURES[_SLES])
        (ha,) = _source_entries(_KERNEL_FIXTURES[_HA_16_0])

        assert server[:4] == ("SUSE-SLES-16.0-2069", "security", 1_794_237_940, True)
        assert ha[:4] == ("SUSE-SLES-HA-16.0-2069", "security", 1_794_237_940, True)
        assert ha[4] == [("kernel-default", "6.12.0", "160000.41.1", "nosrc")]
        assert ("kernel-default", "6.12.0", "160000.41.1", "nosrc") in server[4]
        assert (_KERNEL, "6.12.0", "160000.41.1", "src") in server[4]
        # `kernel-default-base` has another release: not a build of the update.
        assert any(
            e[0] == "kernel-default-base" and e[2] != "160000.41.1" for e in server[4]
        )

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            (
                "primary_product_sl_micro_extras_6_1",
                {
                    "kernel-obs-build-6.4.0-159998.56.1.src.rpm",
                    "kernel-syms-6.4.0-159998.55.1.src.rpm",
                    "kernel-syms-6.4.0-159998.56.1.src.rpm",
                },
            ),
            (
                "primary_product_sle_ha_16_0",
                {"kernel-default-6.12.0-160000.41.1.nosrc.rpm"},
            ),
        ],
    )
    def test_primaries_ship_only_flavor_builds(
        self, name: str, expected: set[str]
    ) -> None:
        root = ET.fromstring(load_product_fixture(name))
        common, rpm = f"{{{COMMON_NAMESPACE}}}", f"{{{RPM_NAMESPACE}}}"
        packages = root.findall(f"{common}package")
        sourcerpms = set()
        for package in packages:
            (arch,) = package.findall(f"{common}arch")
            assert arch.text not in {"src", "nosrc"}
            (format_,) = package.findall(f"{common}format")
            (sourcerpm,) = format_.findall(f"{rpm}sourcerpm")
            assert sourcerpm.text is not None
            assert _SOURCE_RPM.fullmatch(sourcerpm.text)
            sourcerpms.add(sourcerpm.text)

        assert root.get("packages") == str(len(packages))
        assert sourcerpms == expected
        assert not any(source.startswith(f"{_KERNEL}-") for source in sourcerpms)

    def test_recorded_http_shapes(self) -> None:
        flavors = _flavors()

        assert flavors["captured_at"] == "2026-12-30"
        for repomd in flavors["repomd"].values():
            assert repomd["status"] == 200
            assert repomd["content_type"] == 'application/xml;name="repomd.xml"'
        for name, item in flavors["artifacts"].items():
            *redirect, final = item["responses"]
            if name.startswith("updateinfo_"):
                (hop,) = redirect
                assert hop["status"] == 302
                assert hop["location"] == f"https://{REDIRECT_HOST}{hop['url_path']}"
                assert final["content_type"] == "application/zstd"
            else:
                assert redirect == []
                assert final["content_type"].startswith("application/x-download;")
            assert final["status"] == 200
            verification = item["verification"]
            assert verification["checksum_type"] == "sha512"
            assert verification["frame_header"] == "28b52ffd0060"
            assert verification["single_frame"] is True
            assert verification["trailing_bytes"] == 0
            assert all(
                verification[key]
                for key in (
                    "size_matches",
                    "open_size_matches",
                    "checksum_matches",
                    "open_checksum_matches",
                )
            )


def _kernel_server(*, extras_primary: bytes | None = None) -> ProductServer:
    server = ProductServer()
    for repository, fixture in _KERNEL_FIXTURES.items():
        primary = None
        if repository == _EXTRAS_6_1:
            primary = extras_primary or load_product_fixture(
                "primary_product_sl_micro_extras_6_1"
            )
        elif repository == _HA_16_0:
            primary = load_product_fixture("primary_product_sle_ha_16_0")
        server.add(
            repository,
            updateinfo=load_product_fixture(fixture),
            primary=primary,
            timestamp=_CAPTURE_TIMESTAMP,
        )
    return server


async def _kernel_decision(
    server: ProductServer, *, siblings: tuple[SiblingProduct, ...], own: str
) -> tuple[object, object]:
    async with (
        server.client() as client,
        GitProductExaminations(
            client,
            spacer=RequestSpacer(),
            package_filter=[_KERNEL],
            base_url=TEST_BASE_URL,
        ) as examinations,
    ):
        advisory = await evaluate_advisory(
            examinations,
            occurrence_id=_OCCURRENCE,
            repositories=(own,),
            cve_id=_KERNEL_CVE,
            package_name=_KERNEL,
        )
        shipped = await evaluate_shipped_build(
            examinations,
            occurrence_id=_OCCURRENCE,
            siblings=siblings,
            repositories=(own,),
            cve_id=_KERNEL_CVE,
            package_name=_KERNEL,
        )
    return advisory, shipped


class TestFlavorDecisionsOverTheCaptures:
    """The detector's examinations and decision over the flavor captures:
    the Products that ship the kernel only through its flavors record
    `shipped_build`, which they could not before."""

    async def test_extras_6_1_records_its_own_flavor_advisory(self) -> None:
        siblings = (
            SiblingProduct("cpe:/o:suse:sl-micro-extras:6.1", (_EXTRAS_6_1,)),
            SiblingProduct("cpe:/o:suse:sl-micro:6.1", (_MICRO_6_1,)),
        )

        advisory, shipped = await _kernel_decision(
            _kernel_server(), siblings=siblings, own=_EXTRAS_6_1
        )

        assert advisory == NoEvidence()
        assert shipped == ShippedBuildEvidence(
            _EXTRAS_6_1, "SUSE-SLE-Micro-Extras-6.1-kernel-798"
        )

    async def test_extras_6_1_build_before_the_fix_is_no_evidence(self) -> None:
        """Only the flavor build of the update before the fix: none."""
        siblings = (
            SiblingProduct("cpe:/o:suse:sl-micro-extras:6.1", (_EXTRAS_6_1,)),
            SiblingProduct("cpe:/o:suse:sl-micro:6.1", (_MICRO_6_1,)),
        )
        root = ET.fromstring(
            load_product_fixture("primary_product_sl_micro_extras_6_1")
        )
        common, rpm = f"{{{COMMON_NAMESPACE}}}", f"{{{RPM_NAMESPACE}}}"
        for package in root.findall(f"{common}package"):
            source = package.find(f"{common}format/{rpm}sourcerpm")
            assert source is not None
            if "159998.56.1" in (source.text or ""):
                root.remove(package)
        root.set("packages", str(len(root.findall(f"{common}package"))))

        _advisory, shipped = await _kernel_decision(
            _kernel_server(extras_primary=ET.tostring(root)),
            siblings=siblings,
            own=_EXTRAS_6_1,
        )

        assert shipped == NoEvidence()

    async def test_ha_16_0_records_the_server_advisory_that_lists_the_flavor(
        self,
    ) -> None:
        """HA 16.0 and the Server: the CPE order puts HA first, and both
        advisories list the shipped flavor build at one issued time; the
        lexically smallest ID is the context."""
        siblings = tuple(
            sorted(
                (
                    SiblingProduct("cpe:/o:suse:sle-ha:16:16.0", (_HA_16_0,)),
                    SiblingProduct("cpe:/o:suse:sles:16:16.0:server", (_SLES,)),
                ),
                key=lambda sibling: sibling.cpe,
            )
        )

        advisory, shipped = await _kernel_decision(
            _kernel_server(), siblings=siblings, own=_HA_16_0
        )

        assert advisory == NoEvidence()
        assert shipped == ShippedBuildEvidence(_HA_16_0, "SUSE-SLES-16.0-2069")


# --- Package headers (captures of 2026-12-31) --------------------------------

_APACHE: Final = "apache2"
_APACHE_CVES: Final = ("CVE-2024-38474", "CVE-2024-38475")
_UNNAMED_CVE: Final = "CVE-2026-0001"
"""A CVE that neither captured changelog names."""


def _headers() -> dict[str, Any]:
    recorded: dict[str, Any] = json.loads(
        (FIXTURE_DIR / "package_headers.json").read_text(encoding="utf-8")
    )
    return recorded


def _captured(name: str) -> tuple[dict[str, Any], bytes]:
    recorded = _headers()["headers"][name]
    return recorded, (FIXTURE_DIR / f"package_header_{name}.bin").read_bytes()


def _response_lines(recorded: dict[str, Any]) -> list[tuple[str, dict[str, list[str]]]]:
    """Each recorded response as its status line and its header fields
    (lowercase names, every value)."""
    parsed = []
    for line in recorded["live"]["responses"]:
        status, *fields = (part.strip() for part in line.split(" | "))
        headers: dict[str, list[str]] = {}
        for item in fields:
            key, _, value = item.partition(": ")
            headers.setdefault(key.lower(), []).append(value)
        parsed.append((status, headers))
    return parsed


def _tags(
    data: bytes, offset: int
) -> tuple[dict[int, tuple[int, int, int]], bytes, int]:
    """An independent reading of one header: tag -> (type, offset, count),
    the data store, and the end offset."""
    magic, count, size = struct.unpack_from(">4s4xII", data, offset)
    assert magic == b"\x8e\xad\xe8\x01"
    index = offset + 16
    tags = {}
    for number in range(count):
        tag, kind, position, items = struct.unpack_from(
            ">IIII", data, index + 16 * number
        )
        assert tag not in tags
        tags[tag] = (kind, position, items)
    store_start = index + 16 * count
    return tags, data[store_start : store_start + size], store_start + size


def _strings(store: bytes, position: int, count: int) -> list[bytes]:
    values = []
    for _ in range(count):
        end = store.index(b"\x00", position)
        values.append(store[position:end])
        position = end + 1
    return values


_CAPTURES: Final = ("sles_16_0_apache2_ga", "sles_16_0_apache2_latest")


class TestPackageHeaderCaptures:
    """The consumed fields of the two sanitized `apache2` package headers
    of SUSE Linux Enterprise Server 16.0 x86_64 and of their recorded
    responses (product-repository-downloads.md, Primary Document, Package
    Header, External Contract Verification Status)."""

    def test_provenance(self) -> None:
        recorded = _headers()

        assert recorded["captured_at"] == "2026-12-31"
        assert sorted(recorded["headers"]) == sorted(_CAPTURES)

    @pytest.mark.parametrize("name", _CAPTURES)
    def test_recorded_entry_has_a_valid_header_location(self, name: str) -> None:
        recorded, _ = _captured(name)
        start, end = recorded["live"]["header_range"]

        assert recorded["repository"] == _SLES
        assert qualify_product_repository(_SLES) is not None
        assert is_package_location(recorded["location"])
        assert source_package_name(recorded["source_rpm"]) == _APACHE
        assert start in {4504, 5608}
        assert 112 <= start < end <= PACKAGE_HEADER_MAX_BYTES

    @pytest.mark.parametrize("name", _CAPTURES)
    def test_recorded_responses_are_one_same_path_302_then_206(self, name: str) -> None:
        recorded, _ = _captured(name)
        _, end = recorded["live"]["header_range"]
        (redirect_status, redirect), (final_status, final) = _response_lines(recorded)
        root = "/ibs/" + "/".join(_SLES.split(":")) + "/product"

        assert redirect_status.split()[1] == "302"
        assert redirect["location"] == [
            f"https://{REDIRECT_HOST}{root}/{recorded['location']}"
        ]
        assert redirect["content-length"] == ["0"]
        assert final_status.split()[1] == "206"
        assert final["content-type"] == ["application/x-rpm"]
        assert final["content-type"][0] in PACKAGE_HEADER_MEDIA_TYPES
        assert "content-encoding" not in final
        assert final["content-length"] == [str(end)]
        (content_range,) = final["content-range"]
        first, _, total = content_range.removeprefix("bytes ").partition("/")
        assert first == f"0-{end - 1}"
        assert int(total) >= end

    @pytest.mark.parametrize("name", _CAPTURES)
    def test_header_structure_and_consumed_tags(self, name: str) -> None:
        recorded, data = _captured(name)
        start, end = recorded["fixture"]["header_range"]

        assert len(data) == end
        assert data[:4] == b"\xed\xab\xee\xdb"
        assert data[4] == 3
        signature, signature_store, signature_end = _tags(data, 96)
        assert signature_end + (-signature_end % 8) == start
        main, main_store, main_end = _tags(data, start)
        assert main_end == end
        # The SHA-256 header digest: one lowercase hexadecimal string.
        kind, position, count = signature[273]
        assert (kind, count) == (6, 1)
        (digest,) = _strings(signature_store, position, 1)
        assert re.fullmatch(rb"[0-9a-f]{64}", digest)
        assert digest.decode() == hashlib.sha256(data[start:end]).hexdigest()
        # SOURCERPM equals the entry; CHANGELOGTEXT is a string array.
        kind, position, count = main[1044]
        assert (kind, count) == (6, 1)
        assert _strings(main_store, position, 1) == [recorded["source_rpm"].encode()]
        kind, position, count = main[1082]
        assert kind == 8
        assert count == recorded["fixture"]["changelog_entries"]
        entries = _strings(main_store, position, count)
        for cve in recorded["kept_cves"]:
            assert any(cve.encode() in entry for entry in entries)
        assert not any(_UNNAMED_CVE.encode() in entry for entry in entries)

    @pytest.mark.parametrize("name", _CAPTURES)
    def test_boundary_parses_the_capture(self, name: str) -> None:
        recorded, data = _captured(name)
        start, end = recorded["fixture"]["header_range"]

        entries = parse_package_header(
            data, start=start, end=end, source_rpm=recorded["source_rpm"]
        )

        assert len(entries) == recorded["fixture"]["changelog_entries"]


def _redirected_shape(server: ProductServer, name: str) -> None:
    """The recorded responses of `name`: a same-path 302 from the front
    door, then HTTP 206 as `application/x-rpm` with the exact
    `Content-Range` (the total being the live package size)."""
    recorded, data = _captured(name)
    (_, final) = _response_lines(recorded)[1]
    total = final["content-range"][0].rpartition("/")[2]
    source = server.package_url(_SLES, recorded["location"])
    target = source.replace("download.example.test", REDIRECT_HOST, 1)
    # `unread_response` sets the recorded `Content-Length: 0`.
    server.script(
        source,
        lambda _: unread_response(
            302, [("Location", target), ("Content-Type", "application/x-rpm")], b""
        ),
    )
    server.script(
        target,
        lambda _: unread_response(
            206,
            [
                ("Content-Range", f"bytes 0-{len(data) - 1}/{total}"),
                ("Content-Type", "application/x-rpm"),
            ],
            data,
        ),
    )


def _direct_shape(server: ProductServer, name: str) -> None:
    """HTTP 206 directly from the front door as `application/x-download`
    with a `name` parameter, the other recorded shape (Package Header
    verification of 2026-12-31: 105 of 365 requests)."""
    recorded, data = _captured(name)
    file_name = recorded["location"].rpartition("/")[2]
    server.script(
        server.package_url(_SLES, recorded["location"]),
        lambda _: unread_response(
            206,
            [
                ("Content-Range", f"bytes 0-{len(data) - 1}/{len(data) + 100_000}"),
                ("Content-Type", f'application/x-download;name="{file_name}"'),
            ],
            data,
        ),
    )


_HEADER_SHAPES: Final = {"redirect": _redirected_shape, "direct": _direct_shape}


def _apache_server(shape: str) -> ProductServer:
    """The SLES 16.0 repository with a reduced `primary` of the two
    captured builds (their recorded locations and the fixture header
    ranges) and their headers served in `shape`."""
    entries = []
    for name in _CAPTURES:
        recorded, _ = _captured(name)
        start, end = recorded["fixture"]["header_range"]
        entries.append(
            header_entry(
                recorded["source_rpm"],
                name=_APACHE,
                location=recorded["location"],
                start=start,
                end=end,
            )
        )
    server = ProductServer()
    server.add(_SLES, primary=primary_document(*entries))
    for name in _CAPTURES:
        _HEADER_SHAPES[shape](server, name)
    return server


def _apache_examinations(client: httpx.AsyncClient) -> GitProductExaminations:
    return GitProductExaminations(
        client,
        spacer=RequestSpacer(),
        package_filter=[_APACHE],
        base_url=TEST_BASE_URL,
    )


class TestPackageHeaderDecisionsOverTheCaptures:
    @pytest.mark.parametrize("shape", sorted(_HEADER_SHAPES))
    async def test_examination_of_each_captured_header(self, shape: str) -> None:
        server = _apache_server(shape)
        async with (
            server.client() as client,
            _apache_examinations(client) as examinations,
        ):
            primary = await examinations.primary(_SLES, requester=_OCCURRENCE)
            results = [
                await examinations.package_header(
                    _SLES, _captured(name)[0]["source_rpm"], requester=_OCCURRENCE
                )
                for name in _CAPTURES
            ]
            failures = examinations.drain_new_failures()

        assert isinstance(primary, PrimaryResult)
        assert primary.by_name == {
            _APACHE: tuple(
                sorted(_captured(name)[0]["source_rpm"] for name in _CAPTURES)
            )
        }
        assert failures == []
        for result in results:
            assert isinstance(result, HeaderResult)
            assert set(_APACHE_CVES) <= result.cve_ids
            assert _UNNAMED_CVE not in result.cve_ids
        header_requests = [r for r in server.requests if r.url.path.endswith(".rpm")]
        for request in header_requests:
            assert request.headers["range"].startswith("bytes=0-")
        assert len(header_requests) == (4 if shape == "redirect" else 2)

    @pytest.mark.parametrize("shape", sorted(_HEADER_SHAPES))
    @pytest.mark.parametrize(
        ("cve_id", "expected"),
        [
            (_APACHE_CVES[0], ShippedChangelogEvidence(_SLES)),
            (_APACHE_CVES[1], ShippedChangelogEvidence(_SLES)),
            (_UNNAMED_CVE, NoEvidence()),
        ],
    )
    async def test_server_without_an_advisory_records_the_shipped_changelog(
        self, shape: str, cve_id: str, expected: object
    ) -> None:
        """CVE-2024-38474 of `apache2`, which no advisory of SUSE Linux
        Enterprise 16 names, is named by the changelog of every build that
        the Server ships (External Contract Verification Status, Example
        of the work item); a CVE that they do not name has no evidence."""
        server = _apache_server(shape)
        siblings = (SiblingProduct("cpe:/o:suse:sles:16:16.0:server", (_SLES,)),)
        async with (
            server.client() as client,
            _apache_examinations(client) as examinations,
        ):
            advisory = await evaluate_advisory(
                examinations,
                occurrence_id=_OCCURRENCE,
                repositories=(_SLES,),
                cve_id=cve_id,
                package_name=_APACHE,
            )
            shipped = await evaluate_shipped_build(
                examinations,
                occurrence_id=_OCCURRENCE,
                siblings=siblings,
                repositories=(_SLES,),
                cve_id=cve_id,
                package_name=_APACHE,
            )
            changelog = await evaluate_shipped_changelog(
                examinations,
                occurrence_id=_OCCURRENCE,
                siblings=siblings,
                repositories=(_SLES,),
                cve_id=cve_id,
                package_name=_APACHE,
            )

        assert (advisory, shipped) == (NoEvidence(), NoEvidence())
        assert changelog == expected
