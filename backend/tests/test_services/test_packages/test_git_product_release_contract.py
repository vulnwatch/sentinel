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
"""

from __future__ import annotations

import re
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any, Final

import pytest

from app.services.packages.git_product_release_evidence import (
    AdvisoryEvidence,
    NoEvidence,
    ShippedBuildEvidence,
    SiblingProduct,
    evaluate_advisory,
    evaluate_shipped_build,
)
from app.services.packages.git_product_repositories import (
    GitProductExaminations,
    UpdateinfoResult,
)
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_repodata import artifact_compression, parse_repomd
from tests.support.git_product_release import ProductServer
from tests.support.ibs_download import (
    REDIRECT_HOST,
    REPOMD_NAMESPACE,
    TEST_BASE_URL,
    load_product_fixture,
    load_responses,
)
from tests.support.ibs_pool import COMMON_NAMESPACE, RPM_NAMESPACE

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
