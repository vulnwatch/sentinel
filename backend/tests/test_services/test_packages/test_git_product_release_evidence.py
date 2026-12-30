"""Tests for the evidence decisions of the Git Product release detector
(backend/app/services/packages/git_product_release_evidence.py).

Contract under test: docs/features/packages/git-product-release-detection.md
(Advisory Evidence: Advisory Validation and Advisory Traversal; Shipped
Build Evidence: Track Advisories, including the builds of the flavors of
a package, and Decision; Testing Requirements 4 and 5). The examinations
are a fake that serves parsed snapshots and shipped files per repository,
or a failure, and records each request in order, so the tests prove which
examinations a decision performs; no test reaches the network or a
database.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final

import pytest

from app.services.packages.git_product_release_evidence import (
    AdvisoryEvidence,
    EvidenceFailure,
    NoEvidence,
    ShippedBuildEvidence,
    SiblingProduct,
    evaluate_advisory,
    evaluate_shipped_build,
)
from app.services.packages.git_product_repositories import (
    ExaminationFailure,
    PrimaryExamination,
    PrimaryResult,
    UpdateinfoExamination,
    UpdateinfoResult,
)
from app.services.packages.ibs_updateinfo import UpdateinfoParser
from tests.support.git_product_release import (
    BCI,
    ISSUED,
    MICRO,
    PACKAGE,
    SERVER,
    SERVER_AARCH64,
    SERVER_HISTORICAL,
    build,
    recommended,
    security,
    updates,
)
from tests.support.ibs_download import advisory, binary_package, source_package

pytestmark = pytest.mark.unit

_CVE: Final = "CVE-2099-00000001"
_OTHER_CVE: Final = "CVE-2099-00000002"
_OCCURRENCE: Final = uuid.UUID(int=7)
_DAY: Final = 86_400
_FAILED: Final = ExaminationFailure("http_status", 503)

_SERVER_CPE: Final = "cpe:/o:example:fles:16.0"
_MICRO_CPE: Final = "cpe:/o:example:fles-micro:6.2"
_BCI_CPE: Final = "cpe:/o:example:fles-bci:16.0"


def _snapshot(*advisories: str) -> UpdateinfoResult:
    """A complete examination parsed as the detector parses it: every
    `type`, the advisories of `PACKAGE`, and the builds of the others."""
    parser = UpdateinfoParser(
        metadata_timestamp=2_000_000_000,
        types=None,
        package_filter=(PACKAGE,),
        retain_builds=True,
    )
    parser.feed(updates(*advisories))
    return UpdateinfoResult(parser.close())


@dataclass
class FakeExaminations:
    updateinfo_results: dict[str, UpdateinfoExamination] = field(default_factory=dict)
    primary_results: dict[str, PrimaryExamination] = field(default_factory=dict)
    requests: list[tuple[str, str]] = field(default_factory=list)

    async def updateinfo(
        self, repository: str, *, requester: uuid.UUID
    ) -> UpdateinfoExamination:
        assert requester == _OCCURRENCE
        self.requests.append(("updateinfo", repository))
        return self.updateinfo_results.get(repository, _snapshot())

    async def primary(
        self, repository: str, *, requester: uuid.UUID
    ) -> PrimaryExamination:
        assert requester == _OCCURRENCE
        self.requests.append(("primary", repository))
        return self.primary_results.get(repository, PrimaryResult(frozenset()))


async def _advisory(
    examinations: FakeExaminations, *repositories: str, package: str = PACKAGE
) -> object:
    return await evaluate_advisory(
        examinations,
        occurrence_id=_OCCURRENCE,
        repositories=repositories,
        cve_id=_CVE,
        package_name=package,
    )


def _at(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, UTC)


class TestAdvisoryEvidence:
    """Advisory Evidence (Testing Requirement 4)."""

    async def test_exact_cve_and_source_package_match(self) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE))}
        )

        assert await _advisory(examinations, SERVER) == AdvisoryEvidence(
            SERVER, _at(ISSUED), "SUSE-FLES-1"
        )

    @pytest.mark.parametrize(
        "update",
        [
            pytest.param(security("SUSE-FLES-1", _OTHER_CVE), id="other-cve"),
            pytest.param(
                security("SUSE-FLES-1", _CVE, package="example-libs"),
                id="other-source-package",
            ),
            pytest.param(
                security("SUSE-FLES-1", _CVE, package="Example"), id="case-variant"
            ),
            pytest.param(
                advisory(
                    "SUSE-FLES-1",
                    cves=[_CVE],
                    packages=[binary_package(PACKAGE)],
                ),
                id="binary-entry-only",
            ),
            pytest.param(recommended("SUSE-FLES-1", cves=[_CVE]), id="non-security"),
            pytest.param(
                recommended(
                    "SUSE-FLES-1", cves=[_CVE], type_="security", status="retracted"
                ),
                id="retracted",
            ),
            pytest.param(
                advisory(
                    "SUSE-FLES-1",
                    references=[],
                    packages=[source_package(PACKAGE)],
                ),
                id="malformed",
            ),
        ],
    )
    async def test_non_matching_advisory_completes_without_evidence(
        self, update: str
    ) -> None:
        examinations = FakeExaminations({SERVER: _snapshot(update)})

        assert await _advisory(examinations, SERVER) == NoEvidence()

    async def test_earliest_issued_time_and_id_tiebreak_in_first_repository(
        self,
    ) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    security("SUSE-FLES-3", _CVE, issued=ISSUED + _DAY),
                    security("SUSE-FLES-2", _CVE, issued=ISSUED),
                    security("SUSE-FLES-1", _CVE, issued=ISSUED),
                ),
                SERVER_AARCH64: _snapshot(
                    security("SUSE-FLES-0", _CVE, issued=ISSUED - _DAY)
                ),
            }
        )

        assert await _advisory(examinations, SERVER, SERVER_AARCH64) == (
            AdvisoryEvidence(SERVER, _at(ISSUED), "SUSE-FLES-1")
        )
        assert examinations.requests == [("updateinfo", SERVER)]

    async def test_match_in_a_historical_repository(self) -> None:
        examinations = FakeExaminations(
            {SERVER_HISTORICAL: _snapshot(security("SUSE-FLES-1", _CVE))}
        )

        assert await _advisory(examinations, SERVER, SERVER_HISTORICAL) == (
            AdvisoryEvidence(SERVER_HISTORICAL, _at(ISSUED), "SUSE-FLES-1")
        )

    async def test_failed_repository_before_a_match_fails_the_occurrence(
        self,
    ) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _FAILED,
                SERVER_HISTORICAL: _snapshot(security("SUSE-FLES-1", _CVE)),
            }
        )

        assert await _advisory(examinations, SERVER, SERVER_HISTORICAL) == (
            EvidenceFailure(SERVER, "updateinfo", "http_status", 503)
        )
        assert examinations.requests == [("updateinfo", SERVER)]

    async def test_product_without_repository_is_a_complete_no_match(self) -> None:
        examinations = FakeExaminations()

        assert await _advisory(examinations) == NoEvidence()
        assert examinations.requests == []


def _siblings(*products: tuple[str, tuple[str, ...]]) -> tuple[SiblingProduct, ...]:
    return tuple(
        SiblingProduct(cpe=cpe, repositories=repositories)
        for cpe, repositories in sorted(products)
    )


_SIBLINGS: Final = _siblings(
    (_SERVER_CPE, (SERVER,)), (_MICRO_CPE, (MICRO,)), (_BCI_CPE, (BCI,))
)


async def _shipped(
    examinations: FakeExaminations,
    *,
    siblings: tuple[SiblingProduct, ...] = _SIBLINGS,
    repositories: tuple[str, ...] = (BCI,),
) -> object:
    return await evaluate_shipped_build(
        examinations,
        occurrence_id=_OCCURRENCE,
        siblings=siblings,
        repositories=repositories,
        cve_id=_CVE,
        package_name=PACKAGE,
    )


def _ships(*names: str) -> PrimaryResult:
    return PrimaryResult(frozenset(names))


class TestShippedBuildEvidence:
    """Shipped Build Evidence (Testing Requirement 5)."""

    @pytest.mark.parametrize(
        ("offset", "expected"),
        [
            pytest.param(_DAY, "SUSE-FLES-2", id="after-fix-time"),
            pytest.param(0, "SUSE-FLES-2", id="at-fix-time"),
            pytest.param(-_DAY, None, id="before-fix-time"),
        ],
    )
    async def test_product_without_updateinfo_ships_a_track_build(
        self, offset: int, expected: str | None
    ) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    security("SUSE-FLES-1", _CVE, release="160000.1.1"),
                    security(
                        "SUSE-FLES-2",
                        _OTHER_CVE,
                        release="160000.2.1",
                        issued=ISSUED + offset,
                    ),
                )
            },
            {BCI: _ships(build(release="160000.2.1"))},
        )

        outcome = await _shipped(examinations)

        if expected is None:
            assert outcome == NoEvidence()
        else:
            assert outcome == ShippedBuildEvidence(BCI, expected)

    async def test_recommended_advisory_publishes_the_shipped_build(self) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    security("SUSE-FLES-1", _CVE),
                    recommended("SUSE-FLES-2", release="160000.2.1"),
                )
            },
            {BCI: _ships(build(release="160000.2.1"))},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(BCI, "SUSE-FLES-2")

    async def test_own_advisories_that_name_the_package_but_not_the_cve(
        self,
    ) -> None:
        """A Product whose own advisories name the package but not the CVE
        receives the fix through the build its repository ships."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(security("SUSE-FLES-1", _CVE)),
                MICRO: _snapshot(
                    security("SUSE-FLES-M-2", _OTHER_CVE, release="160000.2.1")
                ),
            },
            {MICRO: _ships(build(release="160000.2.1"))},
        )

        assert await _shipped(examinations, repositories=(MICRO,)) == (
            ShippedBuildEvidence(MICRO, "SUSE-FLES-M-2")
        )

    async def test_fix_time_is_the_earliest_of_several_siblings(self) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    security("SUSE-FLES-1", _CVE, issued=ISSUED + 2 * _DAY),
                    recommended(
                        "SUSE-FLES-2", release="160000.2.1", issued=ISSUED + _DAY
                    ),
                ),
                MICRO: _snapshot(security("SUSE-FLES-M-1", _CVE, issued=ISSUED)),
            },
            {BCI: _ships(build(release="160000.2.1"))},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(BCI, "SUSE-FLES-2")

    async def test_excluded_or_released_sibling_counts(self) -> None:
        """Sibling Products are every Product below the track, whatever
        their state: the selection passes them all (the boundary tests
        prove that); here a sibling holds the only fix advisory."""
        examinations = FakeExaminations(
            {MICRO: _snapshot(security("SUSE-FLES-M-1", _CVE))},
            {BCI: _ships(build())},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(
            BCI, "SUSE-FLES-M-1"
        )

    async def test_no_track_advisory_naming_the_cve_requests_no_primary(
        self,
    ) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _OTHER_CVE))},
            {BCI: _ships(build())},
        )

        assert await _shipped(examinations) == NoEvidence()
        assert [kind for kind, _ in examinations.requests] == ["updateinfo"] * 3

    @pytest.mark.parametrize(
        "shipped",
        [
            "example-1.0-160000.1.1.nosrc.rpm",
            "Example-1.0-160000.1.1.src.rpm",
            "example-1.0-160000.1.10.src.rpm",
            "example-1.0-160000.1.src.rpm",
            "example-tools-1.0-160000.1.1.src.rpm",
        ],
    )
    async def test_file_names_are_compared_whole(self, shipped: str) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE))},
            {BCI: _ships(shipped)},
        )

        assert await _shipped(examinations) == NoEvidence()

    async def test_first_matching_primary_decides_with_its_context_advisory(
        self,
    ) -> None:
        """The primary order decides; the context is the earliest issued
        track advisory naming a shipped qualifying build of that
        examination, the smallest ID for a tie."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    security("SUSE-FLES-1", _CVE, release="160000.1.1"),
                    recommended(
                        "SUSE-FLES-3", release="160000.2.1", issued=ISSUED + _DAY
                    ),
                    recommended(
                        "SUSE-FLES-2", release="160000.3.1", issued=ISSUED + _DAY
                    ),
                    recommended(
                        "SUSE-FLES-4", release="160000.4.1", issued=ISSUED + 2 * _DAY
                    ),
                )
            },
            {
                BCI: _ships(build(release="160000.4.1")),
                SERVER_AARCH64: _ships(
                    build(release="160000.2.1"), build(release="160000.3.1")
                ),
            },
        )

        first = await _shipped(examinations, repositories=(SERVER_AARCH64, BCI))

        assert first == ShippedBuildEvidence(SERVER_AARCH64, "SUSE-FLES-2")
        assert examinations.requests[-1] == ("primary", SERVER_AARCH64)

    async def test_failed_sibling_or_primary_beside_a_match_records_evidence(
        self,
    ) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE)), MICRO: _FAILED},
            {BCI: _FAILED, SERVER_AARCH64: _ships(build())},
        )

        assert await _shipped(examinations, repositories=(BCI, SERVER_AARCH64)) == (
            ShippedBuildEvidence(SERVER_AARCH64, "SUSE-FLES-1")
        )

    async def test_without_a_match_the_first_failed_examination_fails(
        self,
    ) -> None:
        """Examination order: the sibling `updateinfo` in CPE order, then
        the occurrence's `primary`."""
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE)), MICRO: _FAILED},
            {BCI: ExaminationFailure("zstd")},
        )

        assert await _shipped(examinations) == EvidenceFailure(
            MICRO, "updateinfo", "http_status", 503
        )

    async def test_failed_primary_without_a_match_fails(self) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE))},
            {BCI: ExaminationFailure("zstd"), SERVER_AARCH64: _ships("other.src.rpm")},
        )

        assert await _shipped(examinations, repositories=(BCI, SERVER_AARCH64)) == (
            EvidenceFailure(BCI, "primary", "zstd")
        )

    async def test_no_fix_time_with_a_failed_sibling_fails(self) -> None:
        examinations = FakeExaminations({MICRO: _FAILED})

        assert await _shipped(examinations) == EvidenceFailure(
            MICRO, "updateinfo", "http_status", 503
        )
        assert ("primary", BCI) not in examinations.requests

    async def test_match_in_one_architecture_only(self) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE))},
            {SERVER_AARCH64: _ships(build())},
        )

        assert await _shipped(examinations, repositories=(BCI, SERVER_AARCH64)) == (
            ShippedBuildEvidence(SERVER_AARCH64, "SUSE-FLES-1")
        )

    async def test_examination_order_is_sibling_cpe_then_own_primary(self) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(security("SUSE-FLES-1", _CVE))},
        )
        siblings = _siblings(
            (_SERVER_CPE, (SERVER, SERVER_AARCH64)),
            (_MICRO_CPE, (MICRO,)),
            (_BCI_CPE, (BCI,)),
        )

        assert (
            await _shipped(
                examinations, siblings=siblings, repositories=(BCI, SERVER_HISTORICAL)
            )
            == NoEvidence()
        )
        assert examinations.requests == [
            # Code-point order: `-` sorts before `:`.
            ("updateinfo", BCI),
            ("updateinfo", MICRO),
            ("updateinfo", SERVER),
            ("updateinfo", SERVER_AARCH64),
            ("primary", BCI),
            ("primary", SERVER_HISTORICAL),
        ]


class TestFixTimeAndQualifyingBuilds:
    """Track Advisories: only a security advisory that names the CVE sets
    the fix time; a qualifying build is a file name of the package's own
    source entries (Testing Requirement 5)."""

    async def test_non_security_advisory_naming_the_cve_sets_no_fix_time(
        self,
    ) -> None:
        examinations = FakeExaminations(
            {SERVER: _snapshot(recommended("SUSE-FLES-1", cves=[_CVE]))},
            {BCI: _ships(build(release="160000.2.1"))},
        )

        assert await _shipped(examinations) == NoEvidence()
        assert ("primary", BCI) not in examinations.requests

    async def test_earlier_non_security_advisory_naming_the_cve_qualifies_nothing(
        self,
    ) -> None:
        """The fix time is the security advisory's: the build of an earlier
        recommended advisory that also names the CVE does not qualify."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    recommended(
                        "SUSE-FLES-1",
                        cves=[_CVE],
                        release="160000.1.1",
                        issued=ISSUED - _DAY,
                    ),
                    security("SUSE-FLES-2", _CVE, release="160000.2.1"),
                )
            },
            {BCI: _ships(build(release="160000.1.1"))},
        )

        assert await _shipped(examinations) == NoEvidence()

    async def test_build_of_another_package_of_the_advisory_does_not_qualify(
        self,
    ) -> None:
        both = advisory(
            "SUSE-FLES-1",
            cves=[_CVE],
            issued=str(ISSUED),
            packages=[
                source_package(PACKAGE, release="160000.1.1"),
                source_package("example-libs", release="160000.9.1"),
            ],
        )
        examinations = FakeExaminations(
            {SERVER: _snapshot(both)},
            {BCI: _ships(build("example-libs", release="160000.9.1"))},
        )

        assert await _shipped(examinations) == NoEvidence()

    async def test_file_named_by_two_advisories_takes_the_earliest_as_context(
        self,
    ) -> None:
        """The same build, published to two sibling Products by two
        advisories issued at different times: the earliest is the context,
        also when its sibling is examined last (CPE order: BCI, Micro,
        Server)."""
        examinations = FakeExaminations(
            {
                MICRO: _snapshot(security("SUSE-FLES-M-1", _CVE, issued=ISSUED + _DAY)),
                SERVER: _snapshot(security("SUSE-FLES-9", _CVE, issued=ISSUED)),
            },
            {BCI: _ships(build())},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(BCI, "SUSE-FLES-9")


_FLAVOR: Final = "example-flavor"
_SIDE_FLAVOR: Final = "example-flavor-extra"


def _update(
    advisory_id: str,
    *sources: tuple[str, str],
    cves: tuple[str, ...] = (_CVE,),
    issued: int = ISSUED,
) -> str:
    """A stable security advisory with one source entry per `(name,
    release)` of `sources`, all of version 1.0."""
    return advisory(
        advisory_id,
        cves=cves,
        issued=str(issued),
        packages=[
            *(source_package(name, release=release) for name, release in sources),
            binary_package(f"{sources[0][0]}-tools"),
        ],
    )


class TestFlavorBuilds:
    """The builds of a track advisory include the entries of the flavors
    of the package: the same version and release, in the track advisory or
    in another sibling advisory with its issued time (Track Advisories,
    Testing Requirement 5)."""

    async def test_flavor_build_listed_in_the_track_advisory(self) -> None:
        """SLE HA: the Server advisory lists the package and its flavor;
        the Product ships only the flavor."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    _update(
                        "SUSE-FLES-1",
                        (PACKAGE, "160000.1.1"),
                        (_FLAVOR, "160000.1.1"),
                    )
                ),
                BCI: _snapshot(_update("SUSE-FLES-B-1", (_FLAVOR, "160000.1.1"))),
            },
            {BCI: _ships(build(_FLAVOR))},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(BCI, "SUSE-FLES-1")

    async def test_flavor_build_listed_only_by_a_sibling_advisory_of_its_time(
        self,
    ) -> None:
        """SL Micro Extras 6.1: only its own advisory, with the issued time
        of the track advisory, lists the flavor; it is the context."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(_update("SUSE-FLES-1", (PACKAGE, "160000.1.1"))),
                BCI: _snapshot(
                    _update(
                        "SUSE-FLES-B-1",
                        (_FLAVOR, "160000.1.1"),
                        (_SIDE_FLAVOR, "160000.1.1"),
                    )
                ),
            },
            {BCI: _ships(build(_SIDE_FLAVOR))},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(
            BCI, "SUSE-FLES-B-1"
        )

    async def test_non_security_sibling_advisory_of_the_time_lists_a_build(
        self,
    ) -> None:
        flavor_only = recommended(
            "SUSE-FLES-B-1", package=_FLAVOR, release="160000.1.1", issued=ISSUED
        )
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(_update("SUSE-FLES-1", (PACKAGE, "160000.1.1"))),
                BCI: _snapshot(flavor_only),
            },
            {BCI: _ships(build(_FLAVOR))},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(
            BCI, "SUSE-FLES-B-1"
        )

    @pytest.mark.parametrize(
        ("flavor_update", "shipped"),
        [
            pytest.param(
                _update("SUSE-FLES-B-1", (_FLAVOR, "160000.1.1"), issued=ISSUED + 1),
                build(_FLAVOR),
                id="same-release-other-issued-time",
            ),
            pytest.param(
                _update("SUSE-FLES-B-1", (_FLAVOR, "160000.1.1.160000.2.29")),
                build(_FLAVOR, "160000.1.1.160000.2.29"),
                id="same-issued-time-other-release",
            ),
            pytest.param(
                advisory(
                    "SUSE-FLES-B-1",
                    cves=[_CVE],
                    issued=str(ISSUED),
                    packages=[
                        source_package(_FLAVOR, version="2.0", release="160000.1.1")
                    ],
                ),
                f"{_FLAVOR}-2.0-160000.1.1.src.rpm",
                id="same-issued-time-other-version",
            ),
        ],
    )
    async def test_entry_without_the_time_and_release_does_not_qualify(
        self, flavor_update: str, shipped: str
    ) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(_update("SUSE-FLES-1", (PACKAGE, "160000.1.1"))),
                BCI: _snapshot(flavor_update),
            },
            {BCI: _ships(shipped)},
        )

        assert await _shipped(examinations) == NoEvidence()

    async def test_flavor_of_a_track_advisory_before_the_fix_time(self) -> None:
        """The flavor build of an earlier update, which does not name the
        CVE, does not qualify; the flavor build of the fix does."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(
                    _update(
                        "SUSE-FLES-0",
                        (PACKAGE, "160000.0.1"),
                        cves=(_OTHER_CVE,),
                        issued=ISSUED - _DAY,
                    ),
                    _update("SUSE-FLES-1", (PACKAGE, "160000.1.1")),
                ),
                BCI: _snapshot(
                    _update(
                        "SUSE-FLES-B-0",
                        (_FLAVOR, "160000.0.1"),
                        cves=(_OTHER_CVE,),
                        issued=ISSUED - _DAY,
                    ),
                    _update("SUSE-FLES-B-1", (_FLAVOR, "160000.1.1")),
                ),
            },
            {BCI: _ships(build(_FLAVOR, "160000.0.1"))},
        )

        assert await _shipped(examinations) == NoEvidence()

        examinations.primary_results[BCI] = _ships(
            build(_FLAVOR, "160000.0.1"), build(_FLAVOR, "160000.1.1")
        )
        assert await _shipped(examinations) == ShippedBuildEvidence(
            BCI, "SUSE-FLES-B-1"
        )

    async def test_later_update_of_another_package_at_the_same_time(self) -> None:
        """A sibling advisory with the issued time of a track advisory but
        of an unrelated package and release is not a build; one with the
        package's release is (Builds of one version and release)."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(_update("SUSE-FLES-1", (PACKAGE, "160000.1.1"))),
                MICRO: _snapshot(
                    _update("SUSE-FLES-M-1", ("example-other", "160000.7.1"))
                ),
            },
            {BCI: _ships(build("example-other", "160000.7.1"))},
        )

        assert await _shipped(examinations) == NoEvidence()

    async def test_context_tiebreak_among_advisories_listing_the_build(
        self,
    ) -> None:
        """The same flavor build, listed by two sibling advisories of one
        time: the lexically smallest ID is the context."""
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(_update("SUSE-FLES-Z", (PACKAGE, "160000.1.1"))),
                MICRO: _snapshot(_update("SUSE-FLES-M", (_FLAVOR, "160000.1.1"))),
                BCI: _snapshot(_update("SUSE-FLES-B", (_FLAVOR, "160000.1.1"))),
            },
            {BCI: _ships(build(_FLAVOR))},
        )

        assert await _shipped(examinations) == ShippedBuildEvidence(BCI, "SUSE-FLES-B")

    async def test_failed_sibling_that_holds_the_only_flavor_advisory_fails(
        self,
    ) -> None:
        examinations = FakeExaminations(
            {
                SERVER: _snapshot(_update("SUSE-FLES-1", (PACKAGE, "160000.1.1"))),
                BCI: _FAILED,
            },
            {BCI: _ships(build(_FLAVOR))},
        )

        assert await _shipped(examinations) == EvidenceFailure(
            BCI, "updateinfo", "http_status", 503
        )

    async def test_flavor_listing_is_no_advisory_evidence(self) -> None:
        """The Product's own advisory names the CVE under the flavor's
        name only: no advisory evidence, so the shipped build decides."""
        examinations = FakeExaminations(
            {BCI: _snapshot(_update("SUSE-FLES-B-1", (_FLAVOR, "160000.1.1")))}
        )

        assert await _advisory(examinations, BCI) == NoEvidence()
