"""Tests for the Product repository examinations of the Git Product release
detector (backend/app/services/packages/git_product_repositories.py).

Contract under test: docs/features/packages/git-product-release-detection.md
(Product Repositories: the qualified `SUSE:Updates:` and `SUSE:Products:`
names, their `/update` and `/product` roots, rejected names, the tier and
architecture order; Repository Examination: the consumer table, every
accepted compression, one examination per repository and data type per
invocation; Advisory Validation: `git_product_release_advisories_ignored`;
Shipped Changelog Evidence: the source package name a file name belongs
to, the `primary` index of shipped files by name with their header
locations, and one header examination per source RPM file name per
invocation, keeping only the named CVE IDs and reported once with the
repository that located it; Request Delay; Testing Requirements 2, 3, 6,
and 11). The shared reading rules are
covered by the reader tests of
docs/features/integrations/product-repository-downloads.md
(`test_ibs_repository_*.py`, `test_ibs_repodata.py`, `test_ibs_primary.py`,
`test_ibs_updateinfo.py`, `test_rpm_header.py`).

Every request goes to `ProductServer` under the fictional `TEST_BASE_URL`;
no test reaches the network, a database, or Redis.
"""

from __future__ import annotations

import uuid
from typing import Final

import httpx
import pytest
from structlog.testing import capture_logs

from app.services.packages.git_product_repositories import (
    ExaminationFailure,
    GitProductExaminations,
    HeaderResult,
    NewFailure,
    PrimaryResult,
    UpdateinfoResult,
    product_repository_order,
    product_repository_root,
    qualify_product_repository,
    source_package_name,
)
from app.services.packages.ibs_primary import HeaderLocation
from app.services.packages.ibs_product_download import RequestSpacer
from app.services.packages.ibs_repodata import PACKAGE_HEADER_MAX_BYTES
from tests.support.git_product_release import (
    ADVISORIES_IGNORED,
    BCI,
    ISSUED,
    MICRO,
    SERVER,
    SERVER_AARCH64,
    SERVER_UPDATES,
    ProductServer,
    build,
    fixes,
    recommended,
    repository_path,
    security,
    ships,
    updates,
)
from tests.support.ibs_download import (
    REDIRECT_HOST,
    TEST_BASE_URL,
    advisory,
    xml_response,
)
from tests.support.ibs_pool import primary_document
from tests.support.rpm_headers import header_entry, package_header

pytestmark = pytest.mark.unit

_CVE: Final = "CVE-2099-00000001"
_REQUESTER: Final = uuid.UUID(int=1)


def _examinations(
    client: httpx.AsyncClient,
    *,
    packages: tuple[str, ...] = ("example",),
    delay: float = 0.0,
) -> GitProductExaminations:
    return GitProductExaminations(
        client,
        spacer=RequestSpacer(delay),
        package_filter=packages,
        base_url=TEST_BASE_URL,
    )


class TestProductRepositories:
    """Product Repositories (Testing Requirement 2)."""

    @pytest.mark.parametrize(
        ("name", "root"),
        [
            (
                "SUSE:Products:FLES:16.0:x86_64",
                f"{TEST_BASE_URL}/SUSE/Products/FLES/16.0/x86_64/product",
            ),
            (
                "SUSE:Updates:FLES:16.0:x86_64",
                f"{TEST_BASE_URL}/SUSE/Updates/FLES/16.0/x86_64/update",
            ),
        ],
    )
    def test_qualified_names_and_their_roots(self, name: str, root: str) -> None:
        assert qualify_product_repository(name) is not None
        assert product_repository_root(TEST_BASE_URL, name) == root

    @pytest.mark.parametrize(
        "name",
        [
            "SUSE:Products:FLES:16.0:src",
            "SUSE:Products:FLES:16.0:debug",
            "SUSE:Updates:FLES:16.0:src",
            "SUSE:Products:FLES:..:x86_64",
            "SUSE:Products:FLES::x86_64",
            "SUSE:Products:Ubuntu-24.04:x86_64",
            "SUSE:Products:Debian:12:x86_64",
            "SUSE:SLFO:Products:SLES:16.0",
            "openSUSE:Products:FLES:16.0:x86_64",
            "SUSE:Products:FLES/16.0:x86_64",
        ],
    )
    def test_rejected_names_are_never_requested(self, name: str) -> None:
        assert qualify_product_repository(name) is None
        assert product_repository_order([name], [name]) == ()
        with pytest.raises(ValueError, match="not a qualified Product repository"):
            product_repository_root(TEST_BASE_URL, name)

    def test_current_tier_first_then_historical_in_architecture_order(self) -> None:
        current = [
            "SUSE:Products:FLES:16.0:s390x",
            "SUSE:Products:FLES:16.0:x86_64",
            "SUSE:Updates:FLES:16.0:x86_64",
            "SUSE:Products:FLES:16.0:aarch64",
            "SUSE:Products:FLES-Extras:16.0",
            "SUSE:Products:FLES:16.0:src",
        ]
        historical = [
            "SUSE:Products:FLES:16.0-Beta:aarch64",
            "SUSE:Products:FLES:16.0-Beta:x86_64",
            "SUSE:Products:FLES:16.0:x86_64",
        ]

        assert product_repository_order(current, historical) == (
            "SUSE:Products:FLES-Extras:16.0",
            "SUSE:Products:FLES:16.0:x86_64",
            "SUSE:Updates:FLES:16.0:x86_64",
            "SUSE:Products:FLES:16.0:aarch64",
            "SUSE:Products:FLES:16.0:s390x",
            "SUSE:Products:FLES:16.0-Beta:x86_64",
            "SUSE:Products:FLES:16.0-Beta:aarch64",
        )

    def test_product_without_repository(self) -> None:
        assert product_repository_order([], []) == ()


class TestExaminationOutcomes:
    """Repository Examination, the consumer table (Testing Requirement 3)."""

    async def test_metadata_not_found_is_complete_for_both_data_types(self) -> None:
        server = ProductServer()
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)
            primary = await examinations.primary(SERVER, requester=_REQUESTER)
            failures = examinations.drain_new_failures()

        assert isinstance(info, UpdateinfoResult)
        assert info.snapshot.advisories == ()
        assert primary == PrimaryResult(frozenset())
        assert failures == []

    async def test_no_updateinfo_entry_is_complete_without_an_advisory(self) -> None:
        server = ProductServer()
        server.add(BCI, primary=ships(build()))
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(BCI, requester=_REQUESTER)

        assert isinstance(info, UpdateinfoResult)
        assert info.snapshot.advisories == ()
        # No artifact request: one `repomd.xml`, no R2.
        assert server.requested(BCI) == 1

    async def test_no_primary_entry_fails_as_xml_structure(self) -> None:
        server = ProductServer()
        server.add(SERVER, updateinfo=updates(security("SUSE-FLES-1", _CVE)))
        async with server.client() as client, _examinations(client) as examinations:
            primary = await examinations.primary(SERVER, requester=_REQUESTER)
            failures = examinations.drain_new_failures()

        assert primary == ExaminationFailure("xml_structure")
        assert failures == [
            NewFailure(SERVER, "primary", ExaminationFailure("xml_structure"), 1)
        ]

    @pytest.mark.parametrize("gzip", [False, True], ids=["zstd", "gzip"])
    async def test_both_compressions_are_read(self, gzip: bool) -> None:
        server = ProductServer()
        server.add(
            SERVER,
            updateinfo=updates(security("SUSE-FLES-1", _CVE)),
            primary=ships(build(), "other-2.0-1.1.nosrc.rpm"),
            gzip=gzip,
        )
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)
            primary = await examinations.primary(SERVER, requester=_REQUESTER)

        assert isinstance(info, UpdateinfoResult)
        assert [a.advisory_id for a in info.snapshot.matches(_CVE, "example")] == [
            "SUSE-FLES-1"
        ]
        # `ships()` gives no binary entry a header location (its header
        # range starts below 112).
        assert primary == PrimaryResult.of(
            frozenset({build(), "other-2.0-1.1.nosrc.rpm"}), {}
        )

    async def test_every_stable_type_of_a_selected_package_is_retained(
        self,
    ) -> None:
        """Track Advisories: stable advisories of any `type` that name a
        selected package as a source entry; others are not retained."""
        server = ProductServer()
        server.add(
            SERVER,
            updateinfo=updates(
                security("SUSE-FLES-1", _CVE),
                recommended("SUSE-FLES-2"),
                recommended("SUSE-FLES-3", status="retracted"),
                security("SUSE-FLES-4", _CVE, package="unselected"),
            ),
        )
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)

        assert isinstance(info, UpdateinfoResult)
        assert [
            (a.advisory_id, a.type) for a in info.snapshot.advisories_of("example")
        ] == [("SUSE-FLES-1", "security"), ("SUSE-FLES-2", "recommended")]
        assert info.snapshot.advisories_of("unselected") == []

    async def test_builds_of_every_other_valid_advisory_are_retained(
        self,
    ) -> None:
        """Track Advisories: a sibling advisory without a selected package
        can list the flavor builds of a track advisory, so its builds are
        kept, without its references; a retracted one is not."""
        server = ProductServer()
        server.add(
            SERVER,
            updateinfo=updates(
                security("SUSE-FLES-1", _CVE),
                security("SUSE-FLES-2", _CVE, package="unselected"),
                recommended(
                    "SUSE-FLES-3",
                    package="unselected",
                    status="retracted",
                    issued=ISSUED,
                ),
            ),
        )
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)

        assert isinstance(info, UpdateinfoResult)
        assert info.snapshot.matches(_CVE, "unselected") == []
        builds = {
            item.advisory_id: {entry.file_name for entry in item.source_entries}
            for item in info.snapshot.builds_at(ISSUED)
        }
        assert builds == {
            "SUSE-FLES-1": {build()},
            "SUSE-FLES-2": {build("unselected")},
        }

    async def test_failed_examination_carries_its_category_and_status(self) -> None:
        server = ProductServer()
        server.fail(SERVER, 403)
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)

        assert info == ExaminationFailure("http_status", 403)


class TestReuse:
    """One examination per repository and data type per invocation, shared
    by several occurrences (Testing Requirement 3)."""

    async def test_complete_examination_is_reused_by_every_requester(self) -> None:
        server = ProductServer()
        server.add(
            SERVER,
            updateinfo=updates(security("SUSE-FLES-1", _CVE)),
            primary=ships(build()),
        )
        async with server.client() as client, _examinations(client) as examinations:
            for index in range(3):
                requester = uuid.UUID(int=index)
                await examinations.updateinfo(SERVER, requester=requester)
                await examinations.primary(SERVER, requester=requester)

        # Per data type, below the front door: R1, the artifact, and R2.
        assert server.requested(SERVER) == 2 * 3
        assert server.requested(SERVER, "updateinfo") == 1
        assert server.requested(SERVER, "primary") == 1

    async def test_failure_is_reused_and_reported_once_with_its_requesters(
        self,
    ) -> None:
        server = ProductServer()
        server.fail(SERVER, 500)
        server.fail(MICRO, 502)
        async with server.client() as client, _examinations(client) as examinations:
            for index in range(2):
                await examinations.updateinfo(SERVER, requester=uuid.UUID(int=index))
            first = examinations.drain_new_failures()
            await examinations.updateinfo(SERVER, requester=uuid.UUID(int=9))
            await examinations.primary(MICRO, requester=uuid.UUID(int=9))
            second = examinations.drain_new_failures()
            third = examinations.drain_new_failures()

        failure = ExaminationFailure("http_status", 500)
        assert first == [NewFailure(SERVER, "updateinfo", failure, 2)]
        assert second == [
            NewFailure(MICRO, "primary", ExaminationFailure("http_status", 502), 1)
        ]
        assert server.requested(SERVER) == 1
        assert third == []

    async def test_malformed_advisories_are_logged_once_per_repository(self) -> None:
        empty = advisory("SUSE-FLES-9", sources=["unselected"], references=[])
        server = ProductServer()
        server.add(SERVER, updateinfo=updates(empty, security("SUSE-FLES-1", _CVE)))
        async with server.client() as client, _examinations(client) as examinations:
            with capture_logs() as logs:
                for index in range(3):
                    await examinations.updateinfo(
                        SERVER, requester=uuid.UUID(int=index)
                    )

        assert [entry for entry in logs if entry["event"] == ADVISORIES_IGNORED] == [
            {
                "event": ADVISORIES_IGNORED,
                "log_level": "warning",
                "repository": SERVER,
                "reason_category": "malformed_advisory",
                "advisory_count": 1,
            }
        ]


class TestRequests:
    """Download Origin and Request Delay (Testing Requirement 8)."""

    async def test_requests_are_anonymous_and_rooted_at_the_base(self) -> None:
        server = ProductServer()
        server.add(SERVER_UPDATES, updateinfo=updates(security("SUSE-FLES-1", _CVE)))
        transport = httpx.MockTransport(server)
        async with (
            httpx.AsyncClient(
                transport=transport,
                headers={"Authorization": "Bearer fictional", "X-Default": "1"},
                cookies={"session": "fictional"},
                params={"token": "fictional"},
            ) as client,
            _examinations(client) as examinations,
        ):
            await examinations.updateinfo(SERVER_UPDATES, requester=_REQUESTER)

        assert server.requests
        for request in server.requests:
            assert request.url.path.startswith("/ibs/SUSE/Updates/FLES/16.0/x86_64/")
            assert request.url.query == b""
            assert "authorization" not in request.headers
            assert "cookie" not in request.headers
            assert "x-default" not in request.headers
        assert {request.url.host for request in server.requests} == {
            "download.example.test",
            REDIRECT_HOST,
        }

    async def test_delay_precedes_every_request_but_the_first(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every `repomd.xml`, artifact, redirect, and consistency restart
        request waits, except the first of the invocation."""
        waits: list[float] = []

        async def sleep(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr(
            "app.services.packages.ibs_product_download.asyncio.sleep", sleep
        )
        server = ProductServer()
        server.add(SERVER, updateinfo=updates(security("SUSE-FLES-1", _CVE)))
        first = server.repomd(SERVER)
        server.add(SERVER, updateinfo=updates(security("SUSE-FLES-2", _CVE)))
        second = server.repomd(SERVER)
        # R1, then R2 changed: one restart from R2, whose R2 is unchanged.
        server.script(
            server.repomd_url(SERVER),
            lambda _: xml_response(first),
            lambda _: xml_response(second),
        )
        async with (
            server.client() as client,
            _examinations(client, delay=2.5) as examinations,
        ):
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)
            await examinations.primary(MICRO, requester=_REQUESTER)

        assert isinstance(info, UpdateinfoResult)
        assert [a.advisory_id for a in info.snapshot.advisories] == ["SUSE-FLES-2"]
        # R1, artifact, redirect, R2, artifact, redirect, R2, MICRO repomd.
        assert len(server.requests) == 8
        assert waits == [2.5] * 7

    async def test_repeated_snapshot_change_fails_after_one_restart(
        self,
    ) -> None:
        """R1, R2, and the restart's R2 all differ: the examination fails as
        `snapshot_changed` after exactly two artifact downloads, and the
        failure is reported once."""
        server = ProductServer()
        snapshots = []
        for index in range(3):
            server.add(SERVER, updateinfo=updates(security(f"SUSE-FLES-{index}", _CVE)))
            snapshots.append(server.repomd(SERVER))
        server.script(
            server.repomd_url(SERVER),
            *(lambda _, body=body: xml_response(body) for body in snapshots),
        )
        async with server.client() as client, _examinations(client) as examinations:
            info = await examinations.updateinfo(SERVER, requester=_REQUESTER)
            again = await examinations.updateinfo(SERVER, requester=_REQUESTER)
            failures = examinations.drain_new_failures()

        assert info == again == ExaminationFailure("snapshot_changed")
        assert failures == [
            NewFailure(SERVER, "updateinfo", ExaminationFailure("snapshot_changed"), 1)
        ]
        assert server.requested(SERVER, "updateinfo") == 2

    async def test_zero_delay_never_waits(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        waits: list[float] = []

        async def sleep(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr(
            "app.services.packages.ibs_product_download.asyncio.sleep", sleep
        )
        server = ProductServer()
        server.add(SERVER, updateinfo=updates(security("SUSE-FLES-1", _CVE)))
        async with server.client() as client, _examinations(client) as examinations:
            await examinations.updateinfo(SERVER, requester=_REQUESTER)

        assert waits == []


class TestSourcePackageName:
    """Changelog Builds: a source RPM file name belongs to `N` when it is
    exactly `{N}-{v}-{r}.src.rpm` or `.nosrc.rpm` with a non-empty `v` and
    `r` without a hyphen."""

    @pytest.mark.parametrize(
        ("file_name", "name"),
        [
            ("example-1.0-160000.1.1.src.rpm", "example"),
            ("example-tools-1.0-160000.1.1.src.rpm", "example-tools"),
            ("kernel-default-6.12.0-160000.26.1.nosrc.rpm", "kernel-default"),
            ("postgresql16-pgvector-0.8.0-160000.1.1.src.rpm", "postgresql16-pgvector"),
            ("a-1-1.src.rpm", "a"),
            ("example-1.0~rc1-1.1.src.rpm", "example"),
            ("example-1.0^git1-1.1.src.rpm", "example"),
        ],
    )
    def test_name_of_a_source_rpm_file_name(self, file_name: str, name: str) -> None:
        assert source_package_name(file_name) == name

    @pytest.mark.parametrize(
        "file_name",
        [
            pytest.param("example-1.0.src.rpm", id="one-hyphen"),
            pytest.param("example.src.rpm", id="no-hyphen"),
            pytest.param("-1.0-1.1.src.rpm", id="empty-name"),
            pytest.param("example--1.1.src.rpm", id="empty-version"),
            pytest.param("example-1.0-.src.rpm", id="empty-release"),
            pytest.param("--.src.rpm", id="only-hyphens"),
            pytest.param("example-1.0-1.1.x86_64.rpm", id="binary-rpm"),
            pytest.param("example-1.0-1.1.SRC.RPM", id="suffix-case"),
            pytest.param("example-1.0-1.1.src.rpm.gz", id="extended-suffix"),
            pytest.param("example-1.0-1.1", id="no-suffix"),
            pytest.param("", id="empty"),
        ],
    )
    def test_file_name_that_belongs_to_no_name(self, file_name: str) -> None:
        assert source_package_name(file_name) is None


class TestPrimaryIndex:
    def test_shipped_files_are_indexed_by_name_in_code_point_order(self) -> None:
        location = HeaderLocation(end=600_000, location="x86_64/a.rpm", start=4504)
        shipped = frozenset(
            {
                build(release="160000.2.1"),
                build(release="160000.10.1"),
                build("example-tools"),
                "example-1.0-160000.3.1.nosrc.rpm",
                "unbelonging.src.rpm",
            }
        )

        result = PrimaryResult.of(shipped, {build(release="160000.2.1"): location})

        assert result.shipped == shipped
        assert result.headers == {build(release="160000.2.1"): location}
        assert result.by_name == {
            # A prefix-only file name belongs to its own name, not to
            # `example`.
            "example": (
                "example-1.0-160000.10.1.src.rpm",
                "example-1.0-160000.2.1.src.rpm",
                "example-1.0-160000.3.1.nosrc.rpm",
            ),
            "example-tools": (build("example-tools"),),
        }

    async def test_examination_keeps_the_header_locations(self) -> None:
        server = ProductServer()
        locations = server.ship(SERVER, {build(): fixes(_CVE)}, unlocated=[build("x")])
        async with server.client() as client, _examinations(client) as examinations:
            primary = await examinations.primary(SERVER, requester=_REQUESTER)

        assert isinstance(primary, PrimaryResult)
        assert primary.shipped == {build(), build("x")}
        assert primary.headers.keys() == {build()}
        assert primary.headers[build()].location == locations[build()]
        assert primary.by_name == {"example": (build(),), "x": (build("x"),)}


async def _header(
    examinations: GitProductExaminations,
    repository: str,
    file_name: str,
    requester: uuid.UUID = _REQUESTER,
) -> object:
    """The header examination of `file_name` after the complete `primary`
    examination of `repository` that locates it."""
    primary = await examinations.primary(repository, requester=requester)
    assert isinstance(primary, PrimaryResult)
    return await examinations.package_header(repository, file_name, requester=requester)


class TestPackageHeaderExamination:
    """Changelog Decision: one header examination per source RPM file name
    per invocation, keeping only the CVE IDs that its changelog names;
    Testing Requirement 6 (header examinations) and 11 (one log of a failed
    package header)."""

    async def test_complete_examination_keeps_the_named_cve_ids(self) -> None:
        server = ProductServer()
        changelog = [
            "- Fix CVE-2099-00000001 (bsc#1).",
            "- Fix CVE-2099-000000023, not CVE-2099-00000002.",
            "- Mention cve-2099-00000004 and CVE-2099-000005.",
            "- Fix CVE-2099-00000006x and xCVE-2099-00000007.",
        ]
        server.ship(SERVER, {build(): changelog})
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())
            failures = examinations.drain_new_failures()

        assert result == HeaderResult(
            frozenset(
                {
                    "CVE-2099-00000001",
                    "CVE-2099-000000023",
                    "CVE-2099-00000002",
                    "CVE-2099-000005",
                    "CVE-2099-00000006",
                    "CVE-2099-00000007",
                }
            )
        )
        assert failures == []

    async def test_cve_followed_by_a_further_digit_is_not_named(self) -> None:
        server = ProductServer()
        server.ship(SERVER, {build(): ["- Fix CVE-2099-000000012 (bsc#1)."]})
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())

        assert isinstance(result, HeaderResult)
        assert "CVE-2099-00000001" not in result.cve_ids
        assert result.cve_ids == {"CVE-2099-000000012"}

    async def test_header_without_changelogtext_names_nothing(self) -> None:
        server = ProductServer()
        server.ship(SERVER, {build(): None})
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())

        assert result == HeaderResult(frozenset())

    async def test_one_ranged_request_through_the_live_redirect(self) -> None:
        server = ProductServer()
        locations = server.ship(SERVER, {build(): fixes(_CVE)})
        async with server.client() as client, _examinations(client) as examinations:
            await _header(examinations, SERVER, build())

        source = server.package_url(SERVER, locations[build()])
        first, second = [r for r in server.requests if r.url.path.endswith(".rpm")]
        assert str(first.url) == source
        assert second.url.host == REDIRECT_HOST
        assert first.headers["range"] == second.headers["range"]
        assert first.headers["range"].startswith("bytes=0-")

    async def test_one_examination_per_file_name_across_repositories(self) -> None:
        """The same build in two repositories and for three requesters is
        read once, through the repository that first needs it."""
        server = ProductServer()
        server.ship(SERVER, {build(): fixes(_CVE)})
        server.ship(SERVER_AARCH64, {build(): ["- Other changelog."]})
        async with server.client() as client, _examinations(client) as examinations:
            first = await _header(examinations, SERVER, build(), uuid.UUID(int=1))
            second = await _header(
                examinations, SERVER_AARCH64, build(), uuid.UUID(int=2)
            )
            third = await _header(examinations, SERVER, build(), uuid.UUID(int=3))

        assert first == second == third == HeaderResult(frozenset({_CVE}))
        assert server.header_requests(SERVER) == 1
        assert server.header_requests(SERVER_AARCH64) == 0

    async def test_distinct_file_names_are_examined_separately(self) -> None:
        server = ProductServer()
        older, newer = build(release="160000.1.1"), build(release="160000.2.1")
        server.ship(SERVER, {older: fixes(), newer: fixes(_CVE)})
        async with server.client() as client, _examinations(client) as examinations:
            results = [
                await _header(examinations, SERVER, name) for name in (older, newer)
            ]

        assert results == [HeaderResult(frozenset()), HeaderResult(frozenset({_CVE}))]
        assert server.header_requests() == 2

    async def test_build_without_a_header_location_fails_without_a_request(
        self,
    ) -> None:
        server = ProductServer()
        server.ship(SERVER, {}, unlocated=[build()])
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())
            failures = examinations.drain_new_failures()

        assert result == ExaminationFailure("rpm_header")
        assert failures == [
            NewFailure(SERVER, "package_header", ExaminationFailure("rpm_header"), 1)
        ]
        assert [r for r in server.requests if r.url.path.endswith(".rpm")] == []

    async def test_range_end_over_the_limit_fails_without_a_request(self) -> None:
        server = ProductServer()
        entry = header_entry(build(), start=4504, end=PACKAGE_HEADER_MAX_BYTES + 1)
        server.add(SERVER, primary=primary_document(entry))
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())

        assert result == ExaminationFailure("resource_limit")
        assert [r for r in server.requests if r.url.path.endswith(".rpm")] == []

    async def test_header_of_the_smallest_range_end_is_read(self) -> None:
        """Of two binary packages of one build, the one with the smallest
        header range end is read; the other is never requested."""
        server = ProductServer()
        small = package_header(build(), fixes(_CVE))
        large = package_header(build(), [*fixes(), "- " + "x" * 2000])
        assert small.end < large.end
        server.add_package(SERVER, "x86_64/z-small.rpm", small.data)
        server.add_package(SERVER, "x86_64/a-large.rpm", large.data)
        server.add(
            SERVER,
            primary=primary_document(
                header_entry(
                    build(),
                    name="a",
                    location="x86_64/a-large.rpm",
                    start=large.start,
                    end=large.end,
                ),
                header_entry(
                    build(),
                    name="z",
                    location="x86_64/z-small.rpm",
                    start=small.start,
                    end=small.end,
                ),
            ),
        )
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())

        assert result == HeaderResult(frozenset({_CVE}))
        assert {
            r.url.path.rsplit("/", 1)[1]
            for r in server.requests
            if r.url.path.endswith(".rpm")
        } == {"z-small.rpm"}

    @pytest.mark.parametrize(
        ("data", "category"),
        [
            pytest.param(
                # Another build of a name of the same length: the same
                # header range, a valid digest, another `SOURCERPM`.
                package_header(build("elpmaxe"), fixes(_CVE)).data,
                "rpm_header",
                id="other-sourcerpm",
            ),
            pytest.param(
                package_header(build(), fixes(_CVE), digest="0" * 64).data,
                "checksum",
                id="digest",
            ),
        ],
    )
    async def test_changed_package_fails_with_its_category(
        self, data: bytes, category: str
    ) -> None:
        """A file that changed since the `primary` examination fails, never
        yields another package's header (Snapshot Consistency)."""
        server = ProductServer()
        locations = server.ship(SERVER, {build(): fixes(_CVE)})
        valid = server.packages[f"{repository_path(SERVER)}/{locations[build()]}"]
        assert len(data) == len(package_header(build(), fixes(_CVE)).data)
        server.add_package(SERVER, locations[build()], data + valid[len(data) :])
        async with server.client() as client, _examinations(client) as examinations:
            result = await _header(examinations, SERVER, build())

        assert result == ExaminationFailure(category)  # type: ignore[arg-type]

    async def test_failure_is_reused_and_reported_once_with_the_locating_repository(
        self,
    ) -> None:
        server = ProductServer()
        locations = server.ship(SERVER, {build(): fixes(_CVE)})
        server.ship(SERVER_AARCH64, {build(): fixes(_CVE)})
        server.script(
            server.package_url(SERVER, locations[build()]),
            lambda _: xml_response(b"<html/>", status=403, content_type="text/html"),
        )
        failure = ExaminationFailure("http_status", 403)
        async with server.client() as client, _examinations(client) as examinations:
            first = await _header(examinations, SERVER, build(), uuid.UUID(int=1))
            reused = await _header(
                examinations, SERVER_AARCH64, build(), uuid.UUID(int=2)
            )
            drained = examinations.drain_new_failures()
            again = await _header(
                examinations, SERVER_AARCH64, build(), uuid.UUID(int=3)
            )
            later = examinations.drain_new_failures()

        assert first == reused == again == failure
        assert drained == [NewFailure(SERVER, "package_header", failure, 2)]
        assert later == []
        assert server.header_requests() == 1

    async def test_failure_reported_with_the_first_locating_repository(
        self,
    ) -> None:
        """The failed examination is reported with the repository through
        which it was performed, even when another repository reuses it
        before the drain."""
        server = ProductServer()
        server.ship(SERVER_AARCH64, {}, unlocated=[build()])
        server.ship(SERVER, {build(): fixes(_CVE)})
        async with server.client() as client, _examinations(client) as examinations:
            await _header(examinations, SERVER_AARCH64, build(), uuid.UUID(int=1))
            await _header(examinations, SERVER, build(), uuid.UUID(int=2))
            drained = examinations.drain_new_failures()

        assert drained == [
            NewFailure(
                SERVER_AARCH64, "package_header", ExaminationFailure("rpm_header"), 2
            )
        ]
        assert server.header_requests() == 0

    async def test_header_requests_are_spaced_including_the_redirect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        waits: list[float] = []

        async def sleep(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr(
            "app.services.packages.ibs_product_download.asyncio.sleep", sleep
        )
        server = ProductServer()
        server.ship(SERVER, {build(): fixes(_CVE)})
        async with (
            server.client() as client,
            _examinations(client, delay=1.5) as examinations,
        ):
            await _header(examinations, SERVER, build())

        # R1, artifact, redirect, R2; the header request and its redirect.
        assert len(server.requests) == 6
        assert waits == [1.5] * 5

    async def test_result_keeps_no_changelog_text(self) -> None:
        """Of a complete examination only the named CVE IDs are kept: the
        result holds no entry text (Changelog Decision)."""
        marker = "Fictional Maintainer <maintainer@example.test>"
        server = ProductServer()
        server.ship(SERVER, {build(): [f"- Fix {_CVE} by {marker}."]})
        async with server.client() as client, _examinations(client) as examinations:
            with capture_logs() as logs:
                result = await _header(examinations, SERVER, build())

        assert result == HeaderResult(frozenset({_CVE}))
        assert marker not in repr(result)
        assert "maintainer@example.test" not in repr(logs)
