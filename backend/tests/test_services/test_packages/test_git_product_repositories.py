"""Tests for the Product repository examinations of the Git Product release
detector (backend/app/services/packages/git_product_repositories.py).

Contract under test: docs/features/packages/git-product-release-detection.md
(Product Repositories: the qualified `SUSE:Updates:` and `SUSE:Products:`
names, their `/update` and `/product` roots, rejected names, the tier and
architecture order; Repository Examination: the consumer table, every
accepted compression, one examination per repository and data type per
invocation; Advisory Validation: `git_product_release_advisories_ignored`;
Request Delay; Testing Requirements 2 and 3). The shared reading rules are
covered by the reader tests of
docs/features/integrations/product-repository-downloads.md
(`test_ibs_repository_*.py`, `test_ibs_repodata.py`, `test_ibs_primary.py`,
`test_ibs_updateinfo.py`).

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
    NewFailure,
    PrimaryResult,
    UpdateinfoResult,
    product_repository_order,
    product_repository_root,
    qualify_product_repository,
)
from app.services.packages.ibs_product_download import RequestSpacer
from tests.support.git_product_release import (
    ADVISORIES_IGNORED,
    BCI,
    ISSUED,
    MICRO,
    SERVER,
    SERVER_UPDATES,
    ProductServer,
    build,
    recommended,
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
        assert primary == PrimaryResult(frozenset({build(), "other-2.0-1.1.nosrc.rpm"}))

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
