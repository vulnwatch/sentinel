"""Tests for `IBSClient.get_project_meta()`.

Contract under test: docs/features/integrations/ibs-integration.md (Project
Metadata: the request, the consumed `link/@project` and `lock`, the lock
rule, the replacement of linked projects outside `SUSE:`, the roles that
are never retained, and the outcome of each response; Service Layer >
IBSClient, the method and its escaping outcomes);
docs/features/packages/ibs-product-release-detection.md (Codestream GA
Evidence, conditions 1 and 2, client part). The live documents are the
sanitized captures of `tests/support/ibs_product_release_api.py`; the
cross-operation behaviour (credentials, authentication, XML safety,
inadmissible characters, privacy, no side effects) is covered in
`test_ibs_client_request_common.py`.
"""

from __future__ import annotations

from typing import Any, Final

import httpx
import pytest

from app.services.ibs_client import (
    IBSCredentialsNotConfiguredError,
    IncompleteReason,
    ProjectMeta,
    RequestEvidenceResult,
)
from tests.support.ibs_api import (
    IBSServer,
    Responder,
    ibs_client,
    status_response,
    xml_response,
)
from tests.support.ibs_product_release_api import (
    CODESTREAM,
    GA_PROJECT,
    PRODUCT_UPDATE_PROJECT,
    ROOT_GA_PROJECT,
    load_product_release_fixture,
    serve_product_release_fixture,
)

pytestmark = pytest.mark.unit
pytest_plugins = ["tests.support.ibs_client_fixtures"]

_PROJECT: Final = "SUSE:SLE-15-SP6:GA"
_PATH: Final = f"/source/{_PROJECT}/_meta"


def _meta(children: str = "", root: str | None = None) -> Responder:
    opening = f'<project name="{_PROJECT}">' if root is None else root
    return xml_response(f"{opening}{children}</project>".encode())


async def _read(
    server: IBSServer, responder: Responder | None, project: str = _PROJECT
) -> RequestEvidenceResult[ProjectMeta]:
    if responder is not None:
        server.route("GET", f"/source/{project}/_meta", responder)
    async with ibs_client() as client:
        return await client.get_project_meta(project)


def _value(**changes: Any) -> RequestEvidenceResult[ProjectMeta]:
    values: dict[str, Any] = {
        "project": _PROJECT,
        "linked_projects": (),
        "locked": False,
    }
    values.update(changes)
    return RequestEvidenceResult(value=ProjectMeta(**values))


class TestLiveMetadata:
    @pytest.mark.parametrize(
        ("name", "project", "links", "locked"),
        [
            ("meta_codestream", CODESTREAM, (GA_PROJECT,), False),
            ("meta_ga", GA_PROJECT, ("SUSE:SLE-15-SP3:Update",), True),
            ("meta_root_ga", ROOT_GA_PROJECT, (), True),
            (
                "meta_product_update",
                PRODUCT_UPDATE_PROJECT,
                ("SUSE:SLE-15-SP4:Update:Products:SLERT",),
                False,
            ),
        ],
    )
    async def test_live_metadata_is_read_as_recorded(
        self,
        server: IBSServer,
        name: str,
        project: str,
        links: tuple[str, ...],
        locked: bool,
    ) -> None:
        serve_product_release_fixture(server, name)
        result = await _read(server, None, project)
        assert result == RequestEvidenceResult(
            value=ProjectMeta(project=project, linked_projects=links, locked=locked)
        )
        [request] = [r for r in server.requests if "authorization" in r.headers]
        assert request.method == "GET"
        assert request.url.path == f"/source/{project}/_meta"
        assert list(request.url.params.multi_items()) == []

    async def test_live_unknown_project_is_incomplete(self, server: IBSServer) -> None:
        serve_product_release_fixture(server, "meta_error_unknown_project")
        result = await _read(server, None, "SUSE:Sentinel-Nonexistent-Project")
        assert result == RequestEvidenceResult(incomplete_reason="not_found")


class TestInputValidation:
    @pytest.mark.parametrize(
        "project",
        [
            "home:fictional",
            "openSUSE:Factory",
            "_redacted_",
            "suse:lower",
            "SUSE:a b",
            "SUSE:a/b",
            "",
            "..",
            "SUSE:" + "x" * 251,
            None,
            1,
        ],
    )
    async def test_invalid_project_raises_before_any_request_and_credentials(
        self, server: IBSServer, project: Any
    ) -> None:
        async with ibs_client(username="") as client:
            with pytest.raises(ValueError, match=r"\S") as raised:
                await client.get_project_meta(project)
        assert server.requests == []
        assert "home:" not in str(raised.value)

    async def test_credentials_are_checked_after_input_and_before_http(
        self, server: IBSServer
    ) -> None:
        async with ibs_client(username="") as client:
            with pytest.raises(IBSCredentialsNotConfiguredError):
                await client.get_project_meta(_PROJECT)
        assert server.requests == []

    async def test_plus_is_sent_literally_in_the_path(self, server: IBSServer) -> None:
        project = "SUSE:SLE-15+Fictional:GA"
        await _read(
            server,
            xml_response(f'<project name="{project}"/>'.encode()),
            project,
        )
        [request, *_] = server.requests
        assert request.url.raw_path == b"/source/SUSE:SLE-15+Fictional:GA/_meta"


class TestLinks:
    async def test_links_are_returned_in_document_order(
        self, server: IBSServer
    ) -> None:
        result = await _read(
            server,
            _meta(
                '<link project="SUSE:B" vrevmode="extend"/><title>x</title>'
                '<link project="SUSE:A"/><link project="SUSE:B"/>'
            ),
        )
        assert result == _value(linked_projects=("SUSE:B", "SUSE:A", "SUSE:B"))

    async def test_link_outside_suse_is_replaced(self, server: IBSServer) -> None:
        result = await _read(
            server,
            _meta('<link project="home:fictional"/><link project="openSUSE:Factory"/>'),
        )
        assert result == _value(linked_projects=("_redacted_", "_redacted_"))
        assert "home:" not in repr(result)

    async def test_nested_links_and_link_content_are_not_consumed(
        self, server: IBSServer
    ) -> None:
        result = await _read(
            server,
            _meta(
                '<link project="SUSE:A"><x project="bad value"/></link>'
                '<repository name="standard"><path project="SUSE:P" '
                'repository="standard"/><link project="SUSE:Nested"/></repository>'
            ),
        )
        assert result == _value(linked_projects=("SUSE:A",))

    @pytest.mark.parametrize(
        "link",
        [
            "<link/>",
            '<link project=""/>',
            '<link project="SUSE:a b"/>',
            '<link project=".."/>',
            '<link project="SUSE:a/b"/>',
            '<link project="' + "x" * 256 + '"/>',
            '<link package="p"/>',
        ],
        ids=[
            "missing",
            "empty",
            "space",
            "dot_dot",
            "slash",
            "too_long",
            "package_only",
        ],
    )
    async def test_link_without_a_valid_project_is_incomplete(
        self, server: IBSServer, link: str
    ) -> None:
        result = await _read(server, _meta('<link project="SUSE:A"/>' + link))
        assert result == RequestEvidenceResult(incomplete_reason="invalid_entry")


class TestLock:
    @pytest.mark.parametrize(
        ("children", "locked"),
        [
            ("<lock><enable/></lock>", True),
            ("<lock>\n  <enable/>\n</lock>", True),
            ("<lock>\t<enable></enable>\r\n</lock>", True),
            ('<lock extra="1"><enable/></lock>', True),
            ("<build><disable/></build><lock><enable/></lock><title>x</title>", True),
            ("", False),
            ("<lock/>", False),
            ("<lock><disable/></lock>", False),
            ('<lock><enable repository="standard"/></lock>', False),
            ('<lock><enable arch="x86_64"/></lock>', False),
            ("<lock><enable/><enable/></lock>", False),
            ("<lock><enable/><disable/></lock>", False),
            ("<lock><disable/><enable/></lock>", False),
            ("<lock><enable><x/></enable></lock>", False),
            ("<lock><enable>text</enable></lock>", False),
            ("<lock>text<enable/></lock>", False),
            ("<lock><enable/>text</lock>", False),
            ("<lock><x><enable/></x></lock>", False),
            ("<lock><enable/></lock><lock><enable/></lock>", False),
            ("<lock><enable/></lock><lock/>", False),
            ("<build><enable/></build><publish><enable/></publish>", False),
            ("<x><lock><enable/></lock></x>", False),
            ('<ns:lock xmlns:ns="urn:x"><enable/></ns:lock>', False),
            ('<lock><ns:enable xmlns:ns="urn:x"/></lock>', False),
        ],
        ids=[
            "enable",
            "enable_with_whitespace",
            "enable_with_end_tag_and_other_whitespace",
            "attribute_of_lock",
            "with_other_elements",
            "no_lock",
            "empty_lock",
            "disable",
            "enable_with_repository",
            "enable_with_arch",
            "two_enables",
            "enable_and_disable",
            "disable_and_enable",
            "enable_with_child",
            "enable_with_text",
            "text_before_enable",
            "text_after_enable",
            "nested_enable",
            "two_locks",
            "second_empty_lock",
            "enable_in_build_flags_only",
            "nested_lock",
            "namespaced_lock",
            "namespaced_enable",
        ],
    )
    async def test_locked_only_with_one_lock_of_one_bare_enable(
        self, server: IBSServer, children: str, locked: bool
    ) -> None:
        result = await _read(server, _meta(children))
        assert result == _value(locked=locked)


class TestDocument:
    async def test_roles_and_other_elements_are_not_retained(
        self, server: IBSServer
    ) -> None:
        result = await _read(
            server,
            _meta(
                "<title>Fictional title</title>"
                "<description>Fictional description</description>"
                '<link project="SUSE:A"/>'
                '<person userid="jdoe" role="maintainer"/>'
                '<group groupid="fictional-group" role="reviewer"/>'
                "<lock><enable/></lock>"
                '<repository name="standard"><arch>x86_64</arch></repository>',
                root=f'<project name="{_PROJECT}" kind="maintenance_release">',
            ),
        )
        assert result == _value(linked_projects=("SUSE:A",), locked=True)
        for forbidden in ("jdoe", "fictional-group", "Fictional", "maintainer"):
            assert forbidden not in repr(result)

    def test_live_metadata_roles_were_dropped_from_the_fixture(self) -> None:
        for name in ("meta_codestream", "meta_ga", "meta_root_ga"):
            document = load_product_release_fixture(name)
            assert b"<person" not in document
            assert b"<group" not in document

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            pytest.param(
                _meta(root="<project>"), "invalid_document", id="missing_name"
            ),
            pytest.param(
                _meta(root='<project name="">'), "invalid_document", id="empty_name"
            ),
            pytest.param(
                _meta(root='<project name="SUSE:SLE-15-SP6:Update">'),
                "invalid_document",
                id="other_name",
            ),
            pytest.param(
                _meta(root=f'<project name="{_PROJECT.lower()}">'),
                "invalid_document",
                id="other_case",
            ),
            pytest.param(
                xml_response(f'<package name="{_PROJECT}"/>'.encode()),
                "invalid_document",
                id="package_root",
            ),
            pytest.param(
                xml_response(b'<status code="unknown_project"/>'),
                "invalid_document",
                id="status_root",
            ),
            pytest.param(
                xml_response(
                    f'<ns:project xmlns:ns="urn:x" name="{_PROJECT}"/>'.encode()
                ),
                "invalid_document",
                id="namespaced_root",
            ),
            pytest.param(
                xml_response(f'<project name="{_PROJECT}"><link '.encode()),
                "malformed_xml",
                id="truncated",
            ),
        ],
    )
    async def test_document_that_is_not_the_named_project_is_incomplete(
        self, server: IBSServer, responder: Responder, reason: IncompleteReason
    ) -> None:
        result = await _read(server, responder)
        assert result == RequestEvidenceResult(incomplete_reason=reason)


class TestHttpStatus:
    async def test_404_is_incomplete_without_reading_the_body(
        self, server: IBSServer
    ) -> None:
        read: list[bool] = []

        class Body(httpx.AsyncByteStream):
            async def __aiter__(self) -> Any:
                read.append(True)
                yield b'<status code="unknown_project"/>'

        result = await _read(server, lambda _: httpx.Response(404, stream=Body()))
        assert result == RequestEvidenceResult(incomplete_reason="not_found")
        assert read == []

    @pytest.mark.parametrize("status", [400, 403, 410, 429, 500, 302])
    async def test_other_status_propagates(
        self, server: IBSServer, status: int
    ) -> None:
        with pytest.raises(httpx.HTTPStatusError) as raised:
            await _read(server, status_response(status, b"<status/>"))
        assert raised.value.response.status_code == status
