"""Tests for `IBSClient.get_build_source_rpms()`.

Contract under test: docs/features/integrations/ibs-integration.md (Build
Result Source Packages: the request, the consumed `result/@project`,
`result/@repository`, `result/binarylist/@package`, and source RPM
`binary/@filename`, the folding of multibuild flavors, and the outcome of
each response; Service Layer > IBSClient, the method and its escaping
outcomes); docs/features/packages/ibs-product-release-detection.md (IBS
Operations: at most 100 release packages per request and HTTP 404 as a
distinguishable `not_found`; Release Revisions: the source RPMs of a
release package). The incomplete reasons follow decision D5 of #1502. The
live documents are the sanitized captures of
`tests/support/ibs_product_release_api.py`; the cross-operation behaviour
(credentials, authentication, XML safety, inadmissible characters, privacy,
no side effects) is covered in `test_ibs_client_request_common.py`.
"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any, Final

import httpx
import pytest

from app.services.ibs_client import (
    BUILD_RESULT_MAX_PACKAGES,
    BuildSourceRpms,
    IBSCredentialsNotConfiguredError,
    IncompleteReason,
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
    BUILD_RESULT_FIXTURES,
    BUILD_RESULT_SOURCE_RPMS,
    CODESTREAM,
    TWO_VERSIONS_BUILD_RESULTS,
    product_release_query,
    serve_product_release_fixture,
)

pytestmark = pytest.mark.unit
pytest_plugins = ["tests.support.ibs_client_fixtures"]

_PROJECT: Final = "SUSE:SLE-15-SP6:Update"
_PATH: Final = f"/build/{_PROJECT}/_result"
_PACKAGE: Final = "curl.80001"
_OTHER: Final = "curl.80002"
_SRC: Final = "curl-8.6.0-150600.4.3.1.src.rpm"


def _binary(filename: str) -> str:
    return f'<binary filename="{filename}" size="1" mtime="1700000000"/>'


def _list(package: str, *filenames: str) -> str:
    binaries = "".join(map(_binary, filenames))
    return f'<binarylist package="{package}">{binaries}</binarylist>'


def _result(
    *lists: str,
    arch: str = "x86_64",
    project: str = _PROJECT,
    repository: str = "standard",
) -> str:
    return (
        f'<result project="{project}" repository="{repository}" arch="{arch}" '
        f'code="published" state="published">{"".join(lists)}</result>'
    )


def _document(*results: str) -> Responder:
    return xml_response(
        f'<resultlist state="0123456789abcdef0123456789abcdef">{"".join(results)}'
        "</resultlist>".encode()
    )


async def _read(
    server: IBSServer,
    responder: Responder | None,
    packages: Collection[str] = (_PACKAGE,),
    project: str = _PROJECT,
) -> RequestEvidenceResult[BuildSourceRpms]:
    if responder is not None:
        server.route("GET", f"/build/{project}/_result", responder)
    async with ibs_client() as client:
        return await client.get_build_source_rpms(project, packages)


def _value(
    rpms: dict[str, set[str]], project: str = _PROJECT
) -> RequestEvidenceResult[BuildSourceRpms]:
    return RequestEvidenceResult(
        value=BuildSourceRpms(
            project=project,
            source_rpms=frozendict(
                {package: frozenset(names) for package, names in rpms.items()}
            ),
        )
    )


def _sent(server: IBSServer) -> httpx.Request:
    [request] = [r for r in server.requests if "authorization" in r.headers]
    assert request.method == "GET"
    return request


class TestLiveBuildResults:
    @pytest.mark.parametrize("name", BUILD_RESULT_FIXTURES)
    async def test_live_build_result_maps_every_package_to_its_source_rpms(
        self, server: IBSServer, name: str
    ) -> None:
        serve_product_release_fixture(server, name)
        packages = [v for k, v in product_release_query(name) if k == "package"]
        result = await _read(server, None, packages, CODESTREAM)
        expected = BUILD_RESULT_SOURCE_RPMS[name]
        assert result == RequestEvidenceResult(
            value=BuildSourceRpms(project=CODESTREAM, source_rpms=frozendict(expected))
        )
        assert list(result.value.source_rpms) == packages  # type: ignore[union-attr]
        request = _sent(server)
        assert request.url.path == f"/build/{CODESTREAM}/_result"
        assert list(request.url.params.multi_items()) == product_release_query(name)

    @pytest.mark.parametrize("name", TWO_VERSIONS_BUILD_RESULTS)
    async def test_live_codestream_of_one_of_two_shipped_versions(
        self, server: IBSServer, name: str
    ) -> None:
        serve_product_release_fixture(server, name)
        codestream, package, source_rpm = TWO_VERSIONS_BUILD_RESULTS[name]

        result = await _read(server, None, [package], codestream)

        assert result.value is not None
        assert result.value.source_rpms == {package: frozenset({source_rpm})}

    async def test_live_multibuild_flavor_folds_into_its_package(
        self, server: IBSServer
    ) -> None:
        serve_product_release_fixture(server, "buildresult_multibuild")
        result = await _read(server, None, ["systemd.83103"], CODESTREAM)
        assert result.value is not None
        assert set(result.value.source_rpms) == {"systemd.83103"}
        assert (
            "systemd-mini-249.17-150400.8.64.1.src.rpm"
            in (result.value.source_rpms["systemd.83103"])
        )

    async def test_live_unknown_package_is_not_found(self, server: IBSServer) -> None:
        serve_product_release_fixture(server, "buildresult_error_unknown_package")
        result = await _read(server, None, ["libvpx.83101", "libvpx.1"], CODESTREAM)
        assert result == RequestEvidenceResult(incomplete_reason="not_found")


class TestRequest:
    async def test_query_names_the_standard_repository_flavors_and_each_package(
        self, server: IBSServer
    ) -> None:
        packages = ["zlib.80003", _PACKAGE, "openssl-3.80004"]
        await _read(server, _document(), packages)
        request = _sent(server)
        assert request.url.path == _PATH
        assert list(request.url.params.multi_items()) == [
            ("view", "binarylist"),
            ("repository", "standard"),
            ("multibuild", "1"),
            ("package", "zlib.80003"),
            ("package", _PACKAGE),
            ("package", "openssl-3.80004"),
        ]

    async def test_plus_is_sent_literally_in_the_path_and_encoded_in_the_query(
        self, server: IBSServer
    ) -> None:
        project = "SUSE:SLE-15+Fictional:Update"
        await _read(server, _document(), ["libstdc++6.80001"], project)
        request = _sent(server)
        assert request.url.raw_path.startswith(
            b"/build/SUSE:SLE-15+Fictional:Update/_result?"
        )
        assert b"package=libstdc%2B%2B6.80001" in request.url.raw_path

    async def test_one_hundred_packages_are_one_request(
        self, server: IBSServer
    ) -> None:
        assert BUILD_RESULT_MAX_PACKAGES == 100
        packages = [f"curl.{n}" for n in range(80001, 80101)]
        result = await _read(server, _document(), packages)
        assert result == _value({package: set() for package in packages})
        params = list(_sent(server).url.params.multi_items())
        assert [v for k, v in params if k == "package"] == packages

    async def test_any_collection_type_is_accepted(self, server: IBSServer) -> None:
        result = await _read(server, _document(), frozenset({_PACKAGE}))
        assert result == _value({_PACKAGE: set()})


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
                await client.get_build_source_rpms(project, [_PACKAGE])
        assert server.requests == []
        assert "home:" not in str(raised.value)

    @pytest.mark.parametrize(
        "packages",
        [
            pytest.param(_PACKAGE, id="string"),
            pytest.param([], id="empty"),
            pytest.param((), id="empty_tuple"),
            pytest.param([_PACKAGE, _PACKAGE], id="duplicate"),
            pytest.param([_PACKAGE, _OTHER, _PACKAGE], id="duplicate_later"),
            pytest.param(
                [f"curl.{n}" for n in range(80001, 80102)], id="one_hundred_one"
            ),
            pytest.param([""], id="empty_name"),
            pytest.param([".."], id="dot_dot"),
            pytest.param(["curl 1"], id="space"),
            pytest.param(["curl/1"], id="slash"),
            pytest.param(["x" * 256], id="too_long"),
            pytest.param([_PACKAGE, None], id="none"),
            pytest.param([1], id="integer"),
        ],
    )
    async def test_invalid_packages_raise_before_any_request_and_credentials(
        self, server: IBSServer, packages: Any
    ) -> None:
        async with ibs_client(username="") as client:
            with pytest.raises(ValueError, match=r"\S"):
                await client.get_build_source_rpms(_PROJECT, packages)
        assert server.requests == []

    async def test_credentials_are_checked_after_input_and_before_http(
        self, server: IBSServer
    ) -> None:
        async with ibs_client(username="") as client:
            with pytest.raises(IBSCredentialsNotConfiguredError):
                await client.get_build_source_rpms(_PROJECT, [_PACKAGE])
        assert server.requests == []


class TestSourceRpms:
    async def test_only_source_rpms_are_consumed(self, server: IBSServer) -> None:
        result = await _read(
            server,
            _document(
                _result(
                    _list(
                        _PACKAGE,
                        "_buildenv",
                        "_statistics",
                        "rpmlint.log",
                        "_slsa_provenance.json",
                        "curl-8.6.0-150600.4.3.1.x86_64.rpm",
                        "::import::i586::libcurl4-32bit-8.6.0-150600.4.3.1.x86_64.rpm",
                        "curl.src.rpm.log",
                        "CURL-1.SRC.RPM",
                        "bad name with spaces.x86_64.rpm",
                        _SRC,
                    )
                )
            ),
        )
        assert result == _value({_PACKAGE: {_SRC}})

    async def test_nosrc_rpm_is_a_source_rpm(self, server: IBSServer) -> None:
        nosrc = "kernel-default-5.14.21-150500.55.1.nosrc.rpm"
        result = await _read(server, _document(_result(_list(_PACKAGE, nosrc))))
        assert result == _value({_PACKAGE: {nosrc}})

    async def test_same_source_rpm_in_several_architectures_collapses(
        self, server: IBSServer
    ) -> None:
        result = await _read(
            server,
            _document(
                *(_result(_list(_PACKAGE, _SRC), arch=a) for a in ("x86_64", "s390x"))
            ),
        )
        assert result == _value({_PACKAGE: {_SRC}})

    async def test_different_release_numbers_in_architectures_are_two_names(
        self, server: IBSServer
    ) -> None:
        other = "curl-8.6.0-150600.4.3.2.src.rpm"
        result = await _read(
            server,
            _document(
                _result(_list(_PACKAGE, _SRC), arch="x86_64"),
                _result(_list(_PACKAGE, other), arch="aarch64"),
            ),
        )
        assert result == _value({_PACKAGE: {_SRC, other}})

    async def test_flavors_fold_into_their_package(self, server: IBSServer) -> None:
        mini = "curl-mini-8.6.0-150600.4.3.1.src.rpm"
        result = await _read(
            server,
            _document(
                _result(
                    _list(_PACKAGE, _SRC),
                    _list(f"{_PACKAGE}:mini", mini),
                    _list(f"{_OTHER}:mini", "curl-mini-2.src.rpm"),
                )
            ),
            [_PACKAGE, _OTHER],
        )
        assert result == _value(
            {_PACKAGE: {_SRC, mini}, _OTHER: {"curl-mini-2.src.rpm"}}
        )

    async def test_package_without_list_or_source_rpm_has_an_empty_set(
        self, server: IBSServer
    ) -> None:
        packages = [_PACKAGE, _OTHER, "zlib.80003"]
        result = await _read(
            server,
            _document(
                _result(_list(_PACKAGE), _list(_OTHER, "zlib-1.x86_64.rpm")),
                _result(arch="s390x"),
            ),
            packages,
        )
        assert result == _value({package: set() for package in packages})
        assert list(result.value.source_rpms) == packages  # type: ignore[union-attr]

    async def test_empty_result_list_maps_every_package_to_an_empty_set(
        self, server: IBSServer
    ) -> None:
        result = await _read(server, xml_response(b"<resultlist/>"), [_PACKAGE, _OTHER])
        assert result == _value({_PACKAGE: set(), _OTHER: set()})

    @pytest.mark.parametrize(
        "filename",
        [
            "a.src.rpm",
            "A" * 247 + ".src.rpm",
            "0ab_c+d~e^f-1.2.nosrc.rpm",
            "x.src.src.rpm",
        ],
        ids=["shortest", "255_characters", "every_character_class", "repeated"],
    )
    async def test_valid_source_rpm_names_are_kept(
        self, server: IBSServer, filename: str
    ) -> None:
        result = await _read(server, _document(_result(_list(_PACKAGE, filename))))
        assert result == _value({_PACKAGE: {filename}})

    @pytest.mark.parametrize(
        "filename",
        [
            "A" * 248 + ".src.rpm",
            ".src.rpm",
            ".nosrc.rpm",
            "-curl-1.src.rpm",
            ".curl-1.src.rpm",
            "_curl-1.src.rpm",
            "curl 1.src.rpm",
            "curl/1.src.rpm",
            "curl:1.src.rpm",
            "curl=1.src.rpm",
            "curl\t1.src.rpm",
            "cürl-1.src.rpm",
            "::import::i586::curl-1.src.rpm",
        ],
        ids=[
            "too_long",
            "suffix_only",
            "nosrc_suffix_only",
            "leading_hyphen",
            "leading_dot",
            "leading_underscore",
            "space",
            "slash",
            "colon",
            "equals",
            "tab",
            "non_ascii",
            "import_prefix",
        ],
    )
    async def test_malformed_source_rpm_name_is_incomplete(
        self, server: IBSServer, filename: str
    ) -> None:
        result = await _read(
            server, _document(_result(_list(_PACKAGE, _SRC, filename)))
        )
        assert result == RequestEvidenceResult(incomplete_reason="invalid_entry")


class TestDocument:
    async def test_unconsumed_content_is_ignored(self, server: IBSServer) -> None:
        result = await _read(
            server,
            xml_response(
                b'<resultlist state="x" extra="y"><status package="curl.80001" '
                b'code="succeeded"><details>Fictional details</details></status>'
                b'<result project="SUSE:SLE-15-SP6:Update" repository="standard" '
                b'arch="x86_64" code="published" state="published" dirty="true">'
                b'<status package="other" code="failed"/>'
                b'<binarylist package="curl.80001" extra="z">'
                b"<binary/>"
                b'<binary filename="curl-8.6.0-150600.4.3.1.src.rpm" size="x">'
                b"<child>text</child></binary>"
                b'<other filename="bad name.src.rpm"/>'
                b"</binarylist></result>"
                b'<binarylist package="unrequested"/>'
                b'<other><result project="SUSE:Other" repository="x"/></other>'
                b"</resultlist>"
            ),
        )
        assert result == _value({_PACKAGE: {_SRC}})
        assert "Fictional" not in repr(result)

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            pytest.param(
                xml_response(b"<results/>"), "invalid_document", id="other_root"
            ),
            pytest.param(
                xml_response(b'<status code="404"/>'),
                "invalid_document",
                id="status_root",
            ),
            pytest.param(
                xml_response(b'<ns:resultlist xmlns:ns="urn:x"/>'),
                "invalid_document",
                id="namespaced_root",
            ),
            pytest.param(
                xml_response(b'<resultlist xmlns="urn:x"/>'),
                "invalid_document",
                id="default_namespace_root",
            ),
            pytest.param(
                _document(_result(project="SUSE:SLE-15-SP5:Update")),
                "invalid_document",
                id="other_project",
            ),
            pytest.param(
                _document(_result(project="suse:sle-15-sp6:update")),
                "invalid_document",
                id="other_project_case",
            ),
            pytest.param(
                _document(_result(repository="images")),
                "invalid_document",
                id="other_repository",
            ),
            pytest.param(
                xml_response(
                    b'<resultlist><result repository="standard"/></resultlist>'
                ),
                "invalid_document",
                id="missing_project",
            ),
            pytest.param(
                xml_response(
                    b'<resultlist><result project="SUSE:SLE-15-SP6:Update"/>'
                    b"</resultlist>"
                ),
                "invalid_document",
                id="missing_repository",
            ),
            pytest.param(
                _document(
                    _result(_list(_PACKAGE, _SRC)),
                    _result(project="SUSE:X", arch="a"),
                ),
                "invalid_document",
                id="later_result_of_other_project",
            ),
            pytest.param(
                xml_response(b"<resultlist><result "),
                "malformed_xml",
                id="truncated",
            ),
            pytest.param(
                xml_response(b"<!DOCTYPE resultlist><resultlist/>"),
                "malformed_xml",
                id="doctype",
            ),
        ],
    )
    async def test_document_that_is_not_the_requested_result_is_incomplete(
        self, server: IBSServer, responder: Responder, reason: IncompleteReason
    ) -> None:
        result = await _read(server, responder)
        assert result == RequestEvidenceResult(incomplete_reason=reason)

    @pytest.mark.parametrize(
        "package",
        [
            _OTHER,
            "curl",
            "curl.8000",
            "curl.800011",
            "CURL.80001",
            f"{_PACKAGE}:",
            f"{_PACKAGE}:a:b",
            f"{_PACKAGE}::",
            f"{_OTHER}:mini",
            f":{_PACKAGE}",
            "",
        ],
        ids=[
            "other_package",
            "logical_package",
            "prefix",
            "extension",
            "other_case",
            "empty_flavor",
            "flavor_with_colon",
            "empty_flavor_with_colon",
            "flavor_of_unrequested",
            "leading_colon",
            "empty",
        ],
    )
    async def test_binary_list_of_an_unrequested_package_is_incomplete(
        self, server: IBSServer, package: str
    ) -> None:
        result = await _read(
            server, _document(_result(_list(_PACKAGE, _SRC), _list(package)))
        )
        assert result == RequestEvidenceResult(incomplete_reason="invalid_entry")

    async def test_binary_list_without_package_is_incomplete(
        self, server: IBSServer
    ) -> None:
        result = await _read(
            server, _document(_result("<binarylist>" + _binary(_SRC) + "</binarylist>"))
        )
        assert result == RequestEvidenceResult(incomplete_reason="invalid_entry")


class TestHttpStatus:
    async def test_404_is_not_found_without_reading_the_body(
        self, server: IBSServer
    ) -> None:
        read: list[bool] = []

        class Body(httpx.AsyncByteStream):
            async def __aiter__(self) -> Any:
                read.append(True)
                yield b'<status code="404"/>'

        result = await _read(server, lambda _: httpx.Response(404, stream=Body()))
        assert result == RequestEvidenceResult(incomplete_reason="not_found")
        assert read == []

    @pytest.mark.parametrize("status", [400, 403, 410, 414, 429, 500, 302])
    async def test_other_status_propagates(
        self, server: IBSServer, status: int
    ) -> None:
        with pytest.raises(httpx.HTTPStatusError) as raised:
            await _read(server, status_response(status, b"<status/>"))
        assert raised.value.response.status_code == status
