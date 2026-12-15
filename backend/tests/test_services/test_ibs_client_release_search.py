"""Tests for `IBSClient.search_release_requests()`.

Contract under test: docs/features/integrations/ibs-integration.md (Release
Request Collection Search: the typed predicate, no `limit` or `offset`, the
per-entry point-detail parsing, the completeness rule, and the incomplete
outcomes; Request Point Detail: the entry field contracts and the
replacement of projects outside `SUSE:`; Service Layer > IBSClient, the
method and its escaping outcomes); docs/features/packages/
ibs-product-release-detection.md (IBS Operations, Release Revisions: an
incomplete collection never proves that no release exists). The live
documents are the sanitized captures of
`tests/support/ibs_product_release_api.py`; the cross-operation behaviour
(credentials, authentication, XML safety, inadmissible characters, privacy,
no side effects) is covered in `test_ibs_client_request_common.py`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Final

import httpx
import pytest

from app.core.enums import IBSRequestActionType, IBSRequestState
from app.services.ibs_client import (
    AcceptInfo,
    IBSCredentialsNotConfiguredError,
    IBSRequestActionDetail,
    IBSRequestDetail,
    IncompleteReason,
    ReleaseRequestCollection,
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
    PACKAGE,
    load_product_release_fixture,
    product_release_query,
    serve_product_release_fixture,
)

pytestmark = pytest.mark.unit
pytest_plugins = ["tests.support.ibs_client_fixtures"]

_PATH: Final = "/search/request"
_RELEASE: Final = IBSRequestActionType.MAINTENANCE_RELEASE
_SUM: Final = "a" * 32


def _action(
    incident: int = 80001,
    package: str = "curl",
    target: str = CODESTREAM,
    acceptinfo: str = f'<acceptinfo rev="1" srcmd5="{_SUM}"/>',
) -> str:
    return (
        '<action type="maintenance_release">'
        f'<source project="SUSE:Maintenance:{incident}" '
        f'package="{package}.SUSE_SLE-15-SP4_Update" rev="{_SUM}"/>'
        f'<target project="{target}" package="{package}.{incident}"/>'
        f"{acceptinfo}</action>"
    )


def _state(name: str = "accepted", extra: str = "") -> str:
    return (
        f'<state name="{name}" created="2026-10-01T05:20:43" '
        f'when="2026-10-02T09:16:55"{extra}/>'
    )


def _entry(number: int, body: str | None = None) -> str:
    content = _action() + _state() if body is None else body
    return f'<request id="{number}">{content}</request>'


def _collection(*entries: str, matches: int | None = None) -> Responder:
    count = len(entries) if matches is None else matches
    return xml_response(
        f'<collection matches="{count}">{"".join(entries)}</collection>'.encode()
    )


def _detail(number: int, **changes: Any) -> IBSRequestDetail:
    """The typed detail of `_entry(number)`."""
    action = IBSRequestActionDetail(
        request_number=number,
        action_type=_RELEASE,
        source_project="SUSE:Maintenance:80001",
        source_package="curl.SUSE_SLE-15-SP4_Update",
        source_revision=_SUM,
        target_project=CODESTREAM,
        target_package="curl.80001",
        acceptinfo=AcceptInfo(rev="1", srcmd5=_SUM),
    )
    values: dict[str, Any] = {
        "request_number": number,
        "state": IBSRequestState.ACCEPTED,
        "upstream_created_at": datetime(2026, 10, 1, 5, 20, 43, tzinfo=UTC),
        "upstream_updated_at": datetime(2026, 10, 2, 9, 16, 55, tzinfo=UTC),
        "superseded_by_request_number": None,
        "actions": (action,),
    }
    values.update(changes)
    return IBSRequestDetail(**values)


async def _search(
    server: IBSServer,
    responder: Responder | None,
    codestream: str = CODESTREAM,
    package: str = PACKAGE,
) -> RequestEvidenceResult[ReleaseRequestCollection]:
    if responder is not None:
        server.route("GET", _PATH, responder)
    async with ibs_client() as client:
        return await client.search_release_requests(codestream, package)


def _sent(server: IBSServer) -> httpx.Request:
    [request] = [r for r in server.requests if "authorization" in r.headers]
    assert request.method == "GET"
    assert request.url.path == _PATH
    return request


class TestLiveCollections:
    async def test_live_collection_is_built_as_recorded_and_complete(
        self, server: IBSServer
    ) -> None:
        serve_product_release_fixture(server, "collection_release")
        result = await _search(server, None)

        assert list(_sent(server).url.params.multi_items()) == product_release_query(
            "collection_release"
        )
        collection = result.value
        assert collection is not None
        assert collection.matches == len(collection.requests) == 27
        numbers = [detail.request_number for detail in collection.requests]
        assert numbers == sorted(set(numbers))
        assert numbers == list(range(930001, 930028))
        for detail in collection.requests:
            assert detail.state is IBSRequestState.ACCEPTED
            assert detail.upstream_updated_at.tzinfo is UTC
            assert {action.action_type for action in detail.actions} == {_RELEASE}
            incident = detail.actions[0].source_project.removeprefix(
                "SUSE:Maintenance:"
            )
            [codestream_action] = [
                action
                for action in detail.actions
                if action.target_package == f"{PACKAGE}.{incident}"
            ]
            assert codestream_action.target_project == CODESTREAM
            assert codestream_action.acceptinfo is not None
            patchinfo = [a for a in detail.actions if a is not codestream_action]
            assert patchinfo
            for action in patchinfo:
                assert action.source_package == "patchinfo"
                assert action.target_package == f"patchinfo.{incident}"
                assert action.target_project is not None
                assert action.target_project.startswith(("SUSE:Updates:", CODESTREAM))

    async def test_live_limited_collection_is_incomplete_never_smaller(
        self, server: IBSServer
    ) -> None:
        server.route(
            "GET",
            _PATH,
            xml_response(load_product_release_fixture("collection_release_limited")),
        )
        result = await _search(server, None)
        assert result == RequestEvidenceResult(incomplete_reason="count_mismatch")

    async def test_live_empty_collection_is_complete(self, server: IBSServer) -> None:
        serve_product_release_fixture(server, "collection_release_empty")
        result = await _search(server, None, package="sentinel-nonexistent-pkg")
        assert result == RequestEvidenceResult(
            value=ReleaseRequestCollection(matches=0, requests=())
        )
        assert list(_sent(server).url.params.multi_items()) == product_release_query(
            "collection_release_empty"
        )


class TestPredicate:
    async def test_predicate_is_the_typed_release_search_without_paging(
        self, server: IBSServer
    ) -> None:
        await _search(server, _collection(), "SUSE:SLE-12-SP5:Update", "kernel-source")
        assert list(_sent(server).url.params.multi_items()) == [
            (
                "match",
                "action[@type='maintenance_release' and "
                "target/@project='SUSE:SLE-12-SP5:Update' and "
                "starts-with(target/@package,'kernel-source.')] and "
                "state/@name='accepted'",
            )
        ]

    async def test_plus_is_percent_encoded_in_the_query(
        self, server: IBSServer
    ) -> None:
        await _search(server, _collection(), package="libstdc++6")
        request = _sent(server)
        assert b"libstdc%2B%2B6." in request.url.raw_path
        assert (
            "starts-with(target/@package,'libstdc++6.')" in request.url.params["match"]
        )


class TestInputValidation:
    @pytest.mark.parametrize(
        ("codestream", "package"),
        [
            ("home:fictional", PACKAGE),
            ("openSUSE:Factory", PACKAGE),
            ("_redacted_", PACKAGE),
            ("suse:lower", PACKAGE),
            ("SUSE:a b", PACKAGE),
            ("SUSE:x'", PACKAGE),
            ("", PACKAGE),
            ("SUSE:" + "x" * 251, PACKAGE),
            (None, PACKAGE),
            (CODESTREAM, ""),
            (CODESTREAM, "curl'"),
            (CODESTREAM, "cu]rl"),
            (CODESTREAM, "a/b"),
            (CODESTREAM, ".."),
            (CODESTREAM, "x" * 256),
            (CODESTREAM, 1),
        ],
    )
    async def test_invalid_input_raises_before_any_request_and_credentials(
        self, server: IBSServer, codestream: Any, package: Any
    ) -> None:
        async with ibs_client(username="") as client:
            with pytest.raises(ValueError, match=r"\S") as raised:
                await client.search_release_requests(codestream, package)
        assert server.requests == []
        assert "home:" not in str(raised.value)

    async def test_credentials_are_checked_after_input_and_before_http(
        self, server: IBSServer
    ) -> None:
        async with ibs_client(username="") as client:
            with pytest.raises(IBSCredentialsNotConfiguredError):
                await client.search_release_requests(CODESTREAM, PACKAGE)
        assert server.requests == []


class TestEntries:
    async def test_entries_are_typed_details_sorted_by_number(
        self, server: IBSServer
    ) -> None:
        result = await _search(server, _collection(_entry(30), _entry(4), _entry(200)))
        assert result == RequestEvidenceResult(
            value=ReleaseRequestCollection(
                matches=3, requests=(_detail(4), _detail(30), _detail(200))
            )
        )

    async def test_unconsumed_content_of_entries_is_ignored(
        self, server: IBSServer
    ) -> None:
        noisy = (
            '<action type="submit"><source project="SUSE:SLE-15-SP4:Update" '
            'package="x"/><target project="SUSE:Channels" package="x"/></action>'
            + _action().replace(
                "</action>",
                "<options><sourceupdate>cleanup</sourceupdate></options></action>",
            )
            + _state(extra=' who="jdoe"').replace(
                "/>", "><comment>fictional comment</comment></state>"
            )
            + '<review state="accepted" by_user="jdoe" who="asmith"/>'
            '<history who="jdoe" when="2026-10-01T05:20:43"/>'
            "<description>fictional description</description>"
            "<priority>important</priority>"
        )
        result = await _search(
            server,
            xml_response(
                (
                    '<collection matches="1" extra="1">'
                    f'<request id="7" creator="jdoe">{noisy}</request></collection>'
                ).encode()
            ),
        )
        assert result == RequestEvidenceResult(
            value=ReleaseRequestCollection(matches=1, requests=(_detail(7),))
        )
        for forbidden in ("jdoe", "asmith", "fictional", "cleanup", "important"):
            assert forbidden not in repr(result)

    async def test_projects_outside_suse_are_replaced(self, server: IBSServer) -> None:
        entry = _entry(
            9,
            _action().replace("SUSE:Maintenance:80001", "home:fictional")
            + _action(incident=80002, target="SUSE:Updates:SLE-Fictional:15")
            + _state(),
        )
        result = await _search(server, _collection(entry))
        assert result.value is not None
        [detail] = result.value.requests
        assert [action.source_project for action in detail.actions] == [
            "_redacted_",
            "SUSE:Maintenance:80002",
        ]
        assert "home:" not in repr(result)

    async def test_entry_with_only_ignored_action_types_is_complete_and_empty(
        self, server: IBSServer
    ) -> None:
        entry = _entry(
            5,
            '<action type="submit"><source project="SUSE:A" package="x"/>'
            '<target project="SUSE:B" package="x"/></action>' + _state(),
        )
        result = await _search(server, _collection(entry))
        assert result.value is not None
        assert result.value.requests == (_detail(5, actions=()),)

    @pytest.mark.parametrize(
        ("responder", "reason"),
        [
            pytest.param(
                _collection(_entry(1), _entry(2), matches=3),
                "count_mismatch",
                id="fewer_entries",
            ),
            pytest.param(
                _collection(_entry(1), matches=0), "count_mismatch", id="more_entries"
            ),
            pytest.param(_collection(matches=1), "count_mismatch", id="no_entries"),
            pytest.param(
                _collection(_entry(5), _entry(5)),
                "duplicate_identity",
                id="duplicate_numbers",
            ),
            pytest.param(
                _collection(f"<request>{_action()}{_state()}</request>"),
                "invalid_entry",
                id="missing_id",
            ),
            pytest.param(
                _collection(f'<request id="0">{_action()}{_state()}</request>'),
                "invalid_entry",
                id="zero_id",
            ),
            pytest.param(
                _collection(f'<request id="07">{_action()}{_state()}</request>'),
                "invalid_entry",
                id="leading_zero",
            ),
            pytest.param(
                _collection('<other id="1"/>'), "invalid_entry", id="other_child"
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state("new"))),
                "invalid_entry",
                id="state_new",
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state("review"))),
                "invalid_entry",
                id="state_review",
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state("declined"))),
                "invalid_entry",
                id="state_declined",
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state("revoked"))),
                "invalid_entry",
                id="state_revoked",
            ),
            pytest.param(
                _collection(
                    _entry(1, _action() + _state("superseded", ' superseded_by="2"'))
                ),
                "invalid_entry",
                id="state_superseded",
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state("deleted"))),
                "invalid_entry",
                id="state_deleted",
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state("closed"))),
                "invalid_state",
                id="unknown_state",
            ),
            pytest.param(
                _collection(
                    _entry(1, _action() + _state().replace("05:20:43", "25:20:43"))
                ),
                "invalid_state",
                id="invalid_timestamp",
            ),
            pytest.param(
                _collection(_entry(1, _action())), "invalid_document", id="no_state"
            ),
            pytest.param(
                _collection(_entry(1, _action() + _state() + _state())),
                "invalid_document",
                id="two_states",
            ),
            pytest.param(
                _collection(
                    _entry(1, '<action type="maintenance_unknown"/>' + _state())
                ),
                "unknown_action_type",
                id="unknown_action_type",
            ),
            pytest.param(
                _collection(
                    _entry(1, _action().replace(' package="curl.80001"', "") + _state())
                ),
                "invalid_action",
                id="missing_target_package",
            ),
            pytest.param(
                _collection(
                    _entry(1, _action().replace('rev="1"', 'rev="x"') + _state())
                ),
                "invalid_action",
                id="invalid_acceptinfo",
            ),
            pytest.param(
                _collection(_entry(1, _action() + _action() + _state())),
                "duplicate_identity",
                id="duplicate_action_identity",
            ),
            pytest.param(
                _collection(
                    _entry(1),
                    _entry(
                        2,
                        _action().replace("SUSE:Maintenance:80001", "home:x")
                        + _state(),
                    ),
                    _entry(3, _action() + _state("review")),
                ),
                "invalid_entry",
                id="any_entry_spoils_the_collection",
            ),
            pytest.param(
                xml_response(b"<collection/>"), "invalid_document", id="no_matches"
            ),
            pytest.param(
                xml_response(b'<collection matches="-1"/>'),
                "invalid_document",
                id="negative_matches",
            ),
            pytest.param(
                xml_response(b'<collection matches="x"/>'),
                "invalid_document",
                id="non_numeric_matches",
            ),
            pytest.param(
                xml_response(b'<requests matches="0"/>'),
                "invalid_document",
                id="wrong_root",
            ),
            pytest.param(
                xml_response(_entry(1).encode()),
                "invalid_document",
                id="point_detail_root",
            ),
            pytest.param(
                xml_response(f'<collection matches="1">{_entry(1)}'.encode()),
                "malformed_xml",
                id="truncated",
            ),
        ],
    )
    async def test_unusable_response_is_incomplete_never_negative(
        self, server: IBSServer, responder: Responder, reason: IncompleteReason
    ) -> None:
        result = await _search(server, responder)
        assert result == RequestEvidenceResult(incomplete_reason=reason)


class _UnreadBody(httpx.AsyncByteStream):
    """A body that records whether anything read it."""

    def __init__(self) -> None:
        self.read = False

    async def __aiter__(self) -> Any:
        self.read = True
        yield b'<status code="fictional"/>'

    async def aclose(self) -> None:
        return None


class TestHttpStatus:
    @pytest.mark.parametrize(
        ("status", "reason"),
        [
            (400, "rejected"),
            (404, "not_found"),
            (405, "rejected"),
            (410, "rejected"),
            (422, "rejected"),
            (429, "rejected"),
        ],
    )
    async def test_client_error_other_than_401_and_403_is_incomplete(
        self, server: IBSServer, status: int, reason: IncompleteReason
    ) -> None:
        body = _UnreadBody()
        result = await _search(server, lambda _: httpx.Response(status, stream=body))
        assert result == RequestEvidenceResult(incomplete_reason=reason)
        assert body.read is False

    @pytest.mark.parametrize("status", [403, 302, 500])
    async def test_other_status_propagates_as_http_error(
        self, server: IBSServer, status: int
    ) -> None:
        with pytest.raises(httpx.HTTPStatusError) as raised:
            await _search(server, status_response(status, b"<status/>"))
        assert raised.value.response.status_code == status
