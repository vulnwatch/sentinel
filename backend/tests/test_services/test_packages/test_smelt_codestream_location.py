"""Unit tests of the SMELT codestream lookup and the location address.

docs/features/packages/git-track-release-detection.md: Sources of a Track
(Codestream Location, Source Results), External Contract (Codestream
lookup, invalid responses), and Testing Requirement 2 (address forms);
docs/conventions.md (External JSON Decoding).
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.config import settings
from app.services.packages.smelt_codestream_location import (
    CodestreamLocation,
    CodestreamLookupError,
    CodestreamUnobservable,
    codestream_lookup_url,
    fetch_codestream_location,
    parse_codestream_url,
)
from app.services.packages.suse_git_client import GitRepository
from tests.support.json_decoding import (
    NESTED_ARRAY,
    OVERSIZED_INTEGER,
    limit_parser_nesting,
)
from tests.support.suse_git import (
    REJECTED_URLS,
    SMELT_TEST_API_URL,
    USER_AGENT,
    FailingBody,
    GitServer,
    Responder,
    json_response,
    raising,
    raw_response,
    smelt,
    stream_response,
)

NAME = "SUSE:SLFO:1.2"
VALID_URL = "https://src.suse.de/products/SLFO#slfo-1.2"


@pytest.fixture(autouse=True)
def _smelt_api_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "smelt_api_url", SMELT_TEST_API_URL)


def _envelope(*codestreams: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {
            "results": [{"codestream": c, "package": "x"} for c in codestreams],
            "page": 1,
            "page_size": 1,
            "has_next": True,
            "has_previous": False,
        },
    }


def _codestream(**fields: Any) -> dict[str, Any]:
    return {"name": NAME, "url": VALID_URL, "type": "SLFO", **fields}


async def _lookup(responder: Responder, name: str = NAME) -> Any:
    server = GitServer()
    server.add(smelt(name), responder)
    async with server.client() as http:
        return await fetch_codestream_location(http, codestream_name=name)


async def _lookup_error(responder: Responder) -> CodestreamLookupError:
    with pytest.raises(CodestreamLookupError) as caught:
        await _lookup(responder)
    return caught.value


@pytest.mark.unit
class TestParseCodestreamUrl:
    @pytest.mark.parametrize(
        ("url", "repository", "branch"),
        [
            (VALID_URL, ("products", "SLFO"), "slfo-1.2"),
            (
                "https://src.suse.de/products/SUSE_ALP_Standard#1.0",
                ("products", "SUSE_ALP_Standard"),
                "1.0",
            ),
            (
                "https://src.suse.de/products/MultiLinuxManagerTools-SL-Micro#6",
                ("products", "MultiLinuxManagerTools-SL-Micro"),
                "6",
            ),
            ("https://src.suse.de/a/b#feature/x", ("a", "b"), "feature/x"),
        ],
    )
    def test_accepted_address_returns_repository_and_branch(
        self, url: str, repository: tuple[str, str], branch: str
    ) -> None:
        assert parse_codestream_url(url) == CodestreamLocation(
            repository=GitRepository(*repository), branch=branch
        )

    @pytest.mark.parametrize("url", REJECTED_URLS)
    def test_address_of_other_form_returns_none(self, url: str) -> None:
        assert parse_codestream_url(url) is None


@pytest.mark.unit
class TestLookup:
    def test_lookup_url_percent_encodes_the_codestream_name(self) -> None:
        assert codestream_lookup_url(SMELT_TEST_API_URL, "SUSE:SLFO:Kernel:1.0") == (
            f"{SMELT_TEST_API_URL}/experimental/v2/maintained/"
            "?codestream_name=SUSE%3ASLFO%3AKernel%3A1.0"
            "&include_reactive_ltss=true&include_eol=true&page=1&page_size=1"
        )

    async def test_accepted_location_returns_codestream_location(self) -> None:
        location = await _lookup(json_response(_envelope(_codestream())))
        assert location == CodestreamLocation(
            repository=GitRepository("products", "SLFO"), branch="slfo-1.2"
        )

    async def test_request_with_client_defaults_is_anonymous(self) -> None:
        server = GitServer()
        server.add(smelt(NAME), json_response(_envelope(_codestream())))
        async with server.client(
            headers={"authorization": "token client-default"},
            cookies={"session": "client-cookie"},
            params={"apikey": "fictional-param"},
            auth=("fictional-user", "fictional-pass"),
            timeout=httpx.Timeout(10.0, read=120.0),
        ) as http:
            # Control: the client attaches every default to an ordinary request.
            control = http.build_request("GET", smelt(NAME))
            assert control.headers["authorization"] == "token client-default"
            assert control.headers["cookie"] == "session=client-cookie"
            assert b"apikey=fictional-param" in control.url.query
            timeout = http.timeout.as_dict()
            await fetch_codestream_location(http, codestream_name=NAME)
        assert timeout == {"connect": 10.0, "read": 120.0, "write": 10.0, "pool": 10.0}
        (request,) = server.requests
        assert str(request.url) == smelt(NAME)
        assert "apikey" not in request.url.params
        # Neither the default header nor the client's Basic credentials.
        assert set(request.headers) == {
            "host",
            "accept",
            "accept-encoding",
            "user-agent",
        }
        assert request.headers["user-agent"] == USER_AGENT
        assert request.extensions["timeout"] == timeout

    async def test_request_of_client_without_user_agent_sends_none(self) -> None:
        server = GitServer()
        server.add(smelt(NAME), json_response(_envelope(_codestream())))
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(server.handler), headers={}
        ) as http:
            # httpx sets a default `python-httpx/...` User-Agent on every client.
            del http.headers["user-agent"]
            await fetch_codestream_location(http, codestream_name=NAME)
        (request,) = server.requests
        assert "user-agent" not in request.headers
        assert "authorization" not in request.headers

    async def test_waiter_precedes_the_request(self) -> None:
        events: list[str] = []

        class Waiter:
            async def wait(self) -> None:
                events.append("wait")

        server = GitServer()
        server.add(smelt(NAME), json_response(_envelope(_codestream())))
        original = server.handler

        def handler(request: httpx.Request) -> httpx.Response:
            events.append("request")
            return original(request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await fetch_codestream_location(http, codestream_name=NAME, waiter=Waiter())
        assert events == ["wait", "request"]

    async def test_empty_name_raises_before_any_request(self) -> None:
        async with GitServer().client() as http:
            with pytest.raises(ValueError, match="codestream_name is empty"):
                await fetch_codestream_location(http, codestream_name="")

    async def test_empty_result_is_codestream_unknown(self) -> None:
        assert await _lookup(json_response(_envelope())) == CodestreamUnobservable(
            reason="codestream_unknown"
        )

    @pytest.mark.parametrize(
        "codestream",
        [
            {"name": NAME, "type": "SLFO"},
            _codestream(url=None),
            _codestream(url=""),
        ],
        ids=["missing_url", "null_url", "empty_url"],
    )
    async def test_missing_location_is_unsupported(
        self, codestream: dict[str, Any]
    ) -> None:
        assert await _lookup(json_response(_envelope(codestream))) == (
            CodestreamUnobservable(reason="unsupported_repository")
        )

    @pytest.mark.parametrize("url", REJECTED_URLS)
    async def test_rejected_location_is_unsupported(self, url: str) -> None:
        assert await _lookup(json_response(_envelope(_codestream(url=url)))) == (
            CodestreamUnobservable(reason="unsupported_repository")
        )

    @pytest.mark.parametrize(
        "body",
        [
            _envelope(_codestream(name="SUSE:SLFO:1.3")),
            _envelope(_codestream(name="suse:slfo:1.2")),
            _envelope(_codestream(type="IBS")),
            _envelope(_codestream(type="SLFO_IBS")),
            _envelope(_codestream(), _codestream()),
            _envelope(_codestream(url=1)),
            _envelope(_codestream(name=None)),
            {"status": "fail", "data": {"results": []}},
            {"status": "success", "data": {"results": {}}},
            {"status": "success"},
            {"status": "success", "data": {"results": [{"codestream": None}]}},
            [],
        ],
        ids=[
            "other_name",
            "other_letter_case",
            "ibs_type",
            "slfo_ibs_type",
            "two_results",
            "int_url",
            "null_name",
            "fail_status",
            "results_object",
            "no_data",
            "null_codestream",
            "array_root",
        ],
    )
    async def test_invalid_body_is_invalid_response(self, body: Any) -> None:
        error = await _lookup_error(json_response(body))
        assert (error.category, error.http_status) == ("invalid_response", 200)

    @pytest.mark.parametrize("status", [400, 404, 500])
    async def test_other_status_raises_http_status(self, status: int) -> None:
        error = await _lookup_error(
            raw_response(
                status=status, headers={"location": "https://other.example.test/"}
            )
        )
        assert (error.category, error.http_status) == ("http_status", status)

    @pytest.mark.parametrize("status", [301, 302, 307, 308])
    async def test_redirect_of_following_client_is_not_followed(
        self, status: int
    ) -> None:
        server = GitServer()
        server.add(
            smelt(NAME),
            raw_response(
                status=status, headers={"location": "https://other.example.test/"}
            ),
        )
        server.add(
            "https://other.example.test/", json_response(_envelope(_codestream()))
        )
        async with server.client(
            follow_redirects=True, auth=("fictional-user", "fictional-pass")
        ) as http:
            with pytest.raises(CodestreamLookupError) as caught:
                await fetch_codestream_location(http, codestream_name=NAME)
        error = caught.value
        assert (error.category, error.http_status) == ("http_status", status)
        assert server.urls == [smelt(NAME)]
        assert "authorization" not in server.requests[0].headers

    @pytest.mark.parametrize(
        "error",
        [httpx.ConnectError("x"), httpx.ReadTimeout("x")],
        ids=["connect", "timeout"],
    )
    async def test_transport_error_raises_transport(self, error: Exception) -> None:
        failure = await _lookup_error(raising(error))
        assert (failure.category, failure.http_status) == ("transport", None)

    async def test_body_transfer_failure_raises_transport(self) -> None:
        failure = await _lookup_error(
            stream_response(FailingBody(httpx.ReadError("x")))
        )
        assert (failure.category, failure.http_status) == ("transport", 200)

    @pytest.mark.parametrize(
        "content",
        [b"not json", b"\xff", b"[" * 100_000],
        ids=["text", "encoding", "deep_nesting"],
    )
    async def test_undecodable_body_is_invalid_response(self, content: bytes) -> None:
        error = await _lookup_error(raw_response(content))
        assert error.category == "invalid_response"

    async def test_undecodable_content_coding_is_invalid_response(self) -> None:
        error = await _lookup_error(
            raw_response(b"not gzip", headers={"content-encoding": "gzip"})
        )
        assert error.category == "invalid_response"

    async def test_nesting_beyond_the_parser_limit_is_invalid_response(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = json.dumps(_envelope(_codestream()))[:-1] + f', "x": {NESTED_ARRAY}}}'
        limit_parser_nesting(monkeypatch)
        error = await _lookup_error(raw_response(body.encode()))
        assert error.category == "invalid_response"

    async def test_oversized_integer_in_unconsumed_member_is_invalid_response(
        self,
    ) -> None:
        body = (
            json.dumps(_envelope(_codestream()))[:-1] + f', "x": {OVERSIZED_INTEGER}}}'
        )
        error = await _lookup_error(raw_response(body.encode()))
        assert error.category == "invalid_response"

    async def test_lookup_error_carries_no_url_or_body(self) -> None:
        error = await _lookup_error(
            json_response({"status": "error", "data": "fictional@example.invalid"})
        )
        rendered = f"{error!s} {error!r}"
        assert "example.invalid" not in rendered
        assert SMELT_TEST_API_URL not in rendered
        assert error.__cause__ is None
        assert error.__suppress_context__
